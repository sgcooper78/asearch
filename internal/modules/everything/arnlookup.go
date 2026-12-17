package everything

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	tagtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type arnLookup struct {
	newTagging func(aws.Config) taggingAPI
}

func (s *arnLookup) ID() string       { return "arn-lookup" }
func (s *arnLookup) Category() string { return "Search" }
func (s *arnLookup) Name() string     { return "Where is this ARN / resource ID?" }
func (s *arnLookup) Description() string {
	return "Paste an ARN (parsed offline, then looked up only in its account and region) or any resource ID such as i-..., vol-..., sg-..., vpc-..., subnet-..., ami-... or a 12-digit account ID (matched against the ARNs of tagged resources in all selected accounts and regions). " + tagCaveat
}
func (s *arnLookup) Columns() []string { return tagColumns }
func (s *arnLookup) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "ARN or ID", Required: true, Help: "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc..., or i-0abc..., sg-..., 123456789012"}}
}

var accountIDRe = regexp.MustCompile(`^\d{12}$`)

func infoRow(a ARN) module.Row {
	region := a.Region
	if region == "" {
		region = "(global)"
	}
	detail := fmt.Sprintf("Parsed offline from the ARN (no AWS call):\nARN: %s\nPartition: %s\nService: %s\nRegion: %s\nAccount: %s\nResource: %s\nResource type: %s\nResource ID: %s",
		a.Raw, a.Partition, a.Service, region, a.Account, a.Resource, a.ResourceType, a.ResourceID)
	return module.Row{
		Account: awsx.Account{ID: a.Account},
		Cells:   []string{a.Account, region, a.Service, a.ResourceType, a.Tail(), a.Raw, "-"},
		Detail:  detail,
	}
}

func note(text, detail string) module.Row {
	return module.Row{Cells: []string{"NOTE", text}, Detail: detail}
}

func (s *arnLookup) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	if q == "" {
		return nil, errors.New("query is required (an ARN or a resource/account ID)")
	}
	var pre []module.Row
	var match func(tagtypes.ResourceTagMapping) bool
	var input func() *resourcegroupstaggingapi.GetResourcesInput
	notSelected := ""

	restrict := func(acct string) {
		var keep []awsx.Account
		for _, a := range env.Accounts {
			if a.ID == acct {
				keep = append(keep, a)
			}
		}
		if len(keep) == 0 {
			notSelected = acct
		}
		env.Accounts = keep
	}

	if strings.HasPrefix(strings.ToLower(q), "arn:") {
		a, err := ParseARN(q)
		if err != nil {
			return nil, err
		}
		pre = append(pre, infoRow(a))
		if a.Account != "" {
			restrict(a.Account)
		}
		switch {
		case a.Region != "":
			env.Regions = []string{a.Region}
		case a.Service != "s3": // S3 buckets are listed in their own region: keep the selected regions
			env.Regions = []string{defaultRegionFor(a.Partition)}
		}
		input = func() *resourcegroupstaggingapi.GetResourcesInput {
			return &resourcegroupstaggingapi.GetResourcesInput{ResourceARNList: []string{a.Raw}}
		}
	} else {
		if accountIDRe.MatchString(q) {
			restrict(q)
		}
		input = func() *resourcegroupstaggingapi.GetResourcesInput {
			return &resourcegroupstaggingapi.GetResourcesInput{ResourcesPerPage: aws.Int32(100)}
		}
		match = func(m tagtypes.ResourceTagMapping) bool { return scan.Contains(aws.ToString(m.ResourceARN), q) }
	}

	if notSelected != "" {
		out := make(chan module.Row, len(pre)+2)
		for _, r := range pre {
			out <- r
		}
		txt := fmt.Sprintf("account %s is not among the selected accounts, so nothing was searched", notSelected)
		out <- note(txt, txt+". Select that account (or its organization) and run again.")
		out <- module.Row{Cells: []string{"SUMMARY", txt}, Detail: txt, Summary: true}
		close(out)
		return out, nil
	}

	ch, err := scan.Run(ctx, env, scan.Options{Columns: len(tagColumns)}, func(ctx context.Context, cfg aws.Config, acct awsx.Account, region string) ([]module.Row, error) {
		return collect(ctx, s.newTagging(cfg), input(), acct, region, match)
	})
	if err != nil || len(pre) == 0 {
		return ch, err
	}
	out := make(chan module.Row, 32)
	go func() {
		defer close(out)
		for _, r := range pre {
			select {
			case out <- r:
			case <-ctx.Done():
				for range ch {
				}
				return
			}
		}
		for r := range ch {
			select {
			case out <- r:
			case <-ctx.Done():
				for range ch {
				}
				return
			}
		}
	}()
	return out, nil
}
