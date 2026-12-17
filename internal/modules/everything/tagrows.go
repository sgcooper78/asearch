package everything

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	tagtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// taggingAPI is the read-only subset of the Resource Groups Tagging client.
type taggingAPI interface {
	GetResources(ctx context.Context, in *resourcegroupstaggingapi.GetResourcesInput, optFns ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error)
}

func newTagging(c aws.Config) taggingAPI { return resourcegroupstaggingapi.NewFromConfig(c) }

var tagColumns = []string{"Account", "Region", "Service", "ResourceType", "Name", "ARN", "Tags"}

const tagCaveat = "Only resources that are or were TAGGED (and of types the Tagging API supports) are returned: this is a broad net, not a complete inventory."

// collect pages through GetResources and returns rows for mappings accepted by match.
func collect(ctx context.Context, api taggingAPI, in *resourcegroupstaggingapi.GetResourcesInput,
	acct awsx.Account, region string, match func(tagtypes.ResourceTagMapping) bool) ([]module.Row, error) {
	var rows []module.Row
	for {
		out, err := api.GetResources(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, m := range out.ResourceTagMappingList {
			if match != nil && !match(m) {
				continue
			}
			rows = append(rows, tagRow(acct, region, m))
		}
		if aws.ToString(out.PaginationToken) == "" {
			return rows, nil
		}
		in.PaginationToken = out.PaginationToken
	}
}

func tagRow(acct awsx.Account, region string, m tagtypes.ResourceTagMapping) module.Row {
	arn := aws.ToString(m.ResourceARN)
	svc, typ, id := "", "", ""
	name := arnTail(arn)
	partition := ""
	if p, err := ParseARN(arn); err == nil {
		svc, typ, id, partition = p.Service, p.ResourceType, p.ResourceID, p.Partition
	}
	tags := make([]string, 0, len(m.Tags))
	for _, t := range m.Tags {
		k, v := aws.ToString(t.Key), aws.ToString(t.Value)
		if k == "Name" && v != "" {
			name = v
		}
		tags = append(tags, k+" = "+v)
	}
	sort.Strings(tags)
	detail := fmt.Sprintf("Account: %s\nRegion: %s\nARN: %s\nPartition: %s\nService: %s\nResource type: %s\nResource ID: %s\nTags (%d):\n",
		scan.Label(acct), region, arn, partition, svc, typ, id, len(tags))
	if len(tags) == 0 {
		detail += "  (none)"
	} else {
		detail += "  " + strings.Join(tags, "\n  ")
	}
	return module.Row{
		Account: acct,
		Cells:   []string{scan.Label(acct), region, svc, typ, name, arn, fmt.Sprint(len(tags))},
		Detail:  detail,
	}
}
