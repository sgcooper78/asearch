package everything

import (
	"context"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	tagtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type tagSearch struct {
	newTagging func(aws.Config) taggingAPI
}

func init() {
	module.Register(&tagSearch{newTagging: newTagging})
	module.Register(&arnLookup{newTagging: newTagging})
	module.Register(&eksEcs{newEKS: newEKS, newECS: newECS})
}

func (s *tagSearch) ID() string       { return "tag-search" }
func (s *tagSearch) Category() string { return "Search" }
func (s *tagSearch) Name() string     { return "Find ANY resource by tag / name / ARN" }
func (s *tagSearch) Description() string {
	return "Search resources of every supported service by tag key/value, ARN or tag-value substring, or service, across all selected accounts and regions (Resource Groups Tagging API). " + tagCaveat
}
func (s *tagSearch) Columns() []string { return tagColumns }
func (s *tagSearch) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Text", Help: "substring matched (case-insensitive) against the ARN and all tag values"},
		{Key: "tag_key", Label: "Tag key", Help: "exact tag key (server-side filter)"},
		{Key: "tag_value", Label: "Tag value", Help: "with a tag key: exact value filter; alone: substring of any tag value"},
		{Key: "service", Label: "Service / type", Help: "e.g. ec2, lambda, rds, s3, or a type like ec2:instance"},
	}
}

// buildInput creates the server-side GetResources request for the params.
func buildInput(key, value, service string) *resourcegroupstaggingapi.GetResourcesInput {
	in := &resourcegroupstaggingapi.GetResourcesInput{ResourcesPerPage: aws.Int32(100)}
	if key != "" {
		f := tagtypes.TagFilter{Key: aws.String(key)}
		if value != "" {
			f.Values = []string{value}
		}
		in.TagFilters = []tagtypes.TagFilter{f}
	}
	if service != "" {
		in.ResourceTypeFilters = []string{strings.ToLower(service)}
	}
	return in
}

// matcher is the client-side filter: query against ARN and tag values, and a
// tag_value substring when no tag_key was given.
func matcher(query, key, value string) func(tagtypes.ResourceTagMapping) bool {
	if query == "" && (key != "" || value == "") {
		return nil
	}
	return func(m tagtypes.ResourceTagMapping) bool {
		if query != "" {
			ok := scan.Contains(aws.ToString(m.ResourceARN), query)
			for _, t := range m.Tags {
				ok = ok || scan.Contains(aws.ToString(t.Value), query)
			}
			if !ok {
				return false
			}
		}
		if key == "" && value != "" {
			for _, t := range m.Tags {
				if scan.Contains(aws.ToString(t.Value), value) {
					return true
				}
			}
			return false
		}
		return true
	}
}

func (s *tagSearch) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	query := strings.TrimSpace(params["query"])
	key := strings.TrimSpace(params["tag_key"])
	value := strings.TrimSpace(params["tag_value"])
	service := strings.TrimSpace(params["service"])
	if query == "" && key == "" && value == "" && service == "" {
		return nil, errors.New("give at least one of query, tag_key, tag_value or service: the tagging API lists every tagged resource and an unfiltered search would be huge")
	}
	match := matcher(query, key, value)
	return scan.Run(ctx, env, scan.Options{Columns: len(tagColumns)}, func(ctx context.Context, cfg aws.Config, acct awsx.Account, region string) ([]module.Row, error) {
		return collect(ctx, s.newTagging(cfg), buildInput(key, value, service), acct, region, match)
	})
}
