package platform

import (
	"context"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type cfnAPI interface {
	DescribeStacks(ctx context.Context, in *cloudformation.DescribeStacksInput, optFns ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error)
}

type cfnStacks struct{ newClient func(aws.Config) cfnAPI }

func init() {
	module.Register(&cfnStacks{newClient: func(c aws.Config) cfnAPI { return cloudformation.NewFromConfig(c) }})
}

func (m *cfnStacks) ID() string       { return "cfn-stacks" }
func (m *cfnStacks) Category() string { return category }
func (m *cfnStacks) Name() string     { return "CloudFormation stacks" }
func (m *cfnStacks) Description() string {
	return "List CloudFormation stacks across accounts and regions with status, drift and termination protection. Filter by name/description/tag or status (e.g. FAILED, ROLLBACK, DRIFT)."
}
func (m *cfnStacks) Columns() []string {
	return []string{"Account", "Region", "Stack", "Status", "Created", "Updated", "Drift", "TermProtect", "Description"}
}
func (m *cfnStacks) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Name/description/tag contains", Help: "optional"},
		{Key: "status", Label: "Status contains", Help: "matches stack status or drift status: FAILED, ROLLBACK, DRIFTED, ... (optional)"},
	}
}

type cfnParams struct{ query, status string }

func (m *cfnStacks) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	if env.Configs == nil {
		return nil, errors.New("no config factory (not signed in?)")
	}
	p := cfnParams{strings.TrimSpace(params["query"]), strings.TrimSpace(params["status"])}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, p)
		})
}

func (m *cfnStacks) scanTarget(ctx context.Context, c cfnAPI, a awsx.Account, region string, p cfnParams) ([]module.Row, error) {
	var rows []module.Row
	in := &cloudformation.DescribeStacksInput{}
	for {
		out, err := c.DescribeStacks(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, s := range out.Stacks {
			if r, ok := stackRow(a, region, s, p); ok {
				rows = append(rows, r)
			}
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}

func stackRow(a awsx.Account, region string, s cftypes.Stack, p cfnParams) (module.Row, bool) {
	name, desc := aws.ToString(s.StackName), aws.ToString(s.Description)
	drift := ""
	if s.DriftInformation != nil {
		drift = string(s.DriftInformation.StackDriftStatus)
	}
	status := string(s.StackStatus)
	hit := scan.Contains(name, p.query) || scan.Contains(desc, p.query)
	var tags []string
	for _, t := range s.Tags {
		tags = append(tags, aws.ToString(t.Key)+"="+aws.ToString(t.Value))
		hit = hit || scan.Contains(aws.ToString(t.Key), p.query) || scan.Contains(aws.ToString(t.Value), p.query)
	}
	if !hit || !(scan.Contains(status, p.status) || scan.Contains(drift, p.status)) {
		return module.Row{}, false
	}
	var params, outs []string
	for _, pr := range s.Parameters {
		params = append(params, aws.ToString(pr.ParameterKey)) // names only, never values
	}
	for _, o := range s.Outputs {
		outs = append(outs, aws.ToString(o.OutputKey)+" = "+aws.ToString(o.OutputValue))
	}
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, name, status, fmtTime(s.CreationTime), fmtTime(s.LastUpdatedTime),
			drift, yesNo(aws.ToBool(s.EnableTerminationProtection)), trunc(desc, 60)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Stack: "+name,
			"Stack ID: "+aws.ToString(s.StackId),
			"Status: "+status+"   "+aws.ToString(s.StackStatusReason),
			"Drift: "+drift,
			"Description: "+desc,
			"Parameters (names only):\n  "+strings.Join(params, "\n  "),
			"Outputs:\n  "+strings.Join(outs, "\n  "),
			"Tags:\n  "+strings.Join(tags, "\n  "),
		),
	}, true
}
