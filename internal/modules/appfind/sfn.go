package appfind

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sfn"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type sfnAPI interface {
	ListStateMachines(ctx context.Context, in *sfn.ListStateMachinesInput, optFns ...func(*sfn.Options)) (*sfn.ListStateMachinesOutput, error)
	DescribeStateMachine(ctx context.Context, in *sfn.DescribeStateMachineInput, optFns ...func(*sfn.Options)) (*sfn.DescribeStateMachineOutput, error)
}

type sfnFind struct{ newClient func(aws.Config) sfnAPI }

func init() {
	module.Register(&sfnFind{newClient: func(c aws.Config) sfnAPI { return sfn.NewFromConfig(c) }})
}

func (m *sfnFind) ID() string       { return "stepfunctions-find" }
func (m *sfnFind) Category() string { return category }
func (m *sfnFind) Name() string     { return "Step Functions state machines" }
func (m *sfnFind) Description() string {
	return "Finds Step Functions state machines by name/ARN with type, status and logging level. Metadata only: definitions and executions are never read."
}
func (m *sfnFind) Columns() []string {
	return []string{"Account", "Region", "Name", "Type", "Status", "Created", "Logging"}
}
func (m *sfnFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name/ARN contains", Help: "optional"}}
}

func (m *sfnFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q)
		})
}

func (m *sfnFind) scanTarget(ctx context.Context, c sfnAPI, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &sfn.ListStateMachinesInput{}
	for {
		out, err := c.ListStateMachines(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, sm := range out.StateMachines {
			name, arn := aws.ToString(sm.Name), aws.ToString(sm.StateMachineArn)
			if !scan.Contains(name, q) && !scan.Contains(arn, q) {
				continue
			}
			status, logging := na, na
			if d, err := c.DescribeStateMachine(ctx, &sfn.DescribeStateMachineInput{StateMachineArn: sm.StateMachineArn}); err == nil {
				status = orNA(string(d.Status))
				if d.LoggingConfiguration != nil {
					logging = orNA(string(d.LoggingConfiguration.Level))
				}
			}
			created := fmtTime(sm.CreationDate)
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, name, string(sm.Type), status, created, logging},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"Region: "+region,
					"Name: "+name,
					"ARN: "+arn,
					"Type: "+string(sm.Type),
					"Status: "+status,
					"Logging level: "+logging,
					"Created: "+created,
					"(metadata only; definition and executions are not read)",
				),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}
