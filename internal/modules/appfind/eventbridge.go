package appfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/eventbridge/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type ebAPI interface {
	ListEventBuses(ctx context.Context, in *eventbridge.ListEventBusesInput, optFns ...func(*eventbridge.Options)) (*eventbridge.ListEventBusesOutput, error)
	ListRules(ctx context.Context, in *eventbridge.ListRulesInput, optFns ...func(*eventbridge.Options)) (*eventbridge.ListRulesOutput, error)
	ListTargetsByRule(ctx context.Context, in *eventbridge.ListTargetsByRuleInput, optFns ...func(*eventbridge.Options)) (*eventbridge.ListTargetsByRuleOutput, error)
}

type ebFind struct{ newClient func(aws.Config) ebAPI }

func init() {
	module.Register(&ebFind{newClient: func(c aws.Config) ebAPI { return eventbridge.NewFromConfig(c) }})
}

func (m *ebFind) ID() string       { return "eventbridge-find" }
func (m *ebFind) Category() string { return category }
func (m *ebFind) Name() string     { return "EventBridge rules" }
func (m *ebFind) Description() string {
	return "Finds EventBridge rules on every event bus by rule name/ARN/bus, with state, schedule or event pattern, and target count. Metadata only."
}
func (m *ebFind) Columns() []string {
	return []string{"Account", "Region", "Bus", "Rule", "State", "Schedule/Pattern", "Targets", "Description"}
}
func (m *ebFind) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Rule name/ARN/bus contains", Help: "optional"},
		{Key: "state", Label: "State", Help: "ENABLED or DISABLED (optional)"},
	}
}

func (m *ebFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	state := strings.ToUpper(strings.TrimSpace(params["state"]))
	if state != "" && state != "ENABLED" && state != "DISABLED" {
		return nil, fmt.Errorf("state must be ENABLED or DISABLED, got %q", params["state"])
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q, state)
		})
}

func (m *ebFind) scanTarget(ctx context.Context, c ebAPI, a awsx.Account, region, q, state string) ([]module.Row, error) {
	var rows []module.Row
	var buses []string
	bin := &eventbridge.ListEventBusesInput{}
	for {
		out, err := c.ListEventBuses(ctx, bin)
		if err != nil {
			return rows, err
		}
		for _, b := range out.EventBuses {
			buses = append(buses, aws.ToString(b.Name))
		}
		if out.NextToken == nil {
			break
		}
		bin.NextToken = out.NextToken
	}
	for _, bus := range buses {
		in := &eventbridge.ListRulesInput{EventBusName: aws.String(bus)}
		for {
			out, err := c.ListRules(ctx, in)
			if err != nil {
				return rows, err
			}
			for _, r := range out.Rules {
				name, arn := aws.ToString(r.Name), aws.ToString(r.Arn)
				if !scan.Contains(name, q) && !scan.Contains(arn, q) && !scan.Contains(bus, q) {
					continue
				}
				if state != "" && string(r.State) != state {
					continue
				}
				rows = append(rows, m.row(ctx, c, a, region, bus, r))
			}
			if out.NextToken == nil {
				break
			}
			in.NextToken = out.NextToken
		}
	}
	return rows, nil
}

func (m *ebFind) row(ctx context.Context, c ebAPI, a awsx.Account, region, bus string, r ebrule) module.Row {
	name := aws.ToString(r.Name)
	trigger := "n/a"
	switch {
	case aws.ToString(r.ScheduleExpression) != "":
		trigger = "schedule: " + aws.ToString(r.ScheduleExpression)
	case aws.ToString(r.EventPattern) != "":
		trigger = "pattern"
	}
	targets := 0
	tcell := ""
	tin := &eventbridge.ListTargetsByRuleInput{Rule: r.Name, EventBusName: aws.String(bus)}
	for {
		out, err := c.ListTargetsByRule(ctx, tin)
		if err != nil {
			tcell = na
			break
		}
		targets += len(out.Targets)
		if out.NextToken == nil {
			break
		}
		tin.NextToken = out.NextToken
	}
	if tcell == "" {
		tcell = fmt.Sprint(targets)
	}
	desc := aws.ToString(r.Description)
	return module.Row{
		Account: a,
		Cells:   []string{scan.Label(a), region, bus, name, string(r.State), trigger, tcell, desc},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Bus: "+bus,
			"Rule: "+name,
			"ARN: "+aws.ToString(r.Arn),
			"State: "+string(r.State),
			"Schedule: "+orNA(aws.ToString(r.ScheduleExpression)),
			"Event pattern: "+yesNo(aws.ToString(r.EventPattern) != ""),
			"Targets: "+tcell,
			"Description: "+desc,
		),
	}
}

type ebrule = ebtypes.Rule
