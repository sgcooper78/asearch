package opsfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type alarmsAPI interface {
	DescribeAlarms(ctx context.Context, in *cloudwatch.DescribeAlarmsInput, optFns ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmsOutput, error)
}

type cwAlarms struct {
	newCW func(aws.Config) alarmsAPI
}

func init() {
	module.Register(&cwAlarms{newCW: func(c aws.Config) alarmsAPI { return cloudwatch.NewFromConfig(c) }})
}

func (m *cwAlarms) ID() string       { return "cw-alarms" }
func (m *cwAlarms) Category() string { return "Operations" }
func (m *cwAlarms) Name() string     { return "CloudWatch alarms" }
func (m *cwAlarms) Description() string {
	return "List metric and composite alarms across accounts and regions; filter by state or find alarms with no actions."
}
func (m *cwAlarms) Columns() []string {
	return []string{"Account", "Region", "Alarm", "State", "Metric/Namespace", "Threshold", "Actions", "StateUpdated", "Reason"}
}
func (m *cwAlarms) Params() []module.Param {
	return []module.Param{
		{Key: "state", Label: "State", Default: "all", Help: "all, ALARM, OK or INSUFFICIENT_DATA"},
		{Key: "no_actions", Label: "Only alarms with no actions", Default: "false", Help: "true to show alarms without any AlarmActions"},
		{Key: "query", Label: "Alarm name contains"},
	}
}

func (m *cwAlarms) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	st := strings.ToUpper(strings.TrimSpace(params["state"]))
	switch st {
	case "", "ALL":
		st = ""
	case "ALARM", "OK", "INSUFFICIENT_DATA":
	default:
		return nil, fmt.Errorf("state must be all, ALARM, OK or INSUFFICIENT_DATA, got %q", st)
	}
	noActions, err := boolParam(params, "no_actions")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newCW(cfg)
		in := &cloudwatch.DescribeAlarmsInput{AlarmTypes: []cwtypes.AlarmType{cwtypes.AlarmTypeMetricAlarm, cwtypes.AlarmTypeCompositeAlarm}}
		if st != "" {
			in.StateValue = cwtypes.StateValue(st)
		}
		var rows []module.Row
		add := func(name, state, metric, thr string, actions []string, updated, reason, extra string) {
			if st != "" && state != st {
				return
			}
			if noActions && len(actions) > 0 {
				return
			}
			if !scan.Contains(name, query) {
				return
			}
			cells := []string{"", region, name, state, metric, thr, fmt.Sprint(len(actions)), updated, trunc(reason, 80)}
			detail := fmt.Sprintf("Alarm: %s\nRegion: %s\nState: %s\nMetric/Namespace: %s\nThreshold: %s\nActions (%d):\n%s\nState updated: %s\nReason: %s\n%s",
				name, region, state, metric, thr, len(actions), listLines(actions), updated, reason, extra)
			rows = append(rows, module.Row{Cells: cells, Detail: detail})
		}
		for {
			out, err := api.DescribeAlarms(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, a := range out.MetricAlarms {
				metric := p(a.Namespace) + "/" + p(a.MetricName)
				if a.MetricName == nil {
					metric = "metric math/query"
				}
				thr := string(a.ComparisonOperator)
				if a.Threshold != nil {
					thr = fmt.Sprintf("%s %g", a.ComparisonOperator, *a.Threshold)
				}
				extra := fmt.Sprintf("Type: metric\nDescription: %s\nActions enabled: %t\nEvaluation periods: %d\nDimensions: %s",
					p(a.AlarmDescription), aws.ToBool(a.ActionsEnabled), aws.ToInt32(a.EvaluationPeriods), dims(a.Dimensions))
				add(p(a.AlarmName), string(a.StateValue), metric, thr, a.AlarmActions, fmtTimeFull(a.StateUpdatedTimestamp), p(a.StateReason), extra)
			}
			for _, a := range out.CompositeAlarms {
				extra := fmt.Sprintf("Type: composite\nDescription: %s\nActions enabled: %t\nRule: %s", p(a.AlarmDescription), aws.ToBool(a.ActionsEnabled), p(a.AlarmRule))
				add(p(a.AlarmName), string(a.StateValue), "composite", "n/a", a.AlarmActions, fmtTimeFull(a.StateUpdatedTimestamp), p(a.StateReason), extra)
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			in.NextToken = out.NextToken
		}
		return rows, nil
	})
}

func dims(ds []cwtypes.Dimension) string {
	var s []string
	for _, d := range ds {
		s = append(s, p(d.Name)+"="+p(d.Value))
	}
	return strings.Join(s, ", ")
}

func listLines(l []string) string {
	if len(l) == 0 {
		return "  (none)"
	}
	return "  " + strings.Join(l, "\n  ")
}
