package opsfind

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type logsAPI interface {
	DescribeLogGroups(ctx context.Context, in *cloudwatchlogs.DescribeLogGroupsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error)
}

type logGroups struct {
	newLogs func(aws.Config) logsAPI
}

func init() {
	module.Register(&logGroups{newLogs: func(c aws.Config) logsAPI { return cloudwatchlogs.NewFromConfig(c) }})
}

func (m *logGroups) ID() string       { return "log-groups" }
func (m *logGroups) Category() string { return "Operations" }
func (m *logGroups) Name() string     { return "CloudWatch log groups (retention/cost)" }
func (m *logGroups) Description() string {
	return "List log groups with retention, stored size and class; find groups that never expire or store a lot (cost cleanup). Metadata only, no log events."
}
func (m *logGroups) Columns() []string {
	return []string{"Account", "Region", "LogGroup", "RetentionDays", "StoredGB", "Class", "KMS", "Created"}
}
func (m *logGroups) Params() []module.Param {
	return []module.Param{
		{Key: "no_retention", Label: "Only never-expire groups", Default: "false", Help: "true to show groups with no retention policy"},
		{Key: "min_stored_gb", Label: "Min stored (GB)", Default: "0"},
		{Key: "class", Label: "Class", Help: "optional: STANDARD, INFREQUENT_ACCESS or DELIVERY"},
		{Key: "query", Label: "Log group name contains"},
	}
}

const gb = 1 << 30

func (m *logGroups) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	noRet, err := boolParam(params, "no_retention")
	if err != nil {
		return nil, err
	}
	minGB, err := floatParam(params, "min_stored_gb")
	if err != nil {
		return nil, err
	}
	class, err := enumParam(params, "class", "", "standard", "infrequent_access", "delivery")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	var mu sync.Mutex
	var totalBytes, groups int64
	inner, err := scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newLogs(cfg)
		in := &cloudwatchlogs.DescribeLogGroupsInput{}
		var rows []module.Row
		for {
			out, err := api.DescribeLogGroups(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, g := range out.LogGroups {
				name := p(g.LogGroupName)
				stored := aws.ToInt64(g.StoredBytes)
				if noRet && g.RetentionInDays != nil {
					continue
				}
				if float64(stored)/gb < minGB {
					continue
				}
				if class != "" && strings.ToLower(string(g.LogGroupClass)) != class {
					continue
				}
				if !scan.Contains(name, query) {
					continue
				}
				ret := "never"
				if g.RetentionInDays != nil {
					ret = fmt.Sprint(*g.RetentionInDays)
				}
				created := ""
				if g.CreationTime != nil {
					t := time.UnixMilli(*g.CreationTime)
					created = fmtTime(&t)
				}
				sgb := fmt.Sprintf("%.2f", float64(stored)/gb)
				mu.Lock()
				totalBytes += stored
				groups++
				mu.Unlock()
				cells := []string{"", region, name, ret, sgb, string(g.LogGroupClass), p(g.KmsKeyId), created}
				detail := fmt.Sprintf("Log group: %s\nRegion: %s\nRetention: %s days\nStored: %s GB (%d bytes)\nClass: %s\nKMS key: %s\nCreated: %s\nARN: %s\nMetric filters: %d\nDeletion protection: %t",
					name, region, ret, sgb, stored, g.LogGroupClass, p(g.KmsKeyId), created, p(g.Arn), aws.ToInt32(g.MetricFilterCount), aws.ToBool(g.DeletionProtectionEnabled))
				rows = append(rows, module.Row{Cells: cells, Detail: detail})
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			in.NextToken = out.NextToken
		}
		return rows, nil
	})
	if err != nil {
		return nil, err
	}
	out := make(chan module.Row, 32)
	go func() {
		defer close(out)
		for r := range inner {
			if r.Summary {
				mu.Lock()
				extra := fmt.Sprintf("\nTotal stored in matching log groups: %.2f GB across %d groups", float64(totalBytes)/gb, groups)
				short := fmt.Sprintf("; total stored %.2f GB across %d log groups", float64(totalBytes)/gb, groups)
				mu.Unlock()
				r.Detail += extra
				if len(r.Cells) > 1 {
					r.Cells[1] += short
				}
			}
			select {
			case out <- r:
			case <-ctx.Done():
				for range inner {
				}
				return
			}
		}
	}()
	return out, nil
}
