package appfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// kinesisAPI exposes no record-reading calls.
type kinesisAPI interface {
	ListStreams(ctx context.Context, in *kinesis.ListStreamsInput, optFns ...func(*kinesis.Options)) (*kinesis.ListStreamsOutput, error)
	DescribeStreamSummary(ctx context.Context, in *kinesis.DescribeStreamSummaryInput, optFns ...func(*kinesis.Options)) (*kinesis.DescribeStreamSummaryOutput, error)
}

type kinesisFind struct{ newClient func(aws.Config) kinesisAPI }

func init() {
	module.Register(&kinesisFind{newClient: func(c aws.Config) kinesisAPI { return kinesis.NewFromConfig(c) }})
}

func (m *kinesisFind) ID() string       { return "kinesis-find" }
func (m *kinesisFind) Category() string { return category }
func (m *kinesisFind) Name() string     { return "Kinesis streams" }
func (m *kinesisFind) Description() string {
	return "Finds Kinesis data streams by name with mode, shard count, retention and encryption. Metadata only: records are never read."
}
func (m *kinesisFind) Columns() []string {
	return []string{"Account", "Region", "Stream", "Mode", "Shards", "RetentionHours", "Encryption", "Status"}
}
func (m *kinesisFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name contains", Help: "optional"}}
}

func (m *kinesisFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q)
		})
}

func (m *kinesisFind) scanTarget(ctx context.Context, c kinesisAPI, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &kinesis.ListStreamsInput{}
	for {
		out, err := c.ListStreams(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, name := range out.StreamNames {
			if !scan.Contains(name, q) {
				continue
			}
			mode, shards, ret, enc, status, arn := na, na, na, na, na, ""
			if d, err := c.DescribeStreamSummary(ctx, &kinesis.DescribeStreamSummaryInput{StreamName: aws.String(name)}); err == nil && d.StreamDescriptionSummary != nil {
				s := d.StreamDescriptionSummary
				if s.StreamModeDetails != nil {
					mode = orNA(string(s.StreamModeDetails.StreamMode))
				}
				shards = fmt.Sprint(aws.ToInt32(s.OpenShardCount))
				ret = fmt.Sprint(aws.ToInt32(s.RetentionPeriodHours))
				enc = orNA(string(s.EncryptionType))
				status = orNA(string(s.StreamStatus))
				arn = aws.ToString(s.StreamARN)
			}
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, name, mode, shards, ret, enc, status},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"Region: "+region,
					"Stream: "+name,
					"ARN: "+arn,
					"Mode: "+mode,
					"Open shards: "+shards,
					"Retention (hours): "+ret,
					"Encryption: "+enc,
					"Status: "+status,
					"(metadata only; records are never read)",
				),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}
