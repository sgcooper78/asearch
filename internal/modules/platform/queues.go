package platform

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type sqsAPI interface {
	ListQueues(ctx context.Context, in *sqs.ListQueuesInput, optFns ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error)
	GetQueueAttributes(ctx context.Context, in *sqs.GetQueueAttributesInput, optFns ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
}

type snsAPI interface {
	ListTopics(ctx context.Context, in *sns.ListTopicsInput, optFns ...func(*sns.Options)) (*sns.ListTopicsOutput, error)
	GetTopicAttributes(ctx context.Context, in *sns.GetTopicAttributesInput, optFns ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error)
}

type queuesTopics struct {
	newSQS func(aws.Config) sqsAPI
	newSNS func(aws.Config) snsAPI
}

func init() {
	module.Register(&queuesTopics{
		newSQS: func(c aws.Config) sqsAPI { return sqs.NewFromConfig(c) },
		newSNS: func(c aws.Config) snsAPI { return sns.NewFromConfig(c) },
	})
}

func (m *queuesTopics) ID() string       { return "queues-topics" }
func (m *queuesTopics) Category() string { return category }
func (m *queuesTopics) Name() string     { return "SQS queues & SNS topics" }
func (m *queuesTopics) Description() string {
	return "List SQS queues and SNS topics across accounts and regions (approximate message / subscription counts only; messages are never received)."
}
func (m *queuesTopics) Columns() []string {
	return []string{"Account", "Region", "Kind", "Name", "Msgs/Subs", "FIFO", "Encrypted", "Created"}
}
func (m *queuesTopics) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name/ARN contains", Help: "optional"}}
}

func (m *queuesTopics) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	opt := scan.Options{Columns: len(m.Columns())}
	return scan.Run(ctx, env, opt, func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
		return m.scanTarget(ctx, m.newSQS(cfg), m.newSNS(cfg), a, region, q, opt)
	})
}

// scanTarget lists queues and topics. A failure in one service becomes a
// visible error row so the other service's results are not lost; if the target
// itself is unusable (skippable error) or both fail, the error is returned.
func (m *queuesTopics) scanTarget(ctx context.Context, q sqsAPI, t snsAPI, a awsx.Account, region, query string, opt scan.Options) ([]module.Row, error) {
	rows, qerr := m.queues(ctx, q, a, region, query)
	trows, terr := m.topics(ctx, t, a, region, query)
	rows = append(rows, trows...)
	for _, e := range []error{qerr, terr} {
		if e == nil {
			continue
		}
		if scan.Skippable(e) || (qerr != nil && terr != nil) {
			return nil, e
		}
		rows = append(rows, scan.ErrRow(a, region, opt, e))
	}
	return rows, nil
}

func lastSeg(s string, sep string) string {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (m *queuesTopics) queues(ctx context.Context, c sqsAPI, a awsx.Account, region, query string) ([]module.Row, error) {
	var rows []module.Row
	in := &sqs.ListQueuesInput{}
	for {
		out, err := c.ListQueues(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, url := range out.QueueUrls {
			name := lastSeg(url, "/")
			if !scan.Contains(name, query) && !scan.Contains(url, query) {
				continue
			}
			msgs, fifo, enc, created, note := "?", "", "", "", ""
			at, err := c.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{QueueUrl: aws.String(url), AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameAll}})
			if err != nil {
				note = "attributes unavailable: " + err.Error() // tolerated
			} else {
				v := at.Attributes
				if s, ok := v["ApproximateNumberOfMessages"]; ok {
					msgs = s
				}
				fifo = yesNo(v["FifoQueue"] == "true")
				enc = yesNo(v["KmsMasterKeyId"] != "" || v["SqsManagedSseEnabled"] == "true")
				if n, err := strconv.ParseInt(v["CreatedTimestamp"], 10, 64); err == nil {
					ct := time.Unix(n, 0)
					created = fmtTime(&ct)
				}
			}
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, "sqs", name, msgs, fifo, enc, created},
				Detail: lines("Account: "+scan.Label(a)+" ("+a.ID+")", "Region: "+region, "Kind: SQS queue", "URL: "+url,
					"Approx. messages: "+msgs, "FIFO: "+fifo, "Encrypted: "+enc, "Created: "+created, note),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}

func (m *queuesTopics) topics(ctx context.Context, c snsAPI, a awsx.Account, region, query string) ([]module.Row, error) {
	var rows []module.Row
	in := &sns.ListTopicsInput{}
	for {
		out, err := c.ListTopics(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, tp := range out.Topics {
			arn := aws.ToString(tp.TopicArn)
			name := lastSeg(arn, ":")
			if !scan.Contains(arn, query) {
				continue
			}
			subs, fifo, enc, note := "?", "", "", ""
			at, err := c.GetTopicAttributes(ctx, &sns.GetTopicAttributesInput{TopicArn: tp.TopicArn})
			if err != nil {
				note = "attributes unavailable: " + err.Error() // tolerated
			} else {
				v := at.Attributes
				if s, ok := v["SubscriptionsConfirmed"]; ok {
					subs = s
				}
				fifo = yesNo(v["FifoTopic"] == "true")
				enc = yesNo(v["KmsMasterKeyId"] != "")
			}
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, "sns", name, subs, fifo, enc, ""},
				Detail: lines("Account: "+scan.Label(a)+" ("+a.ID+")", "Region: "+region, "Kind: SNS topic", "ARN: "+arn,
					"Confirmed subscriptions: "+subs, "FIFO: "+fifo, "Encrypted: "+enc, note),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}
