package datastores

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// ddbConcurrency bounds the per-target DescribeTable fan-out.
const ddbConcurrency = 4

// ddbAPI is the read-only subset of the DynamoDB client used here. Table
// contents are never read (no GetItem/Scan/Query).
type ddbAPI interface {
	ListTables(ctx context.Context, in *dynamodb.ListTablesInput, optFns ...func(*dynamodb.Options)) (*dynamodb.ListTablesOutput, error)
	DescribeTable(ctx context.Context, in *dynamodb.DescribeTableInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error)
	DescribeContinuousBackups(ctx context.Context, in *dynamodb.DescribeContinuousBackupsInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DescribeContinuousBackupsOutput, error)
	DescribeTimeToLive(ctx context.Context, in *dynamodb.DescribeTimeToLiveInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DescribeTimeToLiveOutput, error)
}

type dynamoFind struct {
	newClient func(aws.Config) ddbAPI
}

func init() {
	module.Register(&dynamoFind{newClient: func(c aws.Config) ddbAPI { return dynamodb.NewFromConfig(c) }})
}

func (m *dynamoFind) ID() string       { return "dynamodb-find" }
func (m *dynamoFind) Category() string { return "Data" }
func (m *dynamoFind) Name() string     { return "DynamoDB tables" }
func (m *dynamoFind) Description() string {
	return "List DynamoDB tables with billing mode, size, keys and point-in-time-recovery status across accounts and regions. Table data is never read."
}
func (m *dynamoFind) Columns() []string {
	return []string{"Account", "Region", "Table", "Status", "Billing", "Items", "SizeMB", "Keys", "PITR?", "Created"}
}
func (m *dynamoFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Query", Help: "optional substring of table name or ARN (empty = all)"}}
}

func (m *dynamoFind) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(p["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			c := m.newClient(cfg)
			names, err := listTables(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("dynamodb:ListTables: %w", err)
			}
			// A table ARN contains the table name, so a name pre-filter is
			// exact unless the query looks like part of an ARN (has ':' or '/').
			if !strings.ContainsAny(q, ":/") {
				var keep []string
				for _, n := range names {
					if scan.Contains(n, q) {
						keep = append(keep, n)
					}
				}
				names = keep
			}
			return describeTables(ctx, c, a, region, names, q), ctx.Err()
		})
}

func listTables(ctx context.Context, c ddbAPI) ([]string, error) {
	var res []string
	var start *string
	for {
		out, err := c.ListTables(ctx, &dynamodb.ListTablesInput{ExclusiveStartTableName: start})
		if err != nil {
			return res, err
		}
		res = append(res, out.TableNames...)
		if out.LastEvaluatedTableName == nil || *out.LastEvaluatedTableName == "" {
			return res, nil
		}
		start = out.LastEvaluatedTableName
	}
}

// describeTables describes tables with bounded concurrency, preserving order.
// Tables deleted between List and Describe are dropped; any other failure
// still yields a visible row.
func describeTables(ctx context.Context, c ddbAPI, a awsx.Account, region string, names []string, q string) []module.Row {
	rows := make([]*module.Row, len(names))
	sem := make(chan struct{}, ddbConcurrency)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			rows[i] = describeOne(ctx, c, a, region, n, q)
		}()
	}
	wg.Wait()
	var out []module.Row
	for _, r := range rows {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

func describeOne(ctx context.Context, c ddbAPI, a awsx.Account, region, name, q string) *module.Row {
	d, err := c.DescribeTable(ctx, &dynamodb.DescribeTableInput{TableName: aws.String(name)})
	if err != nil {
		var nf *ddbtypes.ResourceNotFoundException
		if errors.As(err, &nf) {
			return nil
		}
		return &module.Row{
			Account: a,
			Cells:   []string{scan.Label(a), region, name, "describe failed", "", "", "", "", "n/a", ""},
			Detail:  fmt.Sprintf("Table %s\nDescribeTable failed: %v", name, err),
		}
	}
	t := d.Table
	if t == nil || !anyContains(q, name, aws.ToString(t.TableArn)) {
		return nil
	}
	pitr, pitrNote := "n/a", ""
	if cb, err := c.DescribeContinuousBackups(ctx, &dynamodb.DescribeContinuousBackupsInput{TableName: aws.String(name)}); err != nil {
		pitrNote = " (DescribeContinuousBackups failed: " + scan.Code(err) + ")"
	} else if cd := cb.ContinuousBackupsDescription; cd != nil && cd.PointInTimeRecoveryDescription != nil {
		if cd.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus == ddbtypes.PointInTimeRecoveryStatusEnabled {
			pitr = "yes"
		} else {
			pitr = "no"
		}
	}
	ttl := "n/a"
	if tt, err := c.DescribeTimeToLive(ctx, &dynamodb.DescribeTimeToLiveInput{TableName: aws.String(name)}); err != nil {
		ttl = "n/a (DescribeTimeToLive failed: " + scan.Code(err) + ")"
	} else if td := tt.TimeToLiveDescription; td != nil {
		ttl = string(td.TimeToLiveStatus)
		if td.AttributeName != nil {
			ttl += " (attribute " + *td.AttributeName + ")"
		}
	}
	billing := "PROVISIONED"
	if t.BillingModeSummary != nil && t.BillingModeSummary.BillingMode != "" {
		billing = string(t.BillingModeSummary.BillingMode)
	}
	var keys []string
	for _, k := range t.KeySchema {
		keys = append(keys, fmt.Sprintf("%s(%s)", aws.ToString(k.AttributeName), strings.ToLower(string(k.KeyType))))
	}
	var size int64
	if t.TableSizeBytes != nil {
		size = *t.TableSizeBytes
	}
	stream := "disabled"
	if t.StreamSpecification != nil && aws.ToBool(t.StreamSpecification.StreamEnabled) {
		stream = fmt.Sprintf("%s (%s)", string(t.StreamSpecification.StreamViewType), aws.ToString(t.LatestStreamArn))
	}
	var gsis, lsis []string
	for _, g := range t.GlobalSecondaryIndexes {
		gsis = append(gsis, fmt.Sprintf("%s [%s] %s", aws.ToString(g.IndexName), string(g.IndexStatus), keyList(g.KeySchema)))
	}
	for _, l := range t.LocalSecondaryIndexes {
		lsis = append(lsis, fmt.Sprintf("%s %s", aws.ToString(l.IndexName), keyList(l.KeySchema)))
	}
	detail := fmt.Sprintf("Table %s\nARN: %s\nStatus: %s\nBilling: %s\nItems (approx): %s\nSize: %s MB\nKeys: %s\nCreated: %s\nPITR: %s%s\nTTL: %s\nStream: %s\nDeletion protection: %s\nGlobal secondary indexes: %s\nLocal secondary indexes: %s",
		name, aws.ToString(t.TableArn), string(t.TableStatus), billing, num64(t.ItemCount), mb(size), joinOr(keys, ", "),
		dash(tstr(t.CreationDateTime)), pitr, pitrNote, ttl, stream, yesNo(t.DeletionProtectionEnabled),
		joinOr(gsis, "\n  "), joinOr(lsis, "\n  "))
	return &module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, name, string(t.TableStatus), billing, num64(t.ItemCount), mb(size),
			strings.Join(keys, ", "), pitr, tstr(t.CreationDateTime)},
		Detail: detail,
	}
}

func keyList(ks []ddbtypes.KeySchemaElement) string {
	var s []string
	for _, k := range ks {
		s = append(s, fmt.Sprintf("%s(%s)", aws.ToString(k.AttributeName), strings.ToLower(string(k.KeyType))))
	}
	return strings.Join(s, ", ")
}
