package datastores

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticache"
	ectypes "github.com/aws/aws-sdk-go-v2/service/elasticache/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

// run executes a module against one account / one region and returns data rows
// (summary excluded) plus the summary row.
func run(t *testing.T, m module.Module, params map[string]string) (rows []module.Row, summary module.Row) {
	t.Helper()
	env := awsx.Env{Accounts: []awsx.Account{{ID: "111", Name: "acct"}}, Regions: []string{"us-east-1"}, Configs: cf{}}
	ch, err := m.Run(context.Background(), env, params)
	if err != nil {
		t.Fatal(err)
	}
	for r := range ch {
		if r.Summary {
			summary = r
		} else {
			rows = append(rows, r)
		}
	}
	if summary.Cells == nil {
		t.Fatal("no summary row")
	}
	return rows, summary
}

func names(rows []module.Row, col int) []string {
	var s []string
	for _, r := range rows {
		s = append(s, r.Cells[col])
	}
	return s
}

func checkShape(t *testing.T, m module.Module, rows []module.Row) {
	t.Helper()
	for _, r := range rows {
		if len(r.Cells) != len(m.Columns()) {
			t.Errorf("%s: %d cells, want %d", m.ID(), len(r.Cells), len(m.Columns()))
		}
		if r.Cells[0] != "acct" || r.Cells[1] != "us-east-1" {
			t.Errorf("%s: account/region cells = %q %q", m.ID(), r.Cells[0], r.Cells[1])
		}
		if strings.Count(r.Detail, "\n") < 3 {
			t.Errorf("%s: detail not multi-line: %q", m.ID(), r.Detail)
		}
	}
}

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultUnknown }

// ---- Lambda ----

type fakeLambda struct {
	pages [][]lambdatypes.FunctionConfiguration
	calls int
}

func (f *fakeLambda) ListFunctions(_ context.Context, in *lambda.ListFunctionsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	i := 0
	if in.Marker != nil {
		fmt.Sscanf(*in.Marker, "m%d", &i)
	}
	f.calls++
	out := &lambda.ListFunctionsOutput{Functions: f.pages[i]}
	if i+1 < len(f.pages) {
		out.NextMarker = aws.String(fmt.Sprintf("m%d", i+1))
	}
	return out, nil
}

func fn(name string, rt lambdatypes.Runtime) lambdatypes.FunctionConfiguration {
	return lambdatypes.FunctionConfiguration{
		FunctionName: aws.String(name), FunctionArn: aws.String("arn:aws:lambda:us-east-1:111:function:" + name),
		Runtime: rt, MemorySize: aws.Int32(128), Timeout: aws.Int32(3), CodeSize: 2 * 1024 * 1024,
		Handler: aws.String("index.handler"), PackageType: lambdatypes.PackageTypeZip, Role: aws.String("arn:aws:iam::111:role/r"),
	}
}

func lambdaMod(f *fakeLambda) *lambdaFind {
	return &lambdaFind{newClient: func(aws.Config) lambdaAPI { return f }}
}

func TestLambdaPaginationFiltersAndEnv(t *testing.T) {
	secret := fn("billing-api", lambdatypes.RuntimePython38)
	secret.Environment = &lambdatypes.EnvironmentResponse{Variables: map[string]string{"DB_PASSWORD": "hunter2-VALUE", "API_KEY": "sk-VALUE"}}
	f := &fakeLambda{pages: [][]lambdatypes.FunctionConfiguration{
		{secret, fn("other", lambdatypes.RuntimePython312)},
		{fn("Billing-worker", lambdatypes.RuntimeNodejs20x), fn("old-node", lambdatypes.RuntimeNodejs16x)},
	}}
	m := lambdaMod(f)

	rows, _ := run(t, m, nil)
	if len(rows) != 4 || f.calls != 2 {
		t.Fatalf("rows=%d calls=%d, want 4 rows over 2 pages", len(rows), f.calls)
	}
	checkShape(t, m, rows)
	for _, r := range rows {
		if strings.Contains(r.Detail, "VALUE") || strings.Contains(strings.Join(r.Cells, "|"), "VALUE") {
			t.Fatalf("env var value leaked: %s", r.Detail)
		}
	}
	if d := rows[0].Detail; !strings.Contains(d, "API_KEY, DB_PASSWORD") {
		t.Errorf("env var names missing: %s", d)
	}

	rows, _ = run(t, m, map[string]string{"query": "BILLING"})
	if got := names(rows, 2); len(got) != 2 {
		t.Errorf("query filter = %v", got)
	}
	rows, _ = run(t, m, map[string]string{"runtime": "python3.8"})
	if got := names(rows, 2); len(got) != 1 || got[0] != "billing-api" {
		t.Errorf("runtime filter = %v", got)
	}
	rows, _ = run(t, m, map[string]string{"deprecated": "true"})
	if got := names(rows, 2); len(got) != 2 || got[0] != "billing-api" || got[1] != "old-node" {
		t.Errorf("deprecated filter = %v", got)
	}
	if !strings.Contains(rows[0].Detail, "DEPRECATED") {
		t.Errorf("detail should flag deprecation: %s", rows[0].Detail)
	}
}

func TestDeprecatedRuntimeList(t *testing.T) {
	for _, r := range []string{"python3.8", "nodejs16.x", "java8", "go1.x", "provided", "dotnet6"} {
		if !isDeprecatedRuntime(r) {
			t.Errorf("%s should be deprecated", r)
		}
	}
	for _, r := range []string{"python3.12", "nodejs20.x", "provided.al2023", "", "java21"} {
		if isDeprecatedRuntime(r) {
			t.Errorf("%s should not be deprecated", r)
		}
	}
}

// ---- DynamoDB ----

type fakeDDB struct {
	pages     [][]string
	backupErr error
	ttlErr    error
	missing   map[string]bool
	failDesc  map[string]bool
}

func (f *fakeDDB) ListTables(_ context.Context, in *dynamodb.ListTablesInput, _ ...func(*dynamodb.Options)) (*dynamodb.ListTablesOutput, error) {
	i := 0
	if in.ExclusiveStartTableName != nil {
		fmt.Sscanf(*in.ExclusiveStartTableName, "p%d", &i)
	}
	out := &dynamodb.ListTablesOutput{TableNames: f.pages[i]}
	if i+1 < len(f.pages) {
		out.LastEvaluatedTableName = aws.String(fmt.Sprintf("p%d", i+1))
	}
	return out, nil
}
func (f *fakeDDB) DescribeTable(_ context.Context, in *dynamodb.DescribeTableInput, _ ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error) {
	n := *in.TableName
	if f.missing[n] {
		return nil, &ddbtypes.ResourceNotFoundException{}
	}
	if f.failDesc[n] {
		return nil, apiErr{"InternalServerError"}
	}
	return &dynamodb.DescribeTableOutput{Table: &ddbtypes.TableDescription{
		TableName: aws.String(n), TableArn: aws.String("arn:aws:dynamodb:us-east-1:111:table/" + n),
		TableStatus: ddbtypes.TableStatusActive, ItemCount: aws.Int64(7), TableSizeBytes: aws.Int64(1048576),
		KeySchema: []ddbtypes.KeySchemaElement{{AttributeName: aws.String("pk"), KeyType: ddbtypes.KeyTypeHash}},
		GlobalSecondaryIndexes: []ddbtypes.GlobalSecondaryIndexDescription{{IndexName: aws.String("by-email"),
			KeySchema: []ddbtypes.KeySchemaElement{{AttributeName: aws.String("email"), KeyType: ddbtypes.KeyTypeHash}}}},
		DeletionProtectionEnabled: aws.Bool(true),
	}}, nil
}
func (f *fakeDDB) DescribeContinuousBackups(context.Context, *dynamodb.DescribeContinuousBackupsInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeContinuousBackupsOutput, error) {
	if f.backupErr != nil {
		return nil, f.backupErr
	}
	return &dynamodb.DescribeContinuousBackupsOutput{ContinuousBackupsDescription: &ddbtypes.ContinuousBackupsDescription{
		PointInTimeRecoveryDescription: &ddbtypes.PointInTimeRecoveryDescription{PointInTimeRecoveryStatus: ddbtypes.PointInTimeRecoveryStatusEnabled}}}, nil
}
func (f *fakeDDB) DescribeTimeToLive(context.Context, *dynamodb.DescribeTimeToLiveInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeTimeToLiveOutput, error) {
	if f.ttlErr != nil {
		return nil, f.ttlErr
	}
	return &dynamodb.DescribeTimeToLiveOutput{TimeToLiveDescription: &ddbtypes.TimeToLiveDescription{TimeToLiveStatus: ddbtypes.TimeToLiveStatusDisabled}}, nil
}

func ddbMod(f *fakeDDB) *dynamoFind {
	return &dynamoFind{newClient: func(aws.Config) ddbAPI { return f }}
}

func TestDynamoPaginationFilterAndToleratedFailures(t *testing.T) {
	f := &fakeDDB{pages: [][]string{{"users", "Orders"}, {"orders-archive", "gone"}},
		missing: map[string]bool{"gone": true}}
	m := ddbMod(f)
	rows, _ := run(t, m, nil)
	checkShape(t, m, rows)
	if got := names(rows, 2); len(got) != 3 || got[0] != "users" {
		t.Fatalf("rows = %v (deleted table must be dropped, order kept)", got)
	}
	if rows[0].Cells[8] != "yes" || !strings.Contains(rows[0].Detail, "by-email") || !strings.Contains(rows[0].Detail, "Deletion protection: yes") {
		t.Errorf("row/detail wrong: %v\n%s", rows[0].Cells, rows[0].Detail)
	}
	rows, _ = run(t, m, map[string]string{"query": "ORDERS"})
	if got := names(rows, 2); len(got) != 2 {
		t.Errorf("query = %v", got)
	}
	rows, _ = run(t, m, map[string]string{"query": "table/users"})
	if got := names(rows, 2); len(got) != 1 || got[0] != "users" {
		t.Errorf("ARN-style query = %v", got)
	}

	f.backupErr = apiErr{"AccessDeniedException"}
	f.ttlErr = apiErr{"AccessDeniedException"}
	f.failDesc = map[string]bool{"Orders": true}
	rows, _ = run(t, m, nil)
	if len(rows) != 3 {
		t.Fatalf("tolerated failures dropped rows: %v", names(rows, 2))
	}
	if rows[0].Cells[8] != "n/a" || !strings.Contains(rows[0].Detail, "AccessDeniedException") {
		t.Errorf("PITR should be n/a: %v\n%s", rows[0].Cells, rows[0].Detail)
	}
	if rows[1].Cells[3] != "describe failed" || rows[1].Err != nil {
		t.Errorf("describe failure should be a visible non-error row: %v", rows[1].Cells)
	}
}

// ---- RDS ----

type fakeRDS struct {
	instPages    [][]rdstypes.DBInstance
	clusterPages [][]rdstypes.DBCluster
	instErr      error
}

func (f *fakeRDS) DescribeDBInstances(_ context.Context, in *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	if f.instErr != nil {
		return nil, f.instErr
	}
	i := 0
	if in.Marker != nil {
		fmt.Sscanf(*in.Marker, "m%d", &i)
	}
	out := &rds.DescribeDBInstancesOutput{DBInstances: f.instPages[i]}
	if i+1 < len(f.instPages) {
		out.Marker = aws.String(fmt.Sprintf("m%d", i+1))
	}
	return out, nil
}
func (f *fakeRDS) DescribeDBClusters(_ context.Context, in *rds.DescribeDBClustersInput, _ ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error) {
	i := 0
	if in.Marker != nil {
		fmt.Sscanf(*in.Marker, "m%d", &i)
	}
	out := &rds.DescribeDBClustersOutput{DBClusters: f.clusterPages[i]}
	if i+1 < len(f.clusterPages) {
		out.Marker = aws.String(fmt.Sprintf("m%d", i+1))
	}
	return out, nil
}

func dbi(id, engine string, public bool, cluster string) rdstypes.DBInstance {
	i := rdstypes.DBInstance{
		DBInstanceIdentifier: aws.String(id), DBInstanceArn: aws.String("arn:aws:rds:us-east-1:111:db:" + id),
		Engine: aws.String(engine), EngineVersion: aws.String("15.4"), DBInstanceClass: aws.String("db.t3.micro"),
		DBInstanceStatus: aws.String("available"), PubliclyAccessible: aws.Bool(public), StorageEncrypted: aws.Bool(true),
		AllocatedStorage: aws.Int32(20), BackupRetentionPeriod: aws.Int32(7), DeletionProtection: aws.Bool(false),
		Endpoint: &rdstypes.Endpoint{Address: aws.String(id + ".example.rds.amazonaws.com"), Port: aws.Int32(5432)},
	}
	if cluster != "" {
		i.DBClusterIdentifier = aws.String(cluster)
	}
	return i
}

func TestRDS(t *testing.T) {
	f := &fakeRDS{
		instPages: [][]rdstypes.DBInstance{
			{dbi("web-db", "postgres", true, "")},
			{dbi("priv-db", "mysql", false, ""), dbi("aurora-1", "aurora-postgresql", false, "aurora-c")},
		},
		clusterPages: [][]rdstypes.DBCluster{{{
			DBClusterIdentifier: aws.String("aurora-c"), DBClusterArn: aws.String("arn:aws:rds:us-east-1:111:cluster:aurora-c"),
			Engine: aws.String("aurora-postgresql"), Status: aws.String("available"),
			DBClusterMembers: []rdstypes.DBClusterMember{{DBInstanceIdentifier: aws.String("aurora-1"), IsClusterWriter: aws.Bool(true)}},
		}}},
	}
	m := &rdsFind{newClient: func(aws.Config) rdsAPI { return f }}
	rows, _ := run(t, m, nil)
	checkShape(t, m, rows)
	if got := names(rows, 2); len(got) != 4 {
		t.Fatalf("rows = %v", got)
	}
	var member, cluster module.Row
	for _, r := range rows {
		switch r.Cells[2] {
		case "aurora-1":
			member = r
		case "aurora-c":
			cluster = r
		}
	}
	if member.Cells[3] != "instance" || !strings.Contains(member.Detail, "Cluster: aurora-c") {
		t.Errorf("member instance: %v\n%s", member.Cells, member.Detail)
	}
	if cluster.Cells[3] != "cluster" || cluster.Cells[9] != "no" || !strings.Contains(cluster.Detail, "aurora-1 (writer)") {
		t.Errorf("cluster: %v\n%s", cluster.Cells, cluster.Detail)
	}

	rows, _ = run(t, m, map[string]string{"public": "true"})
	if got := names(rows, 2); len(got) != 1 || got[0] != "web-db" {
		t.Errorf("public filter = %v", got)
	}
	rows, _ = run(t, m, map[string]string{"engine": "AURORA"})
	if got := names(rows, 2); len(got) != 2 {
		t.Errorf("engine filter = %v", got)
	}
	rows, _ = run(t, m, map[string]string{"query": "PRIV"})
	if got := names(rows, 2); len(got) != 1 || got[0] != "priv-db" {
		t.Errorf("query filter = %v", got)
	}

	// Public member makes the cluster public.
	f.instPages = [][]rdstypes.DBInstance{{dbi("aurora-1", "aurora-postgresql", true, "aurora-c")}}
	rows, _ = run(t, m, map[string]string{"public": "true"})
	if got := names(rows, 2); len(got) != 2 {
		t.Errorf("public cluster filter = %v", got)
	}
}

func TestRDSMainCallFailureIsVisible(t *testing.T) {
	f := &fakeRDS{instErr: apiErr{"AccessDenied"}}
	m := &rdsFind{newClient: func(aws.Config) rdsAPI { return f }}
	rows, _ := run(t, m, nil)
	if len(rows) != 1 || rows[0].Err == nil || !errors.Is(rows[0].Err, rows[0].Err) || !strings.Contains(rows[0].Err.Error(), "DescribeDBInstances") {
		t.Fatalf("want one visible error row, got %v", rows)
	}
}

// ---- ElastiCache ----

type fakeEC struct {
	pages  [][]ectypes.CacheCluster
	groups []ectypes.ReplicationGroup
	rgErr  error
}

func (f *fakeEC) DescribeCacheClusters(_ context.Context, in *elasticache.DescribeCacheClustersInput, _ ...func(*elasticache.Options)) (*elasticache.DescribeCacheClustersOutput, error) {
	i := 0
	if in.Marker != nil {
		fmt.Sscanf(*in.Marker, "m%d", &i)
	}
	out := &elasticache.DescribeCacheClustersOutput{CacheClusters: f.pages[i]}
	if i+1 < len(f.pages) {
		out.Marker = aws.String(fmt.Sprintf("m%d", i+1))
	}
	return out, nil
}
func (f *fakeEC) DescribeReplicationGroups(context.Context, *elasticache.DescribeReplicationGroupsInput, ...func(*elasticache.Options)) (*elasticache.DescribeReplicationGroupsOutput, error) {
	if f.rgErr != nil {
		return nil, f.rgErr
	}
	return &elasticache.DescribeReplicationGroupsOutput{ReplicationGroups: f.groups}, nil
}

func TestElastiCache(t *testing.T) {
	f := &fakeEC{
		pages: [][]ectypes.CacheCluster{
			{{CacheClusterId: aws.String("sess-001"), Engine: aws.String("redis"), EngineVersion: aws.String("7.0"), CacheNodeType: aws.String("cache.t3.micro"),
				NumCacheNodes: aws.Int32(1), CacheClusterStatus: aws.String("available"), ReplicationGroupId: aws.String("sess"),
				AtRestEncryptionEnabled: aws.Bool(true), TransitEncryptionEnabled: aws.Bool(false)}},
			{{CacheClusterId: aws.String("memc"), Engine: aws.String("memcached"), NumCacheNodes: aws.Int32(2), CacheClusterStatus: aws.String("available"),
				ConfigurationEndpoint: &ectypes.Endpoint{Address: aws.String("memc.cfg.amazonaws.com"), Port: aws.Int32(11211)}}},
		},
		groups: []ectypes.ReplicationGroup{{ReplicationGroupId: aws.String("sess"), Status: aws.String("available"), MemberClusters: []string{"sess-001"}}},
	}
	m := &ecFind{newClient: func(aws.Config) ecAPI { return f }}
	rows, _ := run(t, m, nil)
	checkShape(t, m, rows)
	if got := names(rows, 2); len(got) != 3 {
		t.Fatalf("rows = %v", got)
	}
	if rows[0].Cells[8] != "yes/no" || rows[1].Cells[9] != "memc.cfg.amazonaws.com:11211" {
		t.Errorf("cells wrong: %v %v", rows[0].Cells, rows[1].Cells)
	}
	if rows[2].Cells[3] != "redis" || rows[2].Cells[6] != "1" {
		t.Errorf("replication group row: %v", rows[2].Cells)
	}
	rows, _ = run(t, m, map[string]string{"query": "MEMC"})
	if got := names(rows, 2); len(got) != 1 {
		t.Errorf("query = %v", got)
	}

	f.rgErr = apiErr{"AccessDenied"}
	rows, _ = run(t, m, nil)
	if len(rows) != 2 || !strings.Contains(rows[0].Detail, "DescribeReplicationGroups failed") {
		t.Errorf("replication group failure must not drop clusters: %v", names(rows, 2))
	}
}

func TestRegistered(t *testing.T) {
	want := map[string]bool{"lambda-find": false, "dynamodb-find": false, "rds-find": false, "elasticache-find": false}
	for _, m := range module.All() {
		if _, ok := want[m.ID()]; ok {
			want[m.ID()] = true
			if m.Category() != "Data" {
				t.Errorf("%s category %q", m.ID(), m.Category())
			}
		}
	}
	for id, ok := range want {
		if !ok {
			t.Errorf("%s not registered", id)
		}
	}
}
