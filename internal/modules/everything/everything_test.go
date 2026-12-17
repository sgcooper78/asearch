package everything

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	tagtypes "github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

func TestParseARN(t *testing.T) {
	cases := []struct {
		in                                     string
		part, svc, region, acct, typ, id, tail string
	}{
		{"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc", "aws", "ec2", "us-east-1", "123456789012", "instance", "i-0abc", "i-0abc"},
		{"arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:myfn", "aws-us-gov", "lambda", "us-gov-west-1", "123456789012", "function", "myfn", "myfn"},
		{"arn:aws-cn:rds:cn-north-1:123456789012:db:prod", "aws-cn", "rds", "cn-north-1", "123456789012", "db", "prod", "prod"},
		{"arn:aws:s3:::my-bucket", "aws", "s3", "", "", "bucket", "my-bucket", "my-bucket"},
		{"arn:aws:s3:::my-bucket/a/b.txt", "aws", "s3", "", "", "object", "my-bucket/a/b.txt", "b.txt"},
		{"arn:aws:iam::123456789012:role/svc/MyRole", "aws", "iam", "", "123456789012", "role", "svc/MyRole", "MyRole"},
		{"arn:aws:sns:us-east-1:123456789012:topic", "aws", "sns", "us-east-1", "123456789012", "", "topic", "topic"},
	}
	for _, c := range cases {
		a, err := ParseARN(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if a.Partition != c.part || a.Service != c.svc || a.Region != c.region || a.Account != c.acct ||
			a.ResourceType != c.typ || a.ResourceID != c.id || a.Tail() != c.tail {
			t.Errorf("%s: got %+v", c.in, a)
		}
	}
	for _, bad := range []string{"", "i-123", "arn:aws:ec2", "arn:aws:ec2:us-east-1:1:", "foo:aws:ec2:r:a:x"} {
		if _, err := ParseARN(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestDefaultRegionFor(t *testing.T) {
	if defaultRegionFor("aws") != "us-east-1" || defaultRegionFor("aws-cn") != "cn-north-1" || defaultRegionFor("aws-us-gov") != "us-gov-west-1" {
		t.Fatal("wrong default region")
	}
}

// fakeTag serves pages of mappings and records inputs.
type fakeTag struct {
	mu     *sync.Mutex
	inputs *[]resourcegroupstaggingapi.GetResourcesInput
	region string
}

func tm(arn string, kv ...string) tagtypes.ResourceTagMapping {
	m := tagtypes.ResourceTagMapping{ResourceARN: aws.String(arn)}
	for i := 0; i < len(kv); i += 2 {
		m.Tags = append(m.Tags, tagtypes.Tag{Key: aws.String(kv[i]), Value: aws.String(kv[i+1])})
	}
	return m
}

func (f fakeTag) GetResources(_ context.Context, in *resourcegroupstaggingapi.GetResourcesInput, _ ...func(*resourcegroupstaggingapi.Options)) (*resourcegroupstaggingapi.GetResourcesOutput, error) {
	f.mu.Lock()
	*f.inputs = append(*f.inputs, *in)
	f.mu.Unlock()
	if in.PaginationToken == nil {
		return &resourcegroupstaggingapi.GetResourcesOutput{PaginationToken: aws.String("p2"), ResourceTagMappingList: []tagtypes.ResourceTagMapping{
			tm("arn:aws:ec2:"+f.region+":111111111111:instance/i-0abc", "Name", "web", "env", "prod"),
			tm("arn:aws:s3:::bucket-one", "owner", "Team-Blue"),
		}}, nil
	}
	return &resourcegroupstaggingapi.GetResourcesOutput{ResourceTagMappingList: []tagtypes.ResourceTagMapping{
		tm("arn:aws:lambda:"+f.region+":111111111111:function:fn1", "env", "dev"),
	}}, nil
}

func newFake() (func(aws.Config) taggingAPI, *[]resourcegroupstaggingapi.GetResourcesInput) {
	var mu sync.Mutex
	var ins []resourcegroupstaggingapi.GetResourcesInput
	return func(c aws.Config) taggingAPI { return fakeTag{mu: &mu, inputs: &ins, region: c.Region} }, &ins
}

func drain(t *testing.T, ch <-chan module.Row) (data []module.Row, all []module.Row) {
	t.Helper()
	for r := range ch {
		all = append(all, r)
		if !r.Summary && r.Err == nil && r.Cells[0] != "NOTE" && r.Cells[0] != "WARNING" {
			data = append(data, r)
		}
	}
	if len(all) == 0 || !all[len(all)-1].Summary {
		t.Fatalf("summary must be last: %v", all)
	}
	return
}

var accts = []awsx.Account{{ID: "111111111111", Name: "a"}, {ID: "222222222222", Name: "b"}}

func TestTagSearchValidation(t *testing.T) {
	s := &tagSearch{newTagging: func(aws.Config) taggingAPI { return nil }}
	if _, err := s.Run(context.Background(), awsx.Env{Accounts: accts, Regions: []string{"us-east-1"}, Configs: cf{}}, map[string]string{"query": "  "}); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("want validation error, got %v", err)
	}
}

func TestBuildInput(t *testing.T) {
	in := buildInput("env", "prod", "EC2:instance")
	if len(in.TagFilters) != 1 || *in.TagFilters[0].Key != "env" || len(in.TagFilters[0].Values) != 1 || in.TagFilters[0].Values[0] != "prod" {
		t.Fatalf("bad TagFilters %+v", in.TagFilters)
	}
	if len(in.ResourceTypeFilters) != 1 || in.ResourceTypeFilters[0] != "ec2:instance" {
		t.Fatalf("bad type filter %v", in.ResourceTypeFilters)
	}
	in = buildInput("env", "", "lambda")
	if len(in.TagFilters[0].Values) != 0 || in.ResourceTypeFilters[0] != "lambda" {
		t.Fatalf("bad input %+v", in)
	}
	if in := buildInput("", "x", ""); len(in.TagFilters) != 0 {
		t.Fatal("tag_value alone must not be a server filter")
	}
}

func TestTagSearchMatchingAndPagination(t *testing.T) {
	run := func(p map[string]string) ([]module.Row, *[]resourcegroupstaggingapi.GetResourcesInput) {
		nf, ins := newFake()
		s := &tagSearch{newTagging: nf}
		ch, err := s.Run(context.Background(), awsx.Env{Accounts: accts[:1], Regions: []string{"us-east-1"}, Configs: cf{}}, p)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := drain(t, ch)
		return d, ins
	}
	// query on ARN
	d, ins := run(map[string]string{"query": "FN1"})
	if len(d) != 1 || d[0].Cells[2] != "lambda" || d[0].Cells[3] != "function" || d[0].Cells[4] != "fn1" {
		t.Fatalf("arn match: %v", d)
	}
	if len(*ins) != 2 || (*ins)[1].PaginationToken == nil {
		t.Fatalf("must paginate: %d calls", len(*ins))
	}
	// query on tag value
	d, _ = run(map[string]string{"query": "team-blue"})
	if len(d) != 1 || d[0].Cells[2] != "s3" || d[0].Cells[3] != "bucket" {
		t.Fatalf("tag value match: %v", d)
	}
	// tag_value alone is client-side
	d, ins = run(map[string]string{"tag_value": "prod"})
	if len(d) != 1 || d[0].Cells[4] != "web" || d[0].Cells[6] != "2" {
		t.Fatalf("tag_value: %v", d)
	}
	if len((*ins)[0].TagFilters) != 0 {
		t.Fatal("tag_value alone sent server-side")
	}
	if !strings.Contains(d[0].Detail, "env = prod") || !strings.Contains(d[0].Detail, "Name = web") {
		t.Fatalf("detail: %s", d[0].Detail)
	}
	// tag_key + service: server-side, no client filtering (3 results)
	d, ins = run(map[string]string{"tag_key": "env", "tag_value": "prod", "service": "ec2"})
	if len(d) != 3 || (*ins)[0].TagFilters[0].Values[0] != "prod" || (*ins)[0].ResourceTypeFilters[0] != "ec2" {
		t.Fatalf("server-side filters: %v %+v", len(d), (*ins)[0])
	}
}

func TestArnLookupFullARN(t *testing.T) {
	nf, ins := newFake()
	s := &arnLookup{newTagging: nf}
	arn := "arn:aws:ec2:eu-west-1:222222222222:instance/i-0abc"
	env := awsx.Env{Accounts: accts, Regions: []string{"us-east-1", "eu-west-1", "ap-south-1"}, Configs: cf{}}
	ch, err := s.Run(context.Background(), env, map[string]string{"query": arn})
	if err != nil {
		t.Fatal(err)
	}
	d, all := drain(t, ch)
	if all[0].Account.ID != "222222222222" || all[0].Cells[0] != "222222222222" || all[0].Cells[1] != "eu-west-1" || all[0].Cells[5] != arn {
		t.Fatalf("first row must be parsed ARN: %v", all[0])
	}
	if len(d) < 1 {
		t.Fatal("no data rows")
	}
	// only one account x one region, using ResourceARNList, no client filter
	if len(*ins) != 2 { // 1 target x 2 pages
		t.Fatalf("expected 2 calls (one target, 2 pages), got %d", len(*ins))
	}
	for _, in := range *ins {
		if len(in.ResourceARNList) != 1 || in.ResourceARNList[0] != arn {
			t.Fatalf("ResourceARNList: %+v", in)
		}
	}
}

func TestArnLookupAccountNotSelected(t *testing.T) {
	nf, ins := newFake()
	s := &arnLookup{newTagging: nf}
	ch, err := s.Run(context.Background(), awsx.Env{Accounts: accts, Regions: []string{"us-east-1"}, Configs: cf{}},
		map[string]string{"query": "arn:aws:sqs:us-east-1:999999999999:q"})
	if err != nil {
		t.Fatal(err)
	}
	_, all := drain(t, ch)
	if len(all) != 3 || all[1].Cells[0] != "NOTE" || !strings.Contains(all[1].Cells[1], "999999999999") || len(*ins) != 0 {
		t.Fatalf("rows=%v calls=%d", all, len(*ins))
	}
}

func TestArnLookupGlobalARNUsesDefaultRegion(t *testing.T) {
	nf, ins := newFake()
	s := &arnLookup{newTagging: nf}
	ch, err := s.Run(context.Background(), awsx.Env{Accounts: accts, Regions: []string{"eu-west-1", "ap-south-1"}, Configs: cf{}},
		map[string]string{"query": "arn:aws-cn:iam::111111111111:role/x"})
	if err != nil {
		t.Fatal(err)
	}
	_, all := drain(t, ch)
	if all[0].Cells[1] != "(global)" || len(*ins) != 2 {
		t.Fatalf("rows=%v calls=%d", all[0].Cells, len(*ins))
	}
	if !strings.Contains(all[len(all)-1].Cells[1], "1 regions") {
		t.Fatalf("expected a single region: %s", all[len(all)-1].Cells[1])
	}
}

func TestArnLookupBareID(t *testing.T) {
	nf, ins := newFake()
	s := &arnLookup{newTagging: nf}
	env := awsx.Env{Accounts: accts, Regions: []string{"us-east-1", "eu-west-1"}, Configs: cf{}}
	ch, err := s.Run(context.Background(), env, map[string]string{"query": "I-0ABC"})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := drain(t, ch)
	if len(d) != 4 { // 2 accounts x 2 regions, one match each
		t.Fatalf("got %d rows", len(d))
	}
	for _, in := range *ins {
		if len(in.ResourceARNList) != 0 {
			t.Fatal("bare ID must not use ResourceARNList")
		}
	}
	// 12-digit account restricts accounts
	nf, ins = newFake()
	s = &arnLookup{newTagging: nf}
	ch, _ = s.Run(context.Background(), env, map[string]string{"query": "222222222222"})
	d, _ = drain(t, ch)
	if len(d) != 0 && len(*ins) != 4 { // 1 account x 2 regions x 2 pages
		t.Fatalf("calls=%d", len(*ins))
	}
	if _, err := s.Run(context.Background(), env, map[string]string{"query": ""}); err == nil {
		t.Fatal("empty query must error")
	}
	if _, err := s.Run(context.Background(), env, map[string]string{"query": "arn:bogus"}); err == nil {
		t.Fatal("bad arn must error")
	}
}

// ---- EKS / ECS

type fakeEKS struct{}

func (fakeEKS) ListClusters(_ context.Context, in *eks.ListClustersInput, _ ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	if in.NextToken == nil {
		return &eks.ListClustersOutput{Clusters: []string{"prod-k8s"}, NextToken: aws.String("n")}, nil
	}
	return &eks.ListClustersOutput{Clusters: []string{"dev-k8s"}}, nil
}

func (fakeEKS) DescribeCluster(_ context.Context, in *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	return &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{
		Name: in.Name, Status: ekstypes.ClusterStatusActive, Version: aws.String("1.30"), Endpoint: aws.String("https://x"),
		ResourcesVpcConfig: &ekstypes.VpcConfigResponse{PublicAccessCidrs: []string{"0.0.0.0/0"}, EndpointPublicAccess: true},
		Identity:           &ekstypes.Identity{Oidc: &ekstypes.OIDC{Issuer: aws.String("https://oidc/x")}},
		Logging:            &ekstypes.Logging{ClusterLogging: []ekstypes.LogSetup{{Enabled: aws.Bool(true), Types: []ekstypes.LogType{"api"}}}},
	}}, nil
}

type fakeECS struct{ described *[]int }

func (fakeECS) ListClusters(_ context.Context, in *ecs.ListClustersInput, _ ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return &ecs.ListClustersOutput{ClusterArns: []string{"arn:aws:ecs:us-east-1:111111111111:cluster/prod-ecs", "arn:aws:ecs:us-east-1:111111111111:cluster/other"}}, nil
}

func (f fakeECS) DescribeClusters(_ context.Context, in *ecs.DescribeClustersInput, _ ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error) {
	*f.described = append(*f.described, len(in.Clusters))
	var cl []ecstypes.Cluster
	for _, a := range in.Clusters {
		cl = append(cl, ecstypes.Cluster{ClusterName: aws.String(arnTail(a)), ClusterArn: aws.String(a), Status: aws.String("ACTIVE"),
			ActiveServicesCount: 3, RunningTasksCount: 5, CapacityProviders: []string{"FARGATE"}})
	}
	return &ecs.DescribeClustersOutput{Clusters: cl}, nil
}

func TestEksEcs(t *testing.T) {
	var desc []int
	s := &eksEcs{newEKS: func(aws.Config) eksAPI { return fakeEKS{} }, newECS: func(aws.Config) ecsAPI { return fakeECS{&desc} }}
	ch, err := s.Run(context.Background(), awsx.Env{Accounts: accts[:1], Regions: []string{"us-east-1"}, Configs: cf{}}, map[string]string{"query": "PROD"})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := drain(t, ch)
	if len(d) != 2 {
		t.Fatalf("rows: %v", d)
	}
	if d[0].Cells[2] != "eks" || d[0].Cells[3] != "prod-k8s" || d[0].Cells[5] != "1.30" {
		t.Fatalf("eks row %v", d[0].Cells)
	}
	for _, want := range []string{"0.0.0.0/0", "https://oidc/x", "api enabled=true"} {
		if !strings.Contains(d[0].Detail, want) {
			t.Errorf("eks detail missing %q: %s", want, d[0].Detail)
		}
	}
	if d[1].Cells[2] != "ecs" || d[1].Cells[3] != "prod-ecs" || d[1].Cells[7] != "FARGATE" || len(desc) != 1 || desc[0] != 1 {
		t.Fatalf("ecs row %v desc=%v", d[1].Cells, desc)
	}
}
