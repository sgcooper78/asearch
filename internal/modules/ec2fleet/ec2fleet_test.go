package ec2fleet

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

func env(regions ...string) awsx.Env {
	return awsx.Env{Accounts: []awsx.Account{{ID: "111", Name: "a"}, {ID: "222", Name: "b"}}, Regions: regions, Configs: cf{}}
}

func collect(t *testing.T, ch <-chan module.Row, err error) []module.Row {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var out []module.Row
	for r := range ch {
		out = append(out, r)
	}
	if len(out) == 0 || !out[len(out)-1].Summary {
		t.Fatalf("summary must be last: %v", out)
	}
	return out
}

func inst(id, name, typ, state string) ec2types.Instance {
	i := ec2types.Instance{InstanceId: aws.String(id), InstanceType: ec2types.InstanceType(typ), State: &ec2types.InstanceState{Name: ec2types.InstanceStateName(state)}}
	if name != "" {
		i.Tags = []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String(name)}}
	}
	return i
}

type fakeInst struct{}

func (fakeInst) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	if in.NextToken == nil {
		return &ec2.DescribeInstancesOutput{NextToken: aws.String("n"), Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{
			inst("i-1", "web1", "m5.large", "running"), inst("i-2", "web2", "m5.large", "running"), inst("i-3", "db", "c6i.large", "stopped")}}}}, nil
	}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{
		inst("i-4", "w", "m5.xlarge", "running"), inst("i-5", "gone", "m5.large", "terminated")}}}}, nil
}

func runInv(t *testing.T, params map[string]string, regions ...string) []module.Row {
	m := &inventory{list: params["view"] == "list", newEC2: func(aws.Config) instancesAPI { return fakeInst{} }}
	ch, err := m.Run(context.Background(), env(regions...), params)
	return collect(t, ch, err)
}

func TestInventorySummaryAndTotals(t *testing.T) {
	rows := runInv(t, map[string]string{}, "us-east-1")
	// 2 accounts x 1 region: per target m5.large/running=2, m5.xlarge/running=1, c6i.large/stopped=1; terminated excluded.
	var tot, data int
	seenAll := false
	for i, r := range rows[:len(rows)-1] {
		if r.Cells[0] == "ALL" {
			seenAll = true
			if r.Cells[2] == "m5.large" && r.Cells[4] != "4" {
				t.Fatalf("m5.large total %v", r.Cells)
			}
			tot++
			continue
		}
		if seenAll {
			t.Fatalf("data row %d after ALL rows", i)
		}
		data++
	}
	if data != 6 || tot != 3 {
		t.Fatalf("data=%d tot=%d", data, tot)
	}
	if rows[0].Cells[5] == "" || rows[0].Detail == "" {
		t.Fatalf("%+v", rows[0])
	}
}

func TestInventoryTypeWildcardAndState(t *testing.T) {
	rows := runInv(t, map[string]string{"type": "m5.*", "state": "all", "view": "list"}, "us-east-1")
	if len(rows)-1 != 8 { // i-1,2,4,5 x 2 accounts
		t.Fatalf("%d", len(rows)-1)
	}
	rows = runInv(t, map[string]string{"state": "stopped", "view": "list"}, "us-east-1")
	if len(rows)-1 != 2 || rows[0].Cells[2] != "i-3" {
		t.Fatalf("%v", rows)
	}
	rows = runInv(t, map[string]string{"type": "c6i.large,m5.xlarge", "view": "list", "query": "DB"}, "us-east-1")
	if len(rows)-1 != 2 {
		t.Fatalf("%v", rows)
	}
}

func TestInventoryListNoALL(t *testing.T) {
	rows := runInv(t, map[string]string{"view": "list"}, "us-east-1")
	for _, r := range rows {
		if r.Cells[0] == "ALL" {
			t.Fatal("ALL rows only in summary view")
		}
	}
}

func TestInventoryValidation(t *testing.T) {
	m := &inventory{newEC2: func(aws.Config) instancesAPI { return fakeInst{} }}
	for _, p := range []map[string]string{{"state": "sleeping"}, {"tag": "noequals"}} {
		if _, err := m.Run(context.Background(), env("us-east-1"), p); err == nil {
			t.Errorf("%v: want error", p)
		}
	}
}

type fakeVol struct{}

func (fakeVol) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	mk := func(id string, size int32, state string, enc bool) ec2types.Volume {
		return ec2types.Volume{VolumeId: aws.String(id), Size: aws.Int32(size), State: ec2types.VolumeState(state), Encrypted: aws.Bool(enc), CreateTime: aws.Time(time.Now().Add(-48 * time.Hour)),
			Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("n-" + id)}}}
	}
	if in.NextToken == nil {
		return &ec2.DescribeVolumesOutput{NextToken: aws.String("x"), Volumes: []ec2types.Volume{mk("vol-1", 10, "available", true), mk("vol-2", 100, "in-use", false)}}, nil
	}
	return &ec2.DescribeVolumesOutput{Volumes: []ec2types.Volume{mk("vol-3", 500, "available", false)}}, nil
}

func runEBS(t *testing.T, params map[string]string) []module.Row {
	m := &ebsVolumes{newEC2: func(aws.Config) volumesAPI { return fakeVol{} }}
	ch, err := m.Run(context.Background(), env("us-east-1"), params)
	return collect(t, ch, err)
}

func TestEBSFilters(t *testing.T) {
	if n := len(runEBS(t, nil)) - 1; n != 6 { // pagination: 3 vols x 2 accounts
		t.Fatalf("%d", n)
	}
	if n := len(runEBS(t, map[string]string{"unencrypted": "true"})) - 1; n != 4 {
		t.Fatalf("%d", n)
	}
	if n := len(runEBS(t, map[string]string{"state": "available", "min_size_gb": "50"})) - 1; n != 2 {
		t.Fatalf("%d", n)
	}
	rows := runEBS(t, map[string]string{"query": "VOL-2"})
	if len(rows)-1 != 2 || rows[0].Cells[10] != "2" || !strings.Contains(rows[0].Detail, "KMS key") {
		t.Fatalf("%+v", rows[0])
	}
}

func TestEBSValidation(t *testing.T) {
	m := &ebsVolumes{newEC2: func(aws.Config) volumesAPI { return fakeVol{} }}
	for _, p := range []map[string]string{{"state": "x"}, {"unencrypted": "maybe"}, {"min_size_gb": "-1"}, {"min_size_gb": "abc"}} {
		if _, err := m.Run(context.Background(), env("us-east-1"), p); err == nil {
			t.Errorf("%v: want error", p)
		}
	}
}

type fakeELB struct{}

func (fakeELB) DescribeLoadBalancers(_ context.Context, in *elbv2.DescribeLoadBalancersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	mk := func(n string) elbtypes.LoadBalancer {
		return elbtypes.LoadBalancer{LoadBalancerName: aws.String(n), LoadBalancerArn: aws.String("arn:aws:elasticloadbalancing:x:1:loadbalancer/app/" + n + "/1"),
			DNSName: aws.String(n + ".elb.amazonaws.com"), Type: elbtypes.LoadBalancerTypeEnumApplication, SecurityGroups: []string{"sg-1"},
			State: &elbtypes.LoadBalancerState{Code: elbtypes.LoadBalancerStateEnumActive}}
	}
	if in.Marker == nil {
		return &elbv2.DescribeLoadBalancersOutput{NextMarker: aws.String("m"), LoadBalancers: []elbtypes.LoadBalancer{mk("front"), mk("api")}}, nil
	}
	return &elbv2.DescribeLoadBalancersOutput{LoadBalancers: []elbtypes.LoadBalancer{mk("batch")}}, nil
}

func TestELB(t *testing.T) {
	m := &elbFind{newELB: func(aws.Config) elbAPI { return fakeELB{} }}
	ch, err := m.Run(context.Background(), env("us-east-1"), map[string]string{})
	if n := len(collect(t, ch, err)) - 1; n != 6 {
		t.Fatalf("%d", n)
	}
	ch, err = m.Run(context.Background(), env("us-east-1"), map[string]string{"query": "BATCH.elb"})
	rows := collect(t, ch, err)
	if len(rows)-1 != 2 || rows[0].Cells[2] != "batch" || !strings.Contains(rows[0].Detail, "sg-1") {
		t.Fatalf("%+v", rows)
	}
}

func TestInventoryIsTwoModulesWithCleanColumns(t *testing.T) {
	sum, lst := &inventory{}, &inventory{list: true}
	if sum.ID() != "ec2-inventory" || lst.ID() != "ec2-instances" || sum.ID() == lst.ID() {
		t.Fatal("ids")
	}
	if len(sum.Columns()) != 6 || len(lst.Columns()) != 12 {
		t.Fatalf("columns %d/%d", len(sum.Columns()), len(lst.Columns()))
	}
	for _, c := range append(sum.Columns(), lst.Columns()...) {
		if strings.Contains(c, "/") {
			t.Fatalf("column %q mixes two meanings", c)
		}
	}
	for _, p := range sum.Params() {
		if p.Key == "view" {
			t.Fatal("view param should be gone")
		}
	}
}
