package opsfind

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	astypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	logtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	cbtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/aws/aws-sdk-go-v2/service/codepipeline"
	cptypes "github.com/aws/aws-sdk-go-v2/service/codepipeline/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	ostypes "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/aws/aws-sdk-go-v2/service/redshift"
	rstypes "github.com/aws/aws-sdk-go-v2/service/redshift/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

func env() awsx.Env {
	return awsx.Env{Accounts: []awsx.Account{{ID: "111", Name: "a"}}, Regions: []string{"us-east-1"}, Configs: cf{}}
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

func run(t *testing.T, m module.Module, params map[string]string) []module.Row {
	t.Helper()
	ch, err := m.Run(context.Background(), env(), params)
	return collect(t, ch, err)
}

func data(rows []module.Row) []module.Row { return rows[:len(rows)-1] }

func checkShape(t *testing.T, m module.Module, rows []module.Row) {
	t.Helper()
	for _, r := range data(rows) {
		if len(r.Cells) != len(m.Columns()) {
			t.Fatalf("%s: %d cells vs %d columns", m.ID(), len(r.Cells), len(m.Columns()))
		}
		if r.Err == nil && r.Detail == "" {
			t.Fatalf("%s: row without detail %v", m.ID(), r.Cells)
		}
	}
}

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

// ---- cw-alarms

type fakeCW struct{ pages int }

func (f *fakeCW) DescribeAlarms(_ context.Context, in *cloudwatch.DescribeAlarmsInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.DescribeAlarmsOutput, error) {
	f.pages++
	if len(in.AlarmTypes) != 2 {
		return nil, fmt.Errorf("want both alarm types")
	}
	if in.NextToken == nil {
		return &cloudwatch.DescribeAlarmsOutput{NextToken: aws.String("n"), MetricAlarms: []cwtypes.MetricAlarm{
			{AlarmName: aws.String("cpu-high"), StateValue: cwtypes.StateValueAlarm, Namespace: aws.String("AWS/EC2"), MetricName: aws.String("CPU"), Threshold: aws.Float64(80),
				ComparisonOperator: cwtypes.ComparisonOperatorGreaterThanThreshold, AlarmActions: []string{"arn:sns:x"}},
			{AlarmName: aws.String("disk"), StateValue: cwtypes.StateValueOk, Namespace: aws.String("CW"), MetricName: aws.String("Disk")},
		}}, nil
	}
	return &cloudwatch.DescribeAlarmsOutput{CompositeAlarms: []cwtypes.CompositeAlarm{
		{AlarmName: aws.String("combo"), StateValue: cwtypes.StateValueAlarm, AlarmRule: aws.String("ALARM(cpu-high)")},
	}}, nil
}

func TestCWAlarms(t *testing.T) {
	f := &fakeCW{}
	m := &cwAlarms{newCW: func(aws.Config) alarmsAPI { return f }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 3 || f.pages != 2 {
		t.Fatalf("rows=%d pages=%d", len(data(rows)), f.pages)
	}
	if r := run(t, m, map[string]string{"state": "alarm"}); len(data(r)) != 2 {
		t.Fatalf("state filter: %v", r)
	}
	r := run(t, m, map[string]string{"no_actions": "true"})
	if len(data(r)) != 2 {
		t.Fatalf("no_actions: %v", r)
	}
	if r := run(t, m, map[string]string{"query": "COMBO"}); len(data(r)) != 1 || r[0].Cells[4] != "composite" {
		t.Fatalf("query: %v", r)
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"state": "bad"}); err == nil {
		t.Fatal("want error")
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"no_actions": "x"}); err == nil {
		t.Fatal("want error")
	}
}

// ---- log-groups

type fakeLogs struct{}

func (fakeLogs) DescribeLogGroups(_ context.Context, in *cloudwatchlogs.DescribeLogGroupsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.DescribeLogGroupsOutput, error) {
	if in.NextToken == nil {
		return &cloudwatchlogs.DescribeLogGroupsOutput{NextToken: aws.String("n"), LogGroups: []logtypes.LogGroup{
			{LogGroupName: aws.String("/app/a"), StoredBytes: aws.Int64(2 * gb), LogGroupClass: logtypes.LogGroupClassStandard, CreationTime: aws.Int64(1700000000000)},
			{LogGroupName: aws.String("/app/b"), StoredBytes: aws.Int64(gb / 2), RetentionInDays: aws.Int32(30), LogGroupClass: logtypes.LogGroupClassStandard},
		}}, nil
	}
	return &cloudwatchlogs.DescribeLogGroupsOutput{LogGroups: []logtypes.LogGroup{
		{LogGroupName: aws.String("/aws/lambda/c"), StoredBytes: aws.Int64(gb), LogGroupClass: logtypes.LogGroupClassInfrequentAccess},
	}}, nil
}

func TestLogGroups(t *testing.T) {
	m := &logGroups{newLogs: func(aws.Config) logsAPI { return fakeLogs{} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 3 {
		t.Fatalf("%v", rows)
	}
	if !strings.Contains(rows[len(rows)-1].Detail, "3.50 GB across 3 groups") {
		t.Fatalf("summary: %q", rows[len(rows)-1].Detail)
	}
	if r := run(t, m, map[string]string{"no_retention": "true"}); len(data(r)) != 2 {
		t.Fatalf("no_retention: %v", r)
	}
	r := run(t, m, map[string]string{"min_stored_gb": "1"})
	if len(data(r)) != 2 || !strings.Contains(r[len(r)-1].Detail, "3.00 GB") {
		t.Fatalf("min: %v", r)
	}
	if r := run(t, m, map[string]string{"class": "infrequent_access"}); len(data(r)) != 1 || data(r)[0].Cells[2] != "/aws/lambda/c" {
		t.Fatalf("class: %v", r)
	}
	if r := run(t, m, map[string]string{"query": "APP/B"}); len(data(r)) != 1 || data(r)[0].Cells[3] != "30" {
		t.Fatalf("query: %v", r)
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"class": "nope"}); err == nil {
		t.Fatal("want error")
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"min_stored_gb": "-1"}); err == nil {
		t.Fatal("want error")
	}
}

// ---- asg-find

type fakeASG struct{}

func (fakeASG) DescribeAutoScalingGroups(_ context.Context, in *autoscaling.DescribeAutoScalingGroupsInput, _ ...func(*autoscaling.Options)) (*autoscaling.DescribeAutoScalingGroupsOutput, error) {
	if in.NextToken == nil {
		return &autoscaling.DescribeAutoScalingGroupsOutput{NextToken: aws.String("n"), AutoScalingGroups: []astypes.AutoScalingGroup{
			{AutoScalingGroupName: aws.String("web"), MinSize: aws.Int32(1), MaxSize: aws.Int32(4), DesiredCapacity: aws.Int32(2), Instances: []astypes.Instance{{}, {}},
				LaunchTemplate: &astypes.LaunchTemplateSpecification{LaunchTemplateName: aws.String("lt-web"), Version: aws.String("$Latest")}, AvailabilityZones: []string{"a", "b"}, HealthCheckType: aws.String("ELB")},
		}}, nil
	}
	return &autoscaling.DescribeAutoScalingGroupsOutput{AutoScalingGroups: []astypes.AutoScalingGroup{
		{AutoScalingGroupName: aws.String("idle"), DesiredCapacity: aws.Int32(0), LaunchConfigurationName: aws.String("old-lc")},
	}}, nil
}

func TestASG(t *testing.T) {
	m := &asgFind{newASG: func(aws.Config) asgAPI { return fakeASG{} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 2 || rows[0].Cells[7] != "lt:lt-web@$Latest" || rows[1].Cells[7] != "lc:old-lc" {
		t.Fatalf("%v", rows)
	}
	if r := run(t, m, map[string]string{"min_size_zero": "true"}); len(data(r)) != 1 || data(r)[0].Cells[2] != "idle" {
		t.Fatalf("zero: %v", r)
	}
	if r := run(t, m, map[string]string{"query": "WEB"}); len(data(r)) != 1 {
		t.Fatalf("query: %v", r)
	}
}

// ---- snapshots-amis

type fakeSnaps struct {
	imagesErr, snapsErr error
}

func (f fakeSnaps) DescribeImages(_ context.Context, in *ec2.DescribeImagesInput, _ ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error) {
	if f.imagesErr != nil {
		return nil, f.imagesErr
	}
	if len(in.Owners) != 1 || in.Owners[0] != "self" {
		return nil, fmt.Errorf("owners must be self")
	}
	if in.NextToken == nil {
		return &ec2.DescribeImagesOutput{NextToken: aws.String("n")}, nil
	}
	old := time.Now().AddDate(0, 0, -100).UTC().Format(time.RFC3339)
	return &ec2.DescribeImagesOutput{Images: []ec2types.Image{{ImageId: aws.String("ami-1"), Name: aws.String("golden"), CreationDate: aws.String(old),
		BlockDeviceMappings: []ec2types.BlockDeviceMapping{{Ebs: &ec2types.EbsBlockDevice{SnapshotId: aws.String("snap-ref"), VolumeSize: aws.Int32(8)}}}}}}, nil
}

func (f fakeSnaps) DescribeSnapshots(_ context.Context, in *ec2.DescribeSnapshotsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error) {
	if f.snapsErr != nil {
		return nil, f.snapsErr
	}
	if len(in.OwnerIds) != 1 || in.OwnerIds[0] != "self" {
		return nil, fmt.Errorf("owners must be self")
	}
	old := time.Now().AddDate(0, 0, -200)
	newer := time.Now().AddDate(0, 0, -2)
	if in.NextToken == nil {
		return &ec2.DescribeSnapshotsOutput{NextToken: aws.String("n"), Snapshots: []ec2types.Snapshot{
			{SnapshotId: aws.String("snap-ref"), StartTime: &old, VolumeSize: aws.Int32(8), Description: aws.String("for ami")},
		}}, nil
	}
	return &ec2.DescribeSnapshotsOutput{Snapshots: []ec2types.Snapshot{
		{SnapshotId: aws.String("snap-orphan"), StartTime: &old, VolumeSize: aws.Int32(100), Description: aws.String("backup")},
		{SnapshotId: aws.String("snap-new"), StartTime: &newer, VolumeSize: aws.Int32(1), Description: aws.String("fresh")},
	}}, nil
}

func TestSnapshotsAMIs(t *testing.T) {
	m := &snapshotsAMIs{newEC2: func(aws.Config) snapsAPI { return fakeSnaps{} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 4 {
		t.Fatalf("%v", rows)
	}
	byID := map[string]module.Row{}
	for _, r := range data(rows) {
		byID[r.Cells[3]] = r
	}
	if byID["snap-ref"].Cells[9] != "yes: ami-1" || byID["snap-orphan"].Cells[9] != "no" {
		t.Fatalf("refs: %v", byID)
	}
	if r := run(t, m, map[string]string{"kind": "ami"}); len(data(r)) != 1 {
		t.Fatalf("ami: %v", r)
	}
	if r := run(t, m, map[string]string{"kind": "snapshot", "older_than_days": "30"}); len(data(r)) != 2 {
		t.Fatalf("older: %v", r)
	}
	r := run(t, m, map[string]string{"unused": "true", "older_than_days": "30"})
	if len(data(r)) != 1 || data(r)[0].Cells[3] != "snap-orphan" {
		t.Fatalf("unused: %v", r)
	}
	if r := run(t, m, map[string]string{"query": "GOLDEN"}); len(data(r)) != 1 {
		t.Fatalf("query: %v", r)
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"kind": "volume"}); err == nil {
		t.Fatal("want error")
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"kind": "ami", "unused": "true"}); err == nil {
		t.Fatal("want error")
	}
}

func TestSnapshotsDeniedImages(t *testing.T) {
	m := &snapshotsAMIs{newEC2: func(aws.Config) snapsAPI { return fakeSnaps{imagesErr: apiErr{"UnauthorizedOperation"}} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	var sn, notes int
	for _, r := range data(rows) {
		if r.Err != nil {
			t.Fatalf("unexpected error row %v", r)
		}
		if r.Cells[3] == "n/a" {
			notes++
		} else if r.Cells[9] == "n/a" {
			sn++
		}
	}
	if sn != 3 || notes != 1 {
		t.Fatalf("snaps=%d notes=%d %v", sn, notes, rows)
	}
	// unused cannot be computed without images: visible error row, not wrong data.
	rows = run(t, m, map[string]string{"unused": "true"})
	if len(data(rows)) != 1 || data(rows)[0].Err == nil {
		t.Fatalf("%v", rows)
	}
}

func TestSnapshotsDeniedSnapshotsKeepsAMIs(t *testing.T) {
	m := &snapshotsAMIs{newEC2: func(aws.Config) snapsAPI { return fakeSnaps{snapsErr: apiErr{"UnauthorizedOperation"}} }}
	rows := data(run(t, m, nil))
	if len(rows) != 2 || rows[0].Cells[2] != "ami" || rows[1].Cells[3] != "n/a" {
		t.Fatalf("%v", rows)
	}
}

// ---- analytics-find

type fakeOS struct {
	batches  [][]string
	descDeny bool
	nDomains int
}

func (f *fakeOS) ListDomainNames(context.Context, *opensearch.ListDomainNamesInput, ...func(*opensearch.Options)) (*opensearch.ListDomainNamesOutput, error) {
	var out []ostypes.DomainInfo
	for i := 0; i < f.nDomains; i++ {
		out = append(out, ostypes.DomainInfo{DomainName: aws.String(fmt.Sprintf("dom%02d", i))})
	}
	return &opensearch.ListDomainNamesOutput{DomainNames: out}, nil
}

func (f *fakeOS) DescribeDomains(_ context.Context, in *opensearch.DescribeDomainsInput, _ ...func(*opensearch.Options)) (*opensearch.DescribeDomainsOutput, error) {
	f.batches = append(f.batches, in.DomainNames)
	if f.descDeny {
		return nil, apiErr{"AccessDeniedException"}
	}
	var out []ostypes.DomainStatus
	for i, n := range in.DomainNames {
		d := ostypes.DomainStatus{DomainName: aws.String(n), EngineVersion: aws.String("OpenSearch_2.11"), Endpoint: aws.String(n + ".es"),
			ClusterConfig:           &ostypes.ClusterConfig{InstanceType: ostypes.OpenSearchPartitionInstanceTypeM5LargeSearch, InstanceCount: aws.Int32(3)},
			EncryptionAtRestOptions: &ostypes.EncryptionAtRestOptions{Enabled: aws.Bool(true)}}
		if i == 0 {
			d.VPCOptions = &ostypes.VPCDerivedInfo{VPCId: aws.String("vpc-1")}
		}
		out = append(out, d)
	}
	return &opensearch.DescribeDomainsOutput{DomainStatusList: out}, nil
}

type fakeRS struct{ err error }

func (f fakeRS) DescribeClusters(_ context.Context, in *redshift.DescribeClustersInput, _ ...func(*redshift.Options)) (*redshift.DescribeClustersOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if in.Marker == nil {
		return &redshift.DescribeClustersOutput{Marker: aws.String("m"), Clusters: []rstypes.Cluster{{ClusterIdentifier: aws.String("dw1"), NodeType: aws.String("ra3.xlplus"), NumberOfNodes: aws.Int32(2), ClusterStatus: aws.String("available"), PubliclyAccessible: aws.Bool(true)}}}, nil
	}
	return &redshift.DescribeClustersOutput{Clusters: []rstypes.Cluster{{ClusterIdentifier: aws.String("dw2"), Encrypted: aws.Bool(true), Endpoint: &rstypes.Endpoint{Address: aws.String("h"), Port: aws.Int32(5439)}}}}, nil
}

func TestAnalytics(t *testing.T) {
	fo := &fakeOS{nDomains: 11}
	m := &analyticsFind{newOS: func(aws.Config) osAPI { return fo }, newRS: func(aws.Config) rsAPI { return fakeRS{} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 13 {
		t.Fatalf("rows=%d", len(data(rows)))
	}
	if len(fo.batches) != 3 || len(fo.batches[0]) != 5 || len(fo.batches[1]) != 5 || len(fo.batches[2]) != 1 {
		t.Fatalf("batches: %v", fo.batches)
	}
	if rows[0].Cells[8] != "no (VPC)" || rows[1].Cells[8] != "yes" || rows[11].Cells[8] != "true" {
		t.Fatalf("public: %v %v", rows[0].Cells, rows[11].Cells)
	}
	if r := run(t, m, map[string]string{"kind": "redshift", "query": "DW2"}); len(data(r)) != 1 || data(r)[0].Cells[10] != "h:5439" {
		t.Fatalf("redshift: %v", r)
	}
	fo.batches = nil
	if r := run(t, m, map[string]string{"kind": "opensearch", "query": "dom0"}); len(data(r)) != 10 || len(fo.batches) != 2 {
		t.Fatalf("os query: %d %v", len(data(r)), fo.batches)
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"kind": "x"}); err == nil {
		t.Fatal("want error")
	}
}

func TestAnalyticsDenied(t *testing.T) {
	fo := &fakeOS{nDomains: 2, descDeny: true}
	m := &analyticsFind{newOS: func(aws.Config) osAPI { return fo }, newRS: func(aws.Config) rsAPI { return fakeRS{err: apiErr{"AccessDenied"}} }}
	rows := data(run(t, m, nil))
	if len(rows) != 3 { // 2 domains with n/a + 1 redshift note
		t.Fatalf("%v", rows)
	}
	for _, r := range rows {
		if r.Err != nil {
			t.Fatalf("denied must not be an error row: %v", r)
		}
	}
	if rows[0].Cells[3] != "dom00" || rows[0].Cells[5] != "n/a" {
		t.Fatalf("%v", rows[0].Cells)
	}
	// Explicit kind surfaces the denial.
	r := run(t, m, map[string]string{"kind": "redshift"})
	if len(data(r)) != 1 || data(r)[0].Err == nil {
		t.Fatalf("%v", r)
	}
}

// ---- cicd-find

type fakeCB struct{}

func (fakeCB) BatchGetProjects(_ context.Context, in *codebuild.BatchGetProjectsInput, _ ...func(*codebuild.Options)) (*codebuild.BatchGetProjectsOutput, error) {
	var ps []cbtypes.Project
	for _, n := range in.Names {
		n := n
		ps = append(ps, cbtypes.Project{
			Name: &n, ServiceRole: aws.String("arn:aws:iam::1:role/cb"),
			Source:      &cbtypes.ProjectSource{Type: cbtypes.SourceTypeGithub, Location: aws.String("https://github.com/o/r")},
			Environment: &cbtypes.ProjectEnvironment{Image: aws.String("aws/codebuild/std:7.0"), ComputeType: cbtypes.ComputeTypeBuildGeneral1Small},
		})
	}
	return &codebuild.BatchGetProjectsOutput{Projects: ps}, nil
}

func (fakeCB) ListProjects(_ context.Context, in *codebuild.ListProjectsInput, _ ...func(*codebuild.Options)) (*codebuild.ListProjectsOutput, error) {
	if in.NextToken == nil {
		return &codebuild.ListProjectsOutput{NextToken: aws.String("n"), Projects: []string{"build-a", "build-b"}}, nil
	}
	return &codebuild.ListProjectsOutput{Projects: []string{"deploy-c"}}, nil
}

type fakeCP struct{ err error }

func (f fakeCP) ListPipelines(_ context.Context, in *codepipeline.ListPipelinesInput, _ ...func(*codepipeline.Options)) (*codepipeline.ListPipelinesOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	now := time.Now()
	if in.NextToken == nil {
		return &codepipeline.ListPipelinesOutput{NextToken: aws.String("n"), Pipelines: []cptypes.PipelineSummary{{Name: aws.String("pipe-1"), Version: aws.Int32(3), Created: &now, Updated: &now}}}, nil
	}
	return &codepipeline.ListPipelinesOutput{Pipelines: []cptypes.PipelineSummary{{Name: aws.String("other"), Version: aws.Int32(1)}}}, nil
}

func TestCICD(t *testing.T) {
	m := &cicdFind{newCB: func(aws.Config) cbAPI { return fakeCB{} }, newCP: func(aws.Config) cpAPI { return fakeCP{} }}
	rows := run(t, m, nil)
	checkShape(t, m, rows)
	if len(data(rows)) != 5 {
		t.Fatalf("%v", rows)
	}
	if r := run(t, m, map[string]string{"kind": "codebuild", "query": "BUILD"}); len(data(r)) != 2 {
		t.Fatalf("cb: %v", r)
	}
	r := run(t, m, map[string]string{"kind": "codepipeline", "query": "pipe"})
	if len(data(r)) != 1 || data(r)[0].Cells[4] != "v3" {
		t.Fatalf("cp: %v", r)
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"kind": "x"}); err == nil {
		t.Fatal("want error")
	}
}

func TestCICDDeniedPipelines(t *testing.T) {
	m := &cicdFind{newCB: func(aws.Config) cbAPI { return fakeCB{} }, newCP: func(aws.Config) cpAPI { return fakeCP{err: apiErr{"AccessDeniedException"}} }}
	rows := data(run(t, m, nil))
	if len(rows) != 4 || rows[3].Cells[3] != "n/a" || rows[3].Err != nil {
		t.Fatalf("%v", rows)
	}
}
