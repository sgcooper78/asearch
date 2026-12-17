package platform

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

var acct = awsx.Account{ID: "111111111111", Name: "prod"}
var ctx = context.Background()

func col(rows []module.Row, i int) []string {
	var o []string
	for _, r := range rows {
		o = append(o, r.Cells[i])
	}
	return o
}

// ---- route53 ----

type fakeR53 struct{ recCalls int }

func (f *fakeR53) ListHostedZones(_ context.Context, in *route53.ListHostedZonesInput, _ ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error) {
	if in.Marker == nil {
		return &route53.ListHostedZonesOutput{IsTruncated: true, NextMarker: aws.String("m"),
			HostedZones: []r53types.HostedZone{{Id: aws.String("Z1"), Name: aws.String("a.com."), Config: &r53types.HostedZoneConfig{PrivateZone: true}}}}, nil
	}
	return &route53.ListHostedZonesOutput{HostedZones: []r53types.HostedZone{{Id: aws.String("Z2"), Name: aws.String("b.com.")}}}, nil
}

func (f *fakeR53) ListResourceRecordSets(_ context.Context, in *route53.ListResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	f.recCalls++
	rr := func(v string) []r53types.ResourceRecord { return []r53types.ResourceRecord{{Value: aws.String(v)}} }
	if aws.ToString(in.HostedZoneId) == "Z2" {
		return &route53.ListResourceRecordSetsOutput{ResourceRecordSets: []r53types.ResourceRecordSet{
			{Name: aws.String("lb.b.com."), Type: "A", AliasTarget: &r53types.AliasTarget{DNSName: aws.String("my-elb-123.elb.amazonaws.com.")}},
		}}, nil
	}
	if in.StartRecordName == nil {
		return &route53.ListResourceRecordSetsOutput{IsTruncated: true, NextRecordName: aws.String("x"), NextRecordType: "A",
			ResourceRecordSets: []r53types.ResourceRecordSet{
				{Name: aws.String("www.a.com."), Type: "A", TTL: aws.Int64(60), ResourceRecords: rr("10.1.2.3")},
			}}, nil
	}
	return &route53.ListResourceRecordSetsOutput{ResourceRecordSets: []r53types.ResourceRecordSet{
		{Name: aws.String("cname.a.com."), Type: "CNAME", TTL: aws.Int64(300), ResourceRecords: rr("target.example.net")},
	}}, nil
}

func TestRoute53Matching(t *testing.T) {
	m := &r53Find{}
	cases := map[string][]string{
		"10.1.2.3":     {"www.a.com."},
		"WWW":          {"www.a.com."},
		"target.exam":  {"cname.a.com."},
		"my-elb-123":   {"lb.b.com."},
		"nothing-here": nil,
		"a.com":        {"www.a.com.", "cname.a.com."},
	}
	for q, want := range cases {
		rows, err := m.scanAccount(ctx, &fakeR53{}, acct, q)
		if err != nil {
			t.Fatal(err)
		}
		got := col(rows, 3)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v want %v", q, got, want)
		}
	}
	rows, _ := m.scanAccount(ctx, &fakeR53{}, acct, "elb")
	if rows[0].Cells[1] != "b.com." || rows[0].Cells[2] != "no" || rows[0].Cells[7] == "" || !strings.Contains(rows[0].Detail, "\n") {
		t.Errorf("bad row %+v", rows[0])
	}
	rows, _ = m.scanAccount(ctx, &fakeR53{}, acct, "10.1")
	if rows[0].Cells[2] != "yes" {
		t.Error("private zone not flagged")
	}
}

// ---- acm ----

type fakeACM struct {
	certs map[string]*acmtypes.CertificateDetail
}

func (f fakeACM) ListCertificates(_ context.Context, in *acm.ListCertificatesInput, _ ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	if len(in.CertificateStatuses) < 5 {
		return nil, errors.New("must request all statuses")
	}
	if in.NextToken == nil {
		return &acm.ListCertificatesOutput{NextToken: aws.String("n"), CertificateSummaryList: []acmtypes.CertificateSummary{{CertificateArn: aws.String("soon")}, {CertificateArn: aws.String("expired")}}}, nil
	}
	return &acm.ListCertificatesOutput{CertificateSummaryList: []acmtypes.CertificateSummary{{CertificateArn: aws.String("far")}, {CertificateArn: aws.String("pending")}}}, nil
}
func (f fakeACM) DescribeCertificate(_ context.Context, in *acm.DescribeCertificateInput, _ ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error) {
	return &acm.DescribeCertificateOutput{Certificate: f.certs[aws.ToString(in.CertificateArn)]}, nil
}

func TestACM(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	day := 24 * time.Hour
	f := fakeACM{certs: map[string]*acmtypes.CertificateDetail{
		"soon":    {DomainName: aws.String("soon.com"), SubjectAlternativeNames: []string{"soon.com", "san.soon.com"}, Status: "ISSUED", NotAfter: at(10 * day), InUseBy: []string{"arn:elb1"}},
		"expired": {DomainName: aws.String("old.com"), Status: "EXPIRED", NotAfter: at(-3 * day)},
		"far":     {DomainName: aws.String("far.com"), Status: "ISSUED", NotAfter: at(300 * day)},
		"pending": {DomainName: aws.String("new.com"), Status: "PENDING_VALIDATION"},
	}}
	m := &acmCerts{now: func() time.Time { return now }}
	run := func(p acmParams) []string {
		rows, err := m.scanTarget(ctx, f, acct, "us-east-1", p)
		if err != nil {
			t.Fatal(err)
		}
		return col(rows, 2)
	}
	if got := run(acmParams{}); len(got) != 4 {
		t.Errorf("all: %v", got)
	}
	if got := run(acmParams{days: 30}); !reflect.DeepEqual(got, []string{"soon.com", "old.com"}) {
		t.Errorf("30d: %v", got)
	}
	if got := run(acmParams{days: 10}); !reflect.DeepEqual(got, []string{"soon.com", "old.com"}) { // boundary: exactly 10 days included
		t.Errorf("10d boundary: %v", got)
	}
	if got := run(acmParams{days: 9}); !reflect.DeepEqual(got, []string{"old.com"}) {
		t.Errorf("9d: %v", got)
	}
	if got := run(acmParams{query: "san.soon"}); !reflect.DeepEqual(got, []string{"soon.com"}) {
		t.Errorf("SAN match: %v", got)
	}
	if got := run(acmParams{status: "expired"}); !reflect.DeepEqual(got, []string{"old.com"}) {
		t.Errorf("status: %v", got)
	}
	rows, _ := m.scanTarget(ctx, f, acct, "r", acmParams{days: 30})
	if rows[0].Cells[7] != "10" || rows[0].Cells[3] != "2" || rows[0].Cells[8] != "1" || rows[1].Cells[7] != "-3" {
		t.Errorf("cells %v %v", rows[0].Cells, rows[1].Cells)
	}
	if !strings.Contains(rows[0].Detail, "arn:elb1") || !strings.Contains(rows[0].Detail, "san.soon.com") {
		t.Error("detail missing")
	}
}

// ---- cfn ----

type fakeCFN struct{}

func (fakeCFN) DescribeStacks(_ context.Context, in *cloudformation.DescribeStacksInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	if in.NextToken == nil {
		return &cloudformation.DescribeStacksOutput{NextToken: aws.String("n"), Stacks: []cftypes.Stack{
			{StackName: aws.String("web"), StackStatus: "CREATE_COMPLETE", Description: aws.String("frontend"),
				Parameters: []cftypes.Parameter{{ParameterKey: aws.String("DbPass"), ParameterValue: aws.String("hunter2")}},
				Outputs:    []cftypes.Output{{OutputKey: aws.String("Url"), OutputValue: aws.String("http://x")}},
				Tags:       []cftypes.Tag{{Key: aws.String("team"), Value: aws.String("blue")}}},
			{StackName: aws.String("broken"), StackStatus: "ROLLBACK_COMPLETE"},
		}}, nil
	}
	return &cloudformation.DescribeStacksOutput{Stacks: []cftypes.Stack{
		{StackName: aws.String("drifty"), StackStatus: "UPDATE_COMPLETE", DriftInformation: &cftypes.StackDriftInformation{StackDriftStatus: "DRIFTED"}, EnableTerminationProtection: aws.Bool(true)},
		{StackName: aws.String("failed"), StackStatus: "CREATE_FAILED"},
	}}, nil
}

func TestCFN(t *testing.T) {
	m := &cfnStacks{}
	run := func(p cfnParams) []string {
		rows, err := m.scanTarget(ctx, fakeCFN{}, acct, "r", p)
		if err != nil {
			t.Fatal(err)
		}
		return col(rows, 2)
	}
	if got := run(cfnParams{}); len(got) != 4 {
		t.Errorf("pagination: %v", got)
	}
	if got := run(cfnParams{status: "FAILED"}); !reflect.DeepEqual(got, []string{"failed"}) {
		t.Errorf("FAILED: %v", got)
	}
	if got := run(cfnParams{status: "rollback"}); !reflect.DeepEqual(got, []string{"broken"}) {
		t.Errorf("ROLLBACK: %v", got)
	}
	if got := run(cfnParams{status: "DRIFT"}); !reflect.DeepEqual(got, []string{"drifty"}) {
		t.Errorf("DRIFT: %v", got)
	}
	if got := run(cfnParams{query: "blue"}); !reflect.DeepEqual(got, []string{"web"}) {
		t.Errorf("tag: %v", got)
	}
	rows, _ := m.scanTarget(ctx, fakeCFN{}, acct, "r", cfnParams{query: "web"})
	d := rows[0].Detail
	if !strings.Contains(d, "DbPass") || strings.Contains(d, "hunter2") || !strings.Contains(d, "Url = http://x") {
		t.Errorf("detail: %s", d)
	}
}

// ---- secrets ----

// fakeSM implements secretsAPI, which has no value-reading method at all.
type fakeSM struct{}

func (fakeSM) ListSecrets(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ago := func(d int) *time.Time { x := now.AddDate(0, 0, -d); return &x }
	if in.NextToken == nil {
		return &secretsmanager.ListSecretsOutput{NextToken: aws.String("n"), SecretList: []smtypes.SecretListEntry{
			{Name: aws.String("db/prod"), RotationEnabled: aws.Bool(true), LastAccessedDate: ago(1)},
			{Name: aws.String("old/key"), Description: aws.String("legacy"), LastAccessedDate: ago(200)},
		}}, nil
	}
	return &secretsmanager.ListSecretsOutput{SecretList: []smtypes.SecretListEntry{
		{Name: aws.String("never/used"), Tags: []smtypes.Tag{{Key: aws.String("app"), Value: aws.String("zeta")}}},
	}}, nil
}

func TestSecrets(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := &secretsFind{now: func() time.Time { return now }}
	run := func(p secretsParams) []string {
		rows, err := m.scanTarget(ctx, fakeSM{}, acct, "r", p)
		if err != nil {
			t.Fatal(err)
		}
		return col(rows, 2)
	}
	if got := run(secretsParams{}); len(got) != 3 {
		t.Errorf("all: %v", got)
	}
	if got := run(secretsParams{unusedSet: true, unusedDays: 90}); !reflect.DeepEqual(got, []string{"old/key", "never/used"}) {
		t.Errorf("unused: %v", got)
	}
	if got := run(secretsParams{rotationOff: true}); !reflect.DeepEqual(got, []string{"old/key", "never/used"}) {
		t.Errorf("rotation off: %v", got)
	}
	if got := run(secretsParams{query: "zeta"}); !reflect.DeepEqual(got, []string{"never/used"}) {
		t.Errorf("tag: %v", got)
	}
	rows, _ := m.scanTarget(ctx, fakeSM{}, acct, "r", secretsParams{query: "never"})
	if rows[0].Cells[5] != "never" {
		t.Errorf("never accessed cell: %v", rows[0].Cells)
	}
	// The client interface has no method able to read a value.
	if n := reflect.TypeOf((*secretsAPI)(nil)).Elem().NumMethod(); n != 1 {
		t.Errorf("secretsAPI has %d methods; must be metadata-only", n)
	}
	if !strings.Contains(m.Description(), "NO SECRET VALUES") {
		t.Error("description must carry the no-values note")
	}
}

// ---- queues/topics ----

type fakeSQS struct{ denyAttrs, denyList bool }

func (f fakeSQS) ListQueues(_ context.Context, in *sqs.ListQueuesInput, _ ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error) {
	if f.denyList {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied"}
	}
	if in.NextToken == nil {
		return &sqs.ListQueuesOutput{NextToken: aws.String("n"), QueueUrls: []string{"https://sqs/1/orders"}}, nil
	}
	return &sqs.ListQueuesOutput{QueueUrls: []string{"https://sqs/1/jobs.fifo"}}, nil
}
func (f fakeSQS) GetQueueAttributes(_ context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	if f.denyAttrs {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied"}
	}
	return &sqs.GetQueueAttributesOutput{Attributes: map[string]string{"ApproximateNumberOfMessages": "7", "FifoQueue": "true", "SqsManagedSseEnabled": "true", "CreatedTimestamp": "1700000000"}}, nil
}

type fakeSNS struct{ denyAttrs bool }

func (f fakeSNS) ListTopics(_ context.Context, in *sns.ListTopicsInput, _ ...func(*sns.Options)) (*sns.ListTopicsOutput, error) {
	if in.NextToken == nil {
		return &sns.ListTopicsOutput{NextToken: aws.String("n"), Topics: []snstypes.Topic{{TopicArn: aws.String("arn:aws:sns:us-east-1:1:alerts")}}}, nil
	}
	return &sns.ListTopicsOutput{Topics: []snstypes.Topic{{TopicArn: aws.String("arn:aws:sns:us-east-1:1:orders-events")}}}, nil
}
func (f fakeSNS) GetTopicAttributes(_ context.Context, _ *sns.GetTopicAttributesInput, _ ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error) {
	if f.denyAttrs {
		return nil, &smithy.GenericAPIError{Code: "AuthorizationError"}
	}
	return &sns.GetTopicAttributesOutput{Attributes: map[string]string{"SubscriptionsConfirmed": "3", "KmsMasterKeyId": "k"}}, nil
}

func TestQueuesTopics(t *testing.T) {
	m := &queuesTopics{}
	opt := scan.Options{Columns: 8}
	rows, err := m.scanTarget(ctx, fakeSQS{}, fakeSNS{}, acct, "r", "", opt)
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if rows[0].Cells[2] != "sqs" || rows[0].Cells[4] != "7" || rows[0].Cells[5] != "yes" || rows[1].Cells[5] != "yes" || rows[0].Cells[6] != "yes" {
		t.Errorf("sqs cells %v / %v", rows[0].Cells, rows[1].Cells)
	}
	if rows[2].Cells[2] != "sns" || rows[2].Cells[4] != "3" {
		t.Errorf("sns cells %v", rows[2].Cells)
	}
	rows, _ = m.scanTarget(ctx, fakeSQS{}, fakeSNS{}, acct, "r", "orders", opt)
	if !reflect.DeepEqual(col(rows, 3), []string{"orders", "orders-events"}) {
		t.Errorf("query: %v", col(rows, 3))
	}
	// Denied attributes are tolerated: rows still emitted, count unknown.
	rows, err = m.scanTarget(ctx, fakeSQS{denyAttrs: true}, fakeSNS{denyAttrs: true}, acct, "r", "", opt)
	if err != nil || len(rows) != 4 || rows[0].Cells[4] != "?" || rows[0].Err != nil {
		t.Errorf("tolerated: err=%v rows=%v", err, rows)
	}
	// One service denied: other service's rows kept plus a visible error row.
	rows, err = m.scanTarget(ctx, fakeSQS{denyList: true}, fakeSNS{}, acct, "r", "", opt)
	if err != nil || len(rows) != 3 || rows[2].Err == nil {
		t.Errorf("partial: err=%v rows=%d", err, len(rows))
	}
}

// ---- end-to-end through scan.Run ----

type fakeFactory struct{}

func (fakeFactory) ConfigFor(context.Context, awsx.Account) (aws.Config, error) {
	return aws.Config{Region: "us-east-1"}, nil
}

func TestRunThroughScan(t *testing.T) {
	m := &r53Find{newClient: func(aws.Config) route53API { return &fakeR53{} }}
	ch, err := m.Run(ctx, awsx.Env{Accounts: []awsx.Account{acct}, Configs: fakeFactory{}}, map[string]string{"query": "10.1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	var rows []module.Row
	for r := range ch {
		rows = append(rows, r)
	}
	if len(rows) != 2 || !rows[1].Summary || rows[0].Cells[0] != "prod" {
		t.Errorf("rows: %+v", rows)
	}
	if _, err := m.Run(ctx, awsx.Env{}, map[string]string{}); err == nil {
		t.Error("query should be required")
	}

	c := &cfnStacks{newClient: func(aws.Config) cfnAPI { return fakeCFN{} }}
	ch, err = c.Run(ctx, awsx.Env{Accounts: []awsx.Account{acct}, Regions: []string{"us-east-1", "eu-west-1"}, Configs: fakeFactory{}}, map[string]string{"status": "FAILED"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for r := range ch {
		if !r.Summary {
			n++
		}
	}
	if n != 2 {
		t.Errorf("expected one match per region, got %d", n)
	}
}

func TestParamValidation(t *testing.T) {
	if _, err := (&acmCerts{}).Run(ctx, awsx.Env{}, map[string]string{"expiring_days": "x"}); err == nil {
		t.Error("bad expiring_days accepted")
	}
	if _, err := (&secretsFind{}).Run(ctx, awsx.Env{}, map[string]string{"rotation": "maybe"}); err == nil {
		t.Error("bad rotation accepted")
	}
}
