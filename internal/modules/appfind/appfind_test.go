package appfind

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	agtypes "github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	ag2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cogtypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/aws/aws-sdk-go-v2/service/kinesis"
	"github.com/aws/aws-sdk-go-v2/service/kinesis/types"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	sfntypes "github.com/aws/aws-sdk-go-v2/service/sfn/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

var acct = awsx.Account{ID: "111111111111", Name: "prod"}
var ctx = context.Background()
var errDenied = errors.New("AccessDenied")

func col(rows []module.Row, i int) []string {
	var o []string
	for _, r := range rows {
		o = append(o, r.Cells[i])
	}
	return o
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// ---- apigateway ----

type fakeV1 struct{ denyStages bool }

func (f fakeV1) GetRestApis(_ context.Context, in *apigateway.GetRestApisInput, _ ...func(*apigateway.Options)) (*apigateway.GetRestApisOutput, error) {
	if in.Position == nil {
		return &apigateway.GetRestApisOutput{Position: aws.String("p"), Items: []agtypes.RestApi{
			{Id: aws.String("abc1"), Name: aws.String("orders"), EndpointConfiguration: &agtypes.EndpointConfiguration{Types: []agtypes.EndpointType{"REGIONAL"}}},
		}}, nil
	}
	return &apigateway.GetRestApisOutput{Items: []agtypes.RestApi{{Id: aws.String("abc2"), Name: aws.String("billing")}}}, nil
}
func (f fakeV1) GetStages(_ context.Context, in *apigateway.GetStagesInput, _ ...func(*apigateway.Options)) (*apigateway.GetStagesOutput, error) {
	if f.denyStages {
		return nil, errDenied
	}
	return &apigateway.GetStagesOutput{Item: []agtypes.Stage{{StageName: aws.String("prod")}, {StageName: aws.String("dev")}}}, nil
}

type fakeV2 struct{}

func (fakeV2) GetApis(_ context.Context, in *apigatewayv2.GetApisInput, _ ...func(*apigatewayv2.Options)) (*apigatewayv2.GetApisOutput, error) {
	if in.NextToken == nil {
		return &apigatewayv2.GetApisOutput{NextToken: aws.String("t"), Items: []ag2types.Api{
			{ApiId: aws.String("h1"), Name: aws.String("orders-http"), ProtocolType: ag2types.ProtocolTypeHttp, ApiEndpoint: aws.String("https://h1.execute-api.us-east-1.amazonaws.com")}}}, nil
	}
	return &apigatewayv2.GetApisOutput{Items: []ag2types.Api{{ApiId: aws.String("w1"), Name: aws.String("chat"), ProtocolType: ag2types.ProtocolTypeWebsocket}}}, nil
}

func TestAPIGateway(t *testing.T) {
	m := &apigwFind{}
	rows, err := m.scanTarget(ctx, fakeV1{}, fakeV2{}, acct, "us-east-1", "")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, col(rows, 3), []string{"orders", "billing", "orders-http", "chat"})
	eq(t, col(rows, 2), []string{"rest", "rest", "http", "websocket"})
	if rows[0].Cells[6] != "prod,dev" || rows[0].Cells[5] != "REGIONAL" {
		t.Fatalf("%v", rows[0].Cells)
	}
	rows, _ = m.scanTarget(ctx, fakeV1{}, fakeV2{}, acct, "us-east-1", "ORDERS")
	eq(t, col(rows, 3), []string{"orders", "orders-http"})
	rows, _ = m.scanTarget(ctx, fakeV1{denyStages: true}, fakeV2{}, acct, "us-east-1", "orders")
	if len(rows) != 2 || rows[0].Cells[6] != "n/a" {
		t.Fatalf("stage denial must keep row: %v", rows)
	}
}

// ---- sfn ----

type fakeSFN struct{ deny bool }

func (f fakeSFN) ListStateMachines(_ context.Context, in *sfn.ListStateMachinesInput, _ ...func(*sfn.Options)) (*sfn.ListStateMachinesOutput, error) {
	if in.NextToken == nil {
		return &sfn.ListStateMachinesOutput{NextToken: aws.String("n"), StateMachines: []sfntypes.StateMachineListItem{
			{Name: aws.String("etl"), StateMachineArn: aws.String("arn:aws:states:::stateMachine:etl"), Type: sfntypes.StateMachineTypeStandard}}}, nil
	}
	return &sfn.ListStateMachinesOutput{StateMachines: []sfntypes.StateMachineListItem{
		{Name: aws.String("other"), StateMachineArn: aws.String("arn:aws:states:::stateMachine:other"), Type: sfntypes.StateMachineTypeExpress}}}, nil
}
func (f fakeSFN) DescribeStateMachine(_ context.Context, _ *sfn.DescribeStateMachineInput, _ ...func(*sfn.Options)) (*sfn.DescribeStateMachineOutput, error) {
	if f.deny {
		return nil, errDenied
	}
	return &sfn.DescribeStateMachineOutput{Status: sfntypes.StateMachineStatusActive,
		LoggingConfiguration: &sfntypes.LoggingConfiguration{Level: sfntypes.LogLevelAll}}, nil
}

func TestSFN(t *testing.T) {
	m := &sfnFind{}
	rows, _ := m.scanTarget(ctx, fakeSFN{}, acct, "r", "")
	eq(t, col(rows, 2), []string{"etl", "other"})
	if rows[0].Cells[4] != "ACTIVE" || rows[0].Cells[6] != "ALL" {
		t.Fatalf("%v", rows[0].Cells)
	}
	rows, _ = m.scanTarget(ctx, fakeSFN{deny: true}, acct, "r", "etl")
	if len(rows) != 1 || rows[0].Cells[4] != "n/a" || rows[0].Cells[6] != "n/a" {
		t.Fatalf("%v", rows)
	}
}

// ---- eventbridge ----

type fakeEB struct{ denyTargets bool }

func (fakeEB) ListEventBuses(_ context.Context, in *eventbridge.ListEventBusesInput, _ ...func(*eventbridge.Options)) (*eventbridge.ListEventBusesOutput, error) {
	if in.NextToken == nil {
		return &eventbridge.ListEventBusesOutput{NextToken: aws.String("b"), EventBuses: []ebtypes.EventBus{{Name: aws.String("default")}}}, nil
	}
	return &eventbridge.ListEventBusesOutput{EventBuses: []ebtypes.EventBus{{Name: aws.String("custom")}}}, nil
}
func (fakeEB) ListRules(_ context.Context, in *eventbridge.ListRulesInput, _ ...func(*eventbridge.Options)) (*eventbridge.ListRulesOutput, error) {
	if aws.ToString(in.EventBusName) == "custom" {
		return &eventbridge.ListRulesOutput{Rules: []ebtypes.Rule{{Name: aws.String("c-rule"), State: ebtypes.RuleStateDisabled, EventPattern: aws.String("{}")}}}, nil
	}
	if in.NextToken == nil {
		return &eventbridge.ListRulesOutput{NextToken: aws.String("r"), Rules: []ebtypes.Rule{
			{Name: aws.String("nightly"), State: ebtypes.RuleStateEnabled, ScheduleExpression: aws.String("rate(1 day)")}}}, nil
	}
	return &eventbridge.ListRulesOutput{Rules: []ebtypes.Rule{{Name: aws.String("on-ec2"), State: ebtypes.RuleStateEnabled, EventPattern: aws.String("{}")}}}, nil
}
func (f fakeEB) ListTargetsByRule(_ context.Context, in *eventbridge.ListTargetsByRuleInput, _ ...func(*eventbridge.Options)) (*eventbridge.ListTargetsByRuleOutput, error) {
	if f.denyTargets {
		return nil, errDenied
	}
	if in.NextToken == nil {
		return &eventbridge.ListTargetsByRuleOutput{NextToken: aws.String("t"), Targets: []ebtypes.Target{{}, {}}}, nil
	}
	return &eventbridge.ListTargetsByRuleOutput{Targets: []ebtypes.Target{{}}}, nil
}

func TestEventBridge(t *testing.T) {
	m := &ebFind{}
	rows, err := m.scanTarget(ctx, fakeEB{}, acct, "r", "", "")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, col(rows, 3), []string{"nightly", "on-ec2", "c-rule"})
	if rows[0].Cells[6] != "3" || !strings.HasPrefix(rows[0].Cells[5], "schedule:") || rows[1].Cells[5] != "pattern" {
		t.Fatalf("%v", rows[0].Cells)
	}
	rows, _ = m.scanTarget(ctx, fakeEB{}, acct, "r", "", "DISABLED")
	eq(t, col(rows, 3), []string{"c-rule"})
	rows, _ = m.scanTarget(ctx, fakeEB{}, acct, "r", "CUSTOM", "")
	eq(t, col(rows, 3), []string{"c-rule"})
	rows, _ = m.scanTarget(ctx, fakeEB{denyTargets: true}, acct, "r", "nightly", "")
	if len(rows) != 1 || rows[0].Cells[6] != "n/a" {
		t.Fatalf("%v", rows)
	}
	if _, err := m.Run(ctx, awsx.Env{}, map[string]string{"state": "bogus"}); err == nil || !strings.Contains(err.Error(), "state") {
		t.Fatalf("want state error, got %v", err)
	}
}

// ---- kinesis ----

type fakeKin struct{ deny bool }

func (fakeKin) ListStreams(_ context.Context, in *kinesis.ListStreamsInput, _ ...func(*kinesis.Options)) (*kinesis.ListStreamsOutput, error) {
	if in.NextToken == nil {
		return &kinesis.ListStreamsOutput{NextToken: aws.String("n"), StreamNames: []string{"clicks", "logs"}}, nil
	}
	return &kinesis.ListStreamsOutput{StreamNames: []string{"clickstream2"}}, nil
}
func (f fakeKin) DescribeStreamSummary(_ context.Context, _ *kinesis.DescribeStreamSummaryInput, _ ...func(*kinesis.Options)) (*kinesis.DescribeStreamSummaryOutput, error) {
	if f.deny {
		return nil, errDenied
	}
	return &kinesis.DescribeStreamSummaryOutput{StreamDescriptionSummary: &types.StreamDescriptionSummary{
		StreamModeDetails: &types.StreamModeDetails{StreamMode: types.StreamModeProvisioned},
		OpenShardCount:    aws.Int32(4), RetentionPeriodHours: aws.Int32(24), EncryptionType: types.EncryptionTypeKms,
		StreamStatus: types.StreamStatusActive}}, nil
}

func TestKinesis(t *testing.T) {
	m := &kinesisFind{}
	rows, _ := m.scanTarget(ctx, fakeKin{}, acct, "r", "click")
	eq(t, col(rows, 2), []string{"clicks", "clickstream2"})
	eq(t, rows[0].Cells[3:], []string{"PROVISIONED", "4", "24", "KMS", "ACTIVE"})
	rows, _ = m.scanTarget(ctx, fakeKin{deny: true}, acct, "r", "logs")
	if len(rows) != 1 || rows[0].Cells[3] != "n/a" {
		t.Fatalf("%v", rows)
	}
}

// ---- cognito ----

type fakeCog struct{ deny bool }

func (fakeCog) ListUserPools(_ context.Context, in *cognitoidentityprovider.ListUserPoolsInput, _ ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.ListUserPoolsOutput, error) {
	if in.NextToken == nil {
		return &cognitoidentityprovider.ListUserPoolsOutput{NextToken: aws.String("n"), UserPools: []cogtypes.UserPoolDescriptionType{{Id: aws.String("us-east-1_A"), Name: aws.String("customers")}}}, nil
	}
	return &cognitoidentityprovider.ListUserPoolsOutput{UserPools: []cogtypes.UserPoolDescriptionType{{Id: aws.String("us-east-1_B"), Name: aws.String("staff")}}}, nil
}
func (f fakeCog) DescribeUserPool(_ context.Context, _ *cognitoidentityprovider.DescribeUserPoolInput, _ ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error) {
	if f.deny {
		return nil, errDenied
	}
	return &cognitoidentityprovider.DescribeUserPoolOutput{UserPool: &cogtypes.UserPoolType{
		MfaConfiguration: cogtypes.UserPoolMfaTypeOn, DeletionProtection: cogtypes.DeletionProtectionTypeActive, EstimatedNumberOfUsers: 42}}, nil
}

func TestCognito(t *testing.T) {
	m := &cognitoFind{}
	rows, _ := m.scanTarget(ctx, fakeCog{}, acct, "r", "")
	eq(t, col(rows, 2), []string{"customers", "staff"})
	eq(t, rows[0].Cells[4:7], []string{"ON", "ACTIVE", "42"})
	rows, _ = m.scanTarget(ctx, fakeCog{deny: true}, acct, "r", "_b")
	if len(rows) != 1 || rows[0].Cells[4] != "n/a" || rows[0].Cells[6] != "n/a" {
		t.Fatalf("%v", rows)
	}
}

// ---- cloudfront ----

type fakeCF struct{}

func (fakeCF) ListDistributions(_ context.Context, in *cloudfront.ListDistributionsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	d := func(id, dom, alias, origin string) cftypes.DistributionSummary {
		return cftypes.DistributionSummary{Id: aws.String(id), DomainName: aws.String(dom), Status: aws.String("Deployed"), Enabled: aws.Bool(true),
			Aliases:           &cftypes.Aliases{Items: []string{alias}},
			Origins:           &cftypes.Origins{Items: []cftypes.Origin{{DomainName: aws.String(origin)}}},
			ViewerCertificate: &cftypes.ViewerCertificate{ACMCertificateArn: aws.String("arn:acm")}}
	}
	if in.Marker == nil {
		return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{IsTruncated: aws.Bool(true), NextMarker: aws.String("m"),
			Items: []cftypes.DistributionSummary{d("E1", "d1.cloudfront.net", "www.example.com", "bucket1.s3.amazonaws.com")}}}, nil
	}
	return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{IsTruncated: aws.Bool(false),
		Items: []cftypes.DistributionSummary{d("E2", "d2.cloudfront.net", "api.example.org", "alb.internal")}}}, nil
}

func TestCloudFront(t *testing.T) {
	m := &cfFind{}
	rows, _ := m.scanTarget(ctx, fakeCF{}, acct, "")
	eq(t, col(rows, 1), []string{"E1", "E2"})
	rows, _ = m.scanTarget(ctx, fakeCF{}, acct, "API.EXAMPLE")
	eq(t, col(rows, 1), []string{"E2"})
	rows, _ = m.scanTarget(ctx, fakeCF{}, acct, "bucket1")
	eq(t, col(rows, 1), []string{"E1"})
	rows, _ = m.scanTarget(ctx, fakeCF{}, acct, "e2")
	eq(t, col(rows, 1), []string{"E2"})
	if rows[0].Cells[7] != "none" || rows[0].Cells[8] != "arn:acm" {
		t.Fatalf("%v", rows[0].Cells)
	}
}

// ---- ssm ----

type fakeSSM struct{}

func (fakeSSM) DescribeParameters(_ context.Context, in *ssm.DescribeParametersInput, _ ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.AddDate(0, 0, -400), now.AddDate(0, 0, -2)
	if in.NextToken == nil {
		return &ssm.DescribeParametersOutput{NextToken: aws.String("n"), Parameters: []ssmtypes.ParameterMetadata{
			{Name: aws.String("/app/db/password"), Type: ssmtypes.ParameterTypeSecureString, Tier: ssmtypes.ParameterTierStandard, LastModifiedDate: &old, KeyId: aws.String("alias/k")}}}, nil
	}
	return &ssm.DescribeParametersOutput{Parameters: []ssmtypes.ParameterMetadata{
		{Name: aws.String("/app/flag"), Type: ssmtypes.ParameterTypeString, LastModifiedDate: &recent}}}, nil
}

func TestSSM(t *testing.T) {
	m := &ssmParams{now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }}
	run := func(f ssmFilter) []string {
		rows, err := m.scanTarget(ctx, fakeSSM{}, acct, "r", f)
		if err != nil {
			t.Fatal(err)
		}
		return col(rows, 2)
	}
	eq(t, run(ssmFilter{}), []string{"/app/db/password", "/app/flag"})
	eq(t, run(ssmFilter{query: "FLAG"}), []string{"/app/flag"})
	eq(t, run(ssmFilter{typ: "SecureString"}), []string{"/app/db/password"})
	eq(t, run(ssmFilter{olderSet: true, older: 365}), []string{"/app/db/password"})
	rows, _ := m.scanTarget(ctx, fakeSSM{}, acct, "r", ssmFilter{older: 0})
	if rows[0].Cells[6] != "400" {
		t.Fatalf("%v", rows[0].Cells)
	}
	for _, bad := range []map[string]string{{"type": "Nope"}, {"older_than_days": "x"}, {"older_than_days": "-1"}} {
		if _, err := m.Run(ctx, awsx.Env{}, bad); err == nil || strings.Contains(err.Error(), "config factory") {
			t.Fatalf("%v: want param error, got %v", bad, err)
		}
	}
}

func TestSSMClientOnlyDescribeParameters(t *testing.T) {
	typ := reflect.TypeOf((*ssmAPI)(nil)).Elem()
	if typ.NumMethod() != 1 || typ.Method(0).Name != "DescribeParameters" {
		t.Fatalf("ssmAPI must expose exactly DescribeParameters, has %d methods", typ.NumMethod())
	}
}

func TestMetadata(t *testing.T) {
	for _, m := range []module.Module{&apigwFind{}, &sfnFind{}, &ebFind{}, &kinesisFind{}, &cognitoFind{}, &cfFind{}, &ssmParams{}} {
		if m.Category() != "Apps" || m.ID() == "" || len(m.Columns()) == 0 {
			t.Fatalf("%T bad metadata", m)
		}
	}
	if !strings.Contains((&ssmParams{}).Description(), "NEVER READ") {
		t.Fatal("ssm description must state values are never read")
	}
}
