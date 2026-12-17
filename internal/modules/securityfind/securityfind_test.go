package securityfind

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/accessanalyzer"
	aatypes "github.com/aws/aws-sdk-go-v2/service/accessanalyzer/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	cstypes "github.com/aws/aws-sdk-go-v2/service/configservice/types"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	efstypes "github.com/aws/aws-sdk-go-v2/service/efs/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

var acct = awsx.Account{ID: "111111111111", Name: "prod"}
var ctx = context.Background()

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

func col(rows []module.Row, i int) []string {
	var o []string
	for _, r := range rows {
		o = append(o, r.Cells[i])
	}
	return o
}

func eq(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v want %v", got, want)
	}
}

// ---- kms ----

type fakeKMS struct{ rotErr error }

func (f *fakeKMS) ListKeys(_ context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	if in.Marker == nil {
		return &kms.ListKeysOutput{Truncated: true, NextMarker: aws.String("m"), Keys: []kmstypes.KeyListEntry{{KeyId: aws.String("k1")}, {KeyId: aws.String("k2")}}}, nil
	}
	return &kms.ListKeysOutput{Keys: []kmstypes.KeyListEntry{{KeyId: aws.String("k3")}, {KeyId: aws.String("k4")}, {KeyId: aws.String("k5")}}}, nil
}

func (f *fakeKMS) ListAliases(context.Context, *kms.ListAliasesInput, ...func(*kms.Options)) (*kms.ListAliasesOutput, error) {
	return &kms.ListAliasesOutput{Aliases: []kmstypes.AliasListEntry{
		{AliasName: aws.String("alias/app"), TargetKeyId: aws.String("k1")},
		{AliasName: aws.String("alias/aws/s3"), TargetKeyId: aws.String("k3")},
	}}, nil
}

func (f *fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	md := kmstypes.KeyMetadata{KeyId: in.KeyId, KeyManager: kmstypes.KeyManagerTypeCustomer, KeyState: kmstypes.KeyStateEnabled,
		KeySpec: kmstypes.KeySpecSymmetricDefault, Origin: kmstypes.OriginTypeAwsKms, Description: aws.String("desc " + *in.KeyId)}
	switch *in.KeyId {
	case "k2":
		md.KeyState = kmstypes.KeyStatePendingDeletion
		md.DeletionDate = aws.Time(time.Unix(0, 0))
	case "k3":
		md.KeyManager = kmstypes.KeyManagerTypeAws
	case "k4":
		md.KeySpec = kmstypes.KeySpecRsa2048
	case "k5":
		return nil, apiErr("AccessDeniedException")
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &md}, nil
}

func (f *fakeKMS) GetKeyRotationStatus(_ context.Context, in *kms.GetKeyRotationStatusInput, _ ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error) {
	if f.rotErr != nil {
		return nil, f.rotErr
	}
	return &kms.GetKeyRotationStatusOutput{KeyRotationEnabled: *in.KeyId == "k1"}, nil
}

func kmsScan(t *testing.T, f *fakeKMS, p kmsParams) []module.Row {
	t.Helper()
	rows, err := (&kmsKeys{}).scanTarget(ctx, f, acct, "us-east-1", p)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestKMS(t *testing.T) {
	f := &fakeKMS{}
	rows := kmsScan(t, f, kmsParams{})
	// AWS-managed k3 hidden; k5 denied shown as n/a.
	eq(t, col(rows, 2), "k1", "k2", "k4", "k5")
	eq(t, col(rows, 3), "alias/app", "", "", "")
	eq(t, col(rows, 6), "on", "off", "n/a", "n/a")
	if rows[1].Cells[5] != "PendingDeletion" || !strings.Contains(rows[1].Detail, "Deletion date: 1970") {
		t.Fatalf("%v %s", rows[1].Cells, rows[1].Detail)
	}
	eq(t, col(kmsScan(t, f, kmsParams{manager: "AWS"}), 2), "k3")
	eq(t, col(kmsScan(t, f, kmsParams{rotation: "off"}), 2), "k2")
	eq(t, col(kmsScan(t, f, kmsParams{state: "pendingdel"}), 2), "k2")
	eq(t, col(kmsScan(t, f, kmsParams{query: "alias/aws"}), 2), "k3") // query reveals AWS keys
	eq(t, col(kmsScan(t, f, kmsParams{query: "desc k4"}), 2), "k4")
}

func TestKMSRotationDenied(t *testing.T) {
	rows := kmsScan(t, &fakeKMS{rotErr: apiErr("AccessDeniedException")}, kmsParams{manager: "CUSTOMER"})
	eq(t, col(rows, 6), "n/a", "n/a", "n/a")
}

func TestKMSParams(t *testing.T) {
	m := &kmsKeys{}
	if _, err := m.Run(ctx, awsx.Env{}, map[string]string{"manager": "x"}); err == nil {
		t.Fatal("want manager error")
	}
	if _, err := m.Run(ctx, awsx.Env{}, map[string]string{"rotation": "on"}); err == nil {
		t.Fatal("want rotation error")
	}
}

// ---- security services ----

type fakeSec struct {
	gdIDs     []string
	gdStatus  gdtypes.DetectorStatus
	gdErr     error
	hubErr    error
	trails    []cttypes.Trail
	logging   bool
	ctErr     error
	recorders int
	recording bool
	analyzers []aatypes.AnalyzerSummary
	aaPages   int
	cfgErr    error
}

func (f *fakeSec) ListDetectors(context.Context, *guardduty.ListDetectorsInput, ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error) {
	return &guardduty.ListDetectorsOutput{DetectorIds: f.gdIDs}, f.gdErr
}
func (f *fakeSec) GetDetector(context.Context, *guardduty.GetDetectorInput, ...func(*guardduty.Options)) (*guardduty.GetDetectorOutput, error) {
	return &guardduty.GetDetectorOutput{Status: f.gdStatus}, nil
}
func (f *fakeSec) DescribeHub(context.Context, *securityhub.DescribeHubInput, ...func(*securityhub.Options)) (*securityhub.DescribeHubOutput, error) {
	return &securityhub.DescribeHubOutput{}, f.hubErr
}
func (f *fakeSec) DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	return &cloudtrail.DescribeTrailsOutput{TrailList: f.trails}, f.ctErr
}
func (f *fakeSec) GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error) {
	return &cloudtrail.GetTrailStatusOutput{IsLogging: aws.Bool(f.logging)}, nil
}
func (f *fakeSec) DescribeConfigurationRecorders(context.Context, *configservice.DescribeConfigurationRecordersInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecordersOutput, error) {
	return &configservice.DescribeConfigurationRecordersOutput{ConfigurationRecorders: make([]cstypes.ConfigurationRecorder, f.recorders)}, f.cfgErr
}
func (f *fakeSec) DescribeConfigurationRecorderStatus(context.Context, *configservice.DescribeConfigurationRecorderStatusInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecorderStatusOutput, error) {
	return &configservice.DescribeConfigurationRecorderStatusOutput{ConfigurationRecordersStatus: []cstypes.ConfigurationRecorderStatus{{Recording: f.recording}}}, nil
}
func (f *fakeSec) ListAnalyzers(_ context.Context, in *accessanalyzer.ListAnalyzersInput, _ ...func(*accessanalyzer.Options)) (*accessanalyzer.ListAnalyzersOutput, error) {
	f.aaPages++
	if in.NextToken == nil && len(f.analyzers) > 1 {
		return &accessanalyzer.ListAnalyzersOutput{NextToken: aws.String("n"), Analyzers: f.analyzers[:1]}, nil
	}
	if in.NextToken != nil {
		return &accessanalyzer.ListAnalyzersOutput{Analyzers: f.analyzers[1:]}, nil
	}
	return &accessanalyzer.ListAnalyzersOutput{Analyzers: f.analyzers}, nil
}

func (f *fakeSec) clients() secClients {
	return secClients{gd: f, sh: f, ct: f, cfg: f, aa: f}
}

func healthy() *fakeSec {
	return &fakeSec{gdIDs: []string{"d"}, gdStatus: gdtypes.DetectorStatusEnabled,
		trails:  []cttypes.Trail{{Name: aws.String("t"), TrailARN: aws.String("arn:t"), HomeRegion: aws.String("us-east-1")}},
		logging: true, recorders: 1, recording: true,
		analyzers: []aatypes.AnalyzerSummary{{Status: aatypes.AnalyzerStatusActive}}}
}

func secRow(t *testing.T, f *fakeSec, gaps bool) []module.Row {
	t.Helper()
	rows, _ := (&securityServices{}).scanTarget(ctx, f.clients(), acct, "us-east-1", gaps)
	return rows
}

func TestSecurityServices(t *testing.T) {
	f := healthy()
	rows := secRow(t, f, false)
	eq(t, rows[0].Cells[2:7], "on", "on", "on", "on", "on")
	if len(secRow(t, f, true)) != 0 {
		t.Fatal("only_gaps must hide healthy rows")
	}

	// Not-configured states.
	g := &fakeSec{hubErr: apiErr("InvalidAccessException"), gdStatus: gdtypes.DetectorStatusDisabled,
		trails: []cttypes.Trail{{Name: aws.String("mr"), HomeRegion: aws.String("eu-west-1"), IsMultiRegionTrail: aws.Bool(true)}}}
	rows = secRow(t, g, true)
	if len(rows) != 1 {
		t.Fatal("gap row expected")
	}
	eq(t, rows[0].Cells[2:7], "off", "off", "off", "off", "off")
	if !strings.Contains(rows[0].Cells[7], "multi-region trail mr") {
		t.Fatalf("notes %q", rows[0].Cells[7])
	}
	g.hubErr = apiErr("ResourceNotFoundException")
	if secRow(t, g, false)[0].Cells[3] != "off" {
		t.Fatal("hub notfound = off")
	}

	// Stopped recorder / not logging / disabled detector.
	h := healthy()
	h.logging, h.recording, h.gdStatus = false, false, gdtypes.DetectorStatusDisabled
	eq(t, secRow(t, h, false)[0].Cells[2:7], "off", "on", "off", "off", "on")
}

func TestSecurityServicesDeniedAndUnavailable(t *testing.T) {
	f := healthy()
	f.gdErr = apiErr("AccessDeniedException")
	f.hubErr = apiErr("AccessDeniedException")
	f.ctErr = &net.DNSError{IsNotFound: true}
	f.cfgErr = errors.New("boom")
	rows := secRow(t, f, false)
	eq(t, rows[0].Cells[2:7], "n/a (denied)", "n/a (denied)", "n/a", "n/a (error)", "on")
	if !strings.Contains(rows[0].Cells[7], "Config: boom") {
		t.Fatalf("notes %q", rows[0].Cells[7])
	}
	// Denied/n/a cells alone are not gaps.
	f2 := healthy()
	f2.gdErr = apiErr("AccessDenied")
	if len(secRow(t, f2, true)) != 0 {
		t.Fatal("denied is not a gap")
	}
	// Disabled region propagates so scan can skip it.
	f3 := healthy()
	f3.hubErr = apiErr("OptInRequired")
	if _, err := (&securityServices{}).scanTarget(ctx, f3.clients(), acct, "x", false); err == nil {
		t.Fatal("OptInRequired must propagate")
	}
}

func TestSecurityAnalyzerPagination(t *testing.T) {
	f := healthy()
	f.analyzers = []aatypes.AnalyzerSummary{{Status: aatypes.AnalyzerStatusFailed}, {Status: aatypes.AnalyzerStatusActive}}
	eq(t, secRow(t, f, false)[0].Cells[6:7], "on")
	if f.aaPages != 2 {
		t.Fatalf("pages %d", f.aaPages)
	}
}

// ---- s3 ----

type fakeS3 struct {
	region string
	parent *fakeS3Set
}

type fakeS3Set struct {
	mu      sync.Mutex
	regions []string
	calls   map[string][]string // bucket -> regions that served calls
}

func (f *fakeS3) note(b *string) {
	f.parent.mu.Lock()
	f.parent.calls[*b] = append(f.parent.calls[*b], f.region)
	f.parent.mu.Unlock()
}

func (f *fakeS3) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	if in.ContinuationToken == nil {
		return &s3.ListBucketsOutput{ContinuationToken: aws.String("c"), Buckets: []s3types.Bucket{
			{Name: aws.String("open"), BucketRegion: aws.String("eu-west-1"), CreationDate: aws.Time(time.Unix(0, 0))},
			{Name: aws.String("locked"), BucketRegion: aws.String("us-east-1")},
		}}, nil
	}
	return &s3.ListBucketsOutput{Buckets: []s3types.Bucket{{Name: aws.String("denied"), BucketRegion: aws.String("eu-west-1")}}}, nil
}

func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	f.note(in.Bucket)
	switch *in.Bucket {
	case "open":
		return nil, apiErr("NoSuchPublicAccessBlockConfiguration")
	case "denied":
		return nil, apiErr("AccessDenied")
	}
	t := aws.Bool(true)
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{BlockPublicAcls: t, IgnorePublicAcls: t, BlockPublicPolicy: t, RestrictPublicBuckets: t}}, nil
}
func (f *fakeS3) GetBucketPolicyStatus(_ context.Context, in *s3.GetBucketPolicyStatusInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	switch *in.Bucket {
	case "open":
		return &s3.GetBucketPolicyStatusOutput{PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(true)}}, nil
	case "denied":
		return nil, apiErr("AccessDenied")
	}
	return nil, apiErr("NoSuchBucketPolicy")
}
func (f *fakeS3) GetBucketEncryption(_ context.Context, in *s3.GetBucketEncryptionInput, _ ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error) {
	switch *in.Bucket {
	case "open":
		return nil, apiErr("ServerSideEncryptionConfigurationNotFoundError")
	case "denied":
		return nil, apiErr("AccessDenied")
	}
	return &s3.GetBucketEncryptionOutput{ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{Rules: []s3types.ServerSideEncryptionRule{
		{ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAwsKms}}}}}, nil
}
func (f *fakeS3) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	if *in.Bucket == "denied" {
		return nil, apiErr("AccessDenied")
	}
	if *in.Bucket == "locked" {
		return &s3.GetBucketVersioningOutput{Status: s3types.BucketVersioningStatusEnabled}, nil
	}
	return &s3.GetBucketVersioningOutput{}, nil
}
func (f *fakeS3) GetBucketLogging(_ context.Context, in *s3.GetBucketLoggingInput, _ ...func(*s3.Options)) (*s3.GetBucketLoggingOutput, error) {
	if *in.Bucket == "locked" {
		return &s3.GetBucketLoggingOutput{LoggingEnabled: &s3types.LoggingEnabled{}}, nil
	}
	return &s3.GetBucketLoggingOutput{}, nil
}

func s3Scan(t *testing.T, q string, risky bool) ([]module.Row, *fakeS3Set) {
	t.Helper()
	set := &fakeS3Set{calls: map[string][]string{}}
	m := &s3Posture{newClient: func(c aws.Config) s3API {
		set.mu.Lock()
		set.regions = append(set.regions, c.Region)
		set.mu.Unlock()
		return &fakeS3{region: c.Region, parent: set}
	}}
	rows, err := m.scanAccount(ctx, aws.Config{Region: "us-east-1"}, acct, q, risky)
	if err != nil {
		t.Fatal(err)
	}
	return rows, set
}

func TestS3Posture(t *testing.T) {
	rows, set := s3Scan(t, "", false)
	eq(t, col(rows, 1), "open", "locked", "denied")
	eq(t, rows[0].Cells[3:8], "none", "PUBLIC", "none", "off", "off")
	eq(t, rows[1].Cells[3:8], "full", "no policy", "aws:kms", "Enabled", "on")
	eq(t, rows[2].Cells[3:8], "n/a", "n/a", "n/a", "n/a", "off")
	if !strings.HasPrefix(rows[0].Cells[9], "RISK:") || !strings.Contains(rows[0].Cells[9], "no default encryption") {
		t.Fatalf("risk %q", rows[0].Cells[9])
	}
	if rows[1].Cells[9] != "" || rows[2].Cells[9] != "" {
		t.Fatal("locked and denied buckets are not flagged")
	}
	if len(rows[0].Cells) != len((&s3Posture{}).Columns()) {
		t.Fatal("column count")
	}
	// Cross-region: per-bucket calls use a client for the bucket's own region.
	if got := set.calls["open"]; len(got) != 1 || got[0] != "eu-west-1" {
		t.Fatalf("open served by %v", got)
	}
	if got := set.calls["locked"]; len(got) != 1 || got[0] != "us-east-1" {
		t.Fatalf("locked served by %v", got)
	}
	seen := map[string]bool{}
	for _, r := range set.regions {
		if seen[r] {
			t.Fatalf("region client %s created twice", r)
		}
		seen[r] = true
	}
}

func TestS3Filters(t *testing.T) {
	rows, _ := s3Scan(t, "LOCK", false)
	eq(t, col(rows, 1), "locked")
	rows, _ = s3Scan(t, "", true)
	eq(t, col(rows, 1), "open")
	if _, err := (&s3Posture{}).Run(ctx, awsx.Env{}, map[string]string{"risky": "maybe"}); err == nil {
		t.Fatal("want risky error")
	}
}

// ---- ecr ----

type fakeECR struct{}

func (fakeECR) DescribeRepositories(_ context.Context, in *ecr.DescribeRepositoriesInput, _ ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error) {
	if in.NextToken == nil {
		return &ecr.DescribeRepositoriesOutput{NextToken: aws.String("n"), Repositories: []ecrtypes.Repository{
			{RepositoryName: aws.String("web"), RepositoryUri: aws.String("1.dkr/web"), ImageTagMutability: ecrtypes.ImageTagMutabilityMutable,
				ImageScanningConfiguration: &ecrtypes.ImageScanningConfiguration{ScanOnPush: true},
				EncryptionConfiguration:    &ecrtypes.EncryptionConfiguration{EncryptionType: ecrtypes.EncryptionTypeKms}}}}, nil
	}
	return &ecr.DescribeRepositoriesOutput{Repositories: []ecrtypes.Repository{
		{RepositoryName: aws.String("api"), RepositoryUri: aws.String("1.dkr/api")},
		{RepositoryName: aws.String("db"), RepositoryUri: aws.String("1.dkr/db")}}}, nil
}

func (fakeECR) GetLifecyclePolicy(_ context.Context, in *ecr.GetLifecyclePolicyInput, _ ...func(*ecr.Options)) (*ecr.GetLifecyclePolicyOutput, error) {
	switch *in.RepositoryName {
	case "api":
		return nil, apiErr("LifecyclePolicyNotFoundException")
	case "db":
		return nil, apiErr("AccessDeniedException")
	}
	return &ecr.GetLifecyclePolicyOutput{}, nil
}

func TestECR(t *testing.T) {
	m := &ecrRepos{}
	rows, err := m.scanTarget(ctx, fakeECR{}, acct, "us-east-1", "")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, col(rows, 2), "web", "api", "db")
	eq(t, col(rows, 6), "yes", "none", "n/a")
	eq(t, rows[0].Cells[4:6], "on", "MUTABLE")
	eq(t, rows[0].Cells[7:8], "KMS")
	rows, _ = m.scanTarget(ctx, fakeECR{}, acct, "r", "DKR/d")
	eq(t, col(rows, 2), "db")
}

// ---- efs ----

type fakeEFS struct{}

func (fakeEFS) DescribeFileSystems(_ context.Context, in *efs.DescribeFileSystemsInput, _ ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error) {
	if in.Marker == nil {
		return &efs.DescribeFileSystemsOutput{NextMarker: aws.String("m"), FileSystems: []efstypes.FileSystemDescription{
			{FileSystemId: aws.String("fs-1"), Name: aws.String("shared"), Encrypted: aws.Bool(true), SizeInBytes: &efstypes.FileSystemSize{Value: 2 << 30},
				PerformanceMode: efstypes.PerformanceModeGeneralPurpose, ThroughputMode: efstypes.ThroughputModeProvisioned,
				ProvisionedThroughputInMibps: aws.Float64(64), NumberOfMountTargets: 3}}}, nil
	}
	return &efs.DescribeFileSystemsOutput{FileSystems: []efstypes.FileSystemDescription{
		{FileSystemId: aws.String("fs-2"), Name: aws.String("scratch")},
		{FileSystemId: aws.String("fs-3")}}}, nil
}

func (fakeEFS) DescribeBackupPolicy(_ context.Context, in *efs.DescribeBackupPolicyInput, _ ...func(*efs.Options)) (*efs.DescribeBackupPolicyOutput, error) {
	switch *in.FileSystemId {
	case "fs-2":
		return nil, apiErr("PolicyNotFound")
	case "fs-3":
		return nil, apiErr("AccessDeniedException")
	}
	return &efs.DescribeBackupPolicyOutput{BackupPolicy: &efstypes.BackupPolicy{Status: efstypes.StatusEnabled}}, nil
}

func TestEFS(t *testing.T) {
	m := &efsFind{}
	rows, err := m.scanTarget(ctx, fakeEFS{}, acct, "us-east-1", "")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, col(rows, 2), "fs-1", "fs-2", "fs-3")
	eq(t, col(rows, 8), "on", "off", "n/a")
	eq(t, rows[0].Cells[4:8], "2.00", "yes", "generalPurpose", "provisioned (64 MiB/s)")
	rows, _ = m.scanTarget(ctx, fakeEFS{}, acct, "r", "SCRATCH")
	eq(t, col(rows, 2), "fs-2")
}

func TestModuleContracts(t *testing.T) {
	ms := []module.Module{&kmsKeys{}, &securityServices{}, &s3Posture{}, &ecrRepos{}, &efsFind{}}
	for _, m := range ms {
		if m.ID() == "" || m.Category() == "" || len(m.Columns()) == 0 {
			t.Fatalf("%T incomplete", m)
		}
	}
	if (&s3Posture{}).Category() != "Storage" || (&kmsKeys{}).Category() != "Security" {
		t.Fatal("categories")
	}
}
