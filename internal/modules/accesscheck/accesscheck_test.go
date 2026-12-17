package accesscheck

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type fakeFactory struct {
	role string
	fail map[string]error
}

func (f *fakeFactory) ConfigFor(_ context.Context, a awsx.Account) (aws.Config, error) {
	return aws.Config{Region: "eu-west-1", AppID: a.ID}, nil
}

// fakes keyed by cfg.AppID (account ID).
type fakeSTS struct {
	id  string
	err map[string]error
}

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if e := f.err[f.id]; e != nil {
		return nil, e
	}
	return &sts.GetCallerIdentityOutput{Arn: aws.String("arn:aws:sts::" + f.id + ":assumed-role/R/s")}, nil
}

type fakeIAM struct{ err error }

func (f fakeIAM) ListUsers(context.Context, *iam.ListUsersInput, ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	return &iam.ListUsersOutput{}, f.err
}

type fakeS3 struct{ err error }

func (f fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{}, f.err
}

type fakeEC2 struct{ err error }

func (f fakeEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{}, nil
}
func (f fakeEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{}, f.err
}

func denied() error {
	return &smithy.GenericAPIError{Code: "AccessDenied", Message: "nope"}
}

func newChecker(stsErr map[string]error, iamErr, s3Err, ec2Err error) *checker {
	return &checker{
		newSTS: func(c aws.Config) stsAPI { return fakeSTS{id: c.AppID, err: stsErr} },
		newIAM: func(aws.Config) iamAPI { return fakeIAM{iamErr} },
		newS3:  func(aws.Config) s3API { return fakeS3{s3Err} },
		newEC2: func(aws.Config) ec2API { return fakeEC2{ec2Err} },
		newFactory: func(aws.Config, string) awsx.ConfigFactory {
			panic("unexpected factory build")
		},
		loadProfile: func(context.Context, string) (aws.Config, error) {
			return aws.Config{}, errors.New("no such profile")
		},
		resolveRegions: func(context.Context, awsx.Env) ([]string, error) { return []string{"eu-west-1"}, nil },
	}
}

func accts(ids ...string) []awsx.Account {
	var a []awsx.Account
	for _, id := range ids {
		a = append(a, awsx.Account{ID: id, Name: "acct-" + id})
	}
	return a
}

func collect(t *testing.T, c *checker, env awsx.Env, p map[string]string) []module.Row {
	t.Helper()
	ch, err := c.Run(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	var rows []module.Row
	for r := range ch {
		rows = append(rows, r)
	}
	// Rows stream in completion order; sort account rows for stable asserts
	// (the SUMMARY row must stay last).
	if n := len(rows); n > 1 && rows[n-1].Cells[0] == "SUMMARY" {
		sort.SliceStable(rows[:n-1], func(i, j int) bool { return rows[i].Cells[1] < rows[j].Cells[1] })
	}
	return rows
}

func TestSuccess(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	rows := collect(t, c, awsx.Env{Accounts: accts("111", "222"), Configs: &fakeFactory{}}, nil)
	if len(rows) != 3 {
		t.Fatalf("rows=%d", len(rows))
	}
	r := rows[0]
	if r.Err != nil || r.Cells[2] != "OK" || !strings.Contains(r.Cells[3], "assumed-role") || r.Cells[4] != "-" || r.Cells[8] != "ok" {
		t.Fatalf("bad row %+v", r)
	}
	if !strings.Contains(r.Detail, "arn:aws:iam::111:role/"+awsx.DefaultRoleName) {
		t.Fatalf("detail: %s", r.Detail)
	}
	last := rows[2]
	if last.Cells[0] != "SUMMARY" || !strings.Contains(last.Cells[8], "2/2 accounts OK (0 failed)") {
		t.Fatalf("summary %+v", last)
	}
}

func TestAssumeRoleDenied(t *testing.T) {
	c := newChecker(map[string]error{"222": denied()}, nil, nil, nil)
	rows := collect(t, c, awsx.Env{Accounts: accts("111", "222"), Configs: &fakeFactory{}}, map[string]string{"deep": "true"})
	var bad module.Row
	for _, r := range rows {
		if r.Cells[1] == "222" {
			bad = r
		}
	}
	if bad.Err != nil || bad.Cells[2] != "FAILED" || bad.Cells[4] != "-" {
		t.Fatalf("bad row %+v", bad)
	}
	if !strings.Contains(bad.Cells[8], "trust policy") || !strings.Contains(bad.Detail, "Suggested fix") {
		t.Fatalf("diagnosis %q", bad.Cells[8])
	}
	if s := rows[len(rows)-1]; !strings.Contains(s.Cells[8], "1/2 accounts OK (1 failed)") {
		t.Fatalf("summary %q", s.Cells[8])
	}
}

func TestPartialDeep(t *testing.T) {
	c := newChecker(nil, denied(), nil, errors.New("boom"))
	rows := collect(t, c, awsx.Env{Accounts: accts("111"), Configs: &fakeFactory{}}, map[string]string{"deep": "true"})
	r := rows[0]
	if r.Cells[2] != "OK" || r.Cells[4] != "denied" || r.Cells[5] != "ok" || !strings.HasPrefix(r.Cells[6], "regions:ok instances:error") {
		t.Fatalf("cells %v", r.Cells)
	}
	if !strings.Contains(r.Cells[8], "limited read access") {
		t.Fatalf("diag %q", r.Cells[8])
	}
}

func TestSample(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	rows := collect(t, c, awsx.Env{Accounts: accts("1", "2", "3", "4"), Configs: &fakeFactory{}}, map[string]string{"sample": "2"})
	if len(rows) != 3 || !strings.Contains(rows[2].Cells[8], "2/2") {
		t.Fatalf("rows=%d", len(rows))
	}
}

func TestBadSample(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	for _, v := range []string{"abc", "-1", "1.5"} {
		if _, err := c.Run(context.Background(), awsx.Env{}, map[string]string{"sample": v}); err == nil {
			t.Fatalf("expected error for %q", v)
		}
	}
}

func TestRoleOverrideBuildsFactory(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	var gotRole string
	c.newFactory = func(_ aws.Config, role string) awsx.ConfigFactory {
		gotRole = role
		return &fakeFactory{role: role}
	}
	rows := collect(t, c, awsx.Env{Accounts: accts("111")}, map[string]string{"role": "MyRole"})
	if gotRole != "MyRole" || rows[0].Cells[2] != "OK" {
		t.Fatalf("role=%q row=%v", gotRole, rows[0].Cells)
	}
	if !strings.Contains(rows[0].Detail, ":role/MyRole") {
		t.Fatalf("detail %s", rows[0].Detail)
	}
}

func TestProfileError(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	rows := collect(t, c, awsx.Env{Accounts: accts("111"), Configs: &fakeFactory{}}, map[string]string{"profile": "nope"})
	if len(rows) != 1 || rows[0].Err == nil || !strings.Contains(rows[0].Err.Error(), "nope") {
		t.Fatalf("rows %+v", rows)
	}
}

func TestDiagnoseRoleNamesDoNotMisclassify(t *testing.T) {
	for _, name := range []string{"Admin-MFA", "Geofence", "Timeout-Admin"} {
		err := &smithy.GenericAPIError{Code: "AccessDenied", Message: "User is not authorized to perform: sts:AssumeRole on arn:aws:iam::1:role/" + name}
		got, _ := diagnose(err)
		if !strings.Contains(got, "trust policy") {
			t.Errorf("%s -> %q", name, got)
		}
	}
	got, _ := diagnose(&smithy.GenericAPIError{Code: "ExpiredToken", Message: "x"})
	if !strings.Contains(got, "expired") {
		t.Errorf("got %q", got)
	}
}

func TestSummaryLastAndStreams(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	rows := collect(t, c, awsx.Env{Accounts: accts("1", "2", "3"), Configs: &fakeFactory{}}, nil)
	if len(rows) != 4 || rows[3].Cells[0] != "SUMMARY" {
		t.Fatalf("rows=%d", len(rows))
	}
}

func TestCancelledSummary(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch, err := c.Run(ctx, awsx.Env{Accounts: accts("1", "2"), Configs: &fakeFactory{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var last module.Row
	for r := range ch {
		last = r
	}
	if last.Cells[0] != "SUMMARY" || !strings.Contains(last.Cells[8], "cancelled:") || !strings.Contains(last.Cells[8], "/2 checked") {
		t.Fatalf("last %+v", last)
	}
}

func TestOverrideProfileOnlyAccount(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	c.newFactory = func(aws.Config, string) awsx.ConfigFactory { return &fakeFactory{} }
	env := awsx.Env{Accounts: []awsx.Account{{Name: "p", Profile: "prof"}, {ID: "111", Name: "a", Profile: "prof2"}}, Configs: &fakeFactory{}}
	rows := collect(t, c, env, map[string]string{"role": "MyRole"})
	var p, a module.Row
	for _, r := range rows {
		switch r.Cells[0] {
		case "p":
			p = r
		case "a":
			a = r
		}
	}
	if p.Cells[2] == "OK" || !strings.Contains(p.Cells[8], "cannot be applied to profile-sourced") {
		t.Fatalf("profile-only: %v", p.Cells)
	}
	if a.Cells[2] != "OK" || !strings.Contains(a.Detail, ":role/MyRole") {
		t.Fatalf("id+profile: %v %s", a.Cells, a.Detail)
	}
}

func TestDeepRegionPartitionAndFallback(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	c.resolveRegions = func(context.Context, awsx.Env) ([]string, error) {
		return []string{"us-gov-west-1", "eu-west-1", "us-east-1"}, fmt.Errorf("boom: %w", awsx.ErrRegionsFallback)
	}
	rows := collect(t, c, awsx.Env{Accounts: accts("111"), Configs: &fakeFactory{}}, map[string]string{"deep": "true"})
	if !strings.Contains(rows[0].Detail, "ec2:DescribeRegions (eu-west-1)") || !strings.Contains(rows[0].Detail, "static fallback") {
		t.Fatalf("detail %s", rows[0].Detail)
	}
}

func TestDefaultRoleLabel(t *testing.T) {
	c := newChecker(nil, nil, nil, nil)
	c.loadProfile = func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil }
	c.newFactory = func(aws.Config, string) awsx.ConfigFactory { return &fakeFactory{} }
	rows := collect(t, c, awsx.Env{Accounts: accts("111"), Configs: &fakeFactory{}}, map[string]string{"profile": "p"})
	if !strings.Contains(rows[len(rows)-1].Detail, "(default role") {
		t.Fatalf("%s", rows[len(rows)-1].Detail)
	}
}

func TestDiagnose(t *testing.T) {
	cases := map[string]string{
		"operation error STS: GetCallerIdentity, ExpiredToken: expired": "expired",
		"dial tcp: i/o timeout":                                   "network",
		"ThrottlingException: Rate exceeded":                      "throttled",
		"explicit deny in a service control policy":               "SCP",
		"failed to retrieve credentials: AssumeRole AccessDenied": "trust policy",
	}
	for msg, want := range cases {
		got, _ := diagnose(errors.New(msg))
		if !strings.Contains(got, want) {
			t.Errorf("%q -> %q, want %q", msg, got, want)
		}
	}
}
