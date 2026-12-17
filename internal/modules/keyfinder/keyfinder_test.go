package keyfinder

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
)

type fakeSTS struct {
	acct string
	err  error
}

func (f fakeSTS) GetAccessKeyInfo(context.Context, *sts.GetAccessKeyInfoInput, ...func(*sts.Options)) (*sts.GetAccessKeyInfoOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetAccessKeyInfoOutput{Account: aws.String(f.acct)}, nil
}

type fakeIAM struct {
	has bool
	err error
}

func (f fakeIAM) GetAccessKeyLastUsed(context.Context, *iam.GetAccessKeyLastUsedInput, ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if !f.has {
		return nil, &smithy.GenericAPIError{Code: "NoSuchEntity", Message: "nope"}
	}
	return &iam.GetAccessKeyLastUsedOutput{
		UserName: aws.String("alice"),
		AccessKeyLastUsed: &iamtypes.AccessKeyLastUsed{
			LastUsedDate: aws.Time(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
			ServiceName:  aws.String("s3"), Region: aws.String("us-east-1"),
		},
	}, nil
}

func (f fakeIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: []iamtypes.AccessKeyMetadata{
		{AccessKeyId: aws.String("AKIAX"), Status: iamtypes.StatusTypeActive, CreateDate: aws.Time(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))},
	}}, nil
}

// cfgFactory encodes the account ID in Region so fakes can key off it.
type cfgFactory struct{}

func (cfgFactory) ConfigFor(_ context.Context, a awsx.Account) (aws.Config, error) {
	if a.ID == "bad" {
		return aws.Config{}, errors.New("assume denied")
	}
	return aws.Config{Region: a.ID}, nil
}

func newFake(stsF fakeSTS, owner string, iamErr map[string]error) *finder {
	return &finder{
		newSTS: func(aws.Config) stsAPI { return stsF },
		newIAM: func(c aws.Config) iamAPI { return fakeIAM{has: c.Region == owner, err: iamErr[c.Region]} },
		run:    fanoutRun,
	}
}

func collect(t *testing.T, f *finder, env awsx.Env, p map[string]string) []Row {
	t.Helper()
	ch, err := f.Run(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	var rows []Row
	for r := range ch {
		rows = append(rows, r)
	}
	return rows
}

var accts = []awsx.Account{{ID: "111", Name: "a"}, {ID: "222", Name: "b"}, {ID: "bad", Name: "c"}}

func TestMeta(t *testing.T) {
	f := &finder{}
	if f.Category() != "Security" || len(f.Columns()) != 5 || len(f.Params()) == 0 {
		t.Fatal("bad metadata")
	}
}

func TestFastPath(t *testing.T) {
	f := newFake(fakeSTS{acct: "222"}, "222", nil)
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	if len(rows) != 1 || rows[0].Cells[0] != "b" || rows[0].Cells[2] != "alice" || rows[0].Cells[3] != "Active" || rows[0].Detail == "" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestFastPathUnselectedAccount(t *testing.T) {
	f := newFake(fakeSTS{acct: "999"}, "", nil)
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	if len(rows) != 1 || rows[0].Cells[1] != "999" || rows[0].Err != nil || rows[0].Detail == "" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestDeepFallbackOnSTSFailure(t *testing.T) {
	f := newFake(fakeSTS{err: errors.New("denied")}, "222", nil)
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	var hit int
	for _, r := range rows {
		if r.Err == nil && len(r.Cells) > 2 && r.Cells[2] == "alice" {
			hit++
		}
	}
	if hit != 1 {
		t.Fatalf("hit=%d rows=%+v", hit, rows)
	}
}

func TestDeepExplicit(t *testing.T) {
	f := newFake(fakeSTS{acct: "111"}, "222", nil) // STS would mislead; deep must ignore it
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX", "deep": "true"})
	var hit bool
	for _, r := range rows {
		if r.Err == nil && r.Cells[2] == "alice" && r.Cells[0] == "b" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestDeepNotFound(t *testing.T) {
	f := newFake(fakeSTS{}, "nowhere", map[string]error{"222": errors.New("AccessDenied")})
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX", "deep": "true"})
	var errs int
	for _, r := range rows {
		if r.Err != nil {
			errs++
		}
	}
	last := rows[len(rows)-1]
	if !strings.HasPrefix(last.Cells[0], "NOT FOUND in 1 accounts, but 2 accounts could not be checked") || last.Err == nil || errs != 3 ||
		!strings.Contains(last.Detail, "assume denied") {
		t.Fatalf("errs=%d rows=%+v", errs, rows)
	}
}

func TestDeepAllFailed(t *testing.T) {
	f := newFake(fakeSTS{}, "x", nil)
	rows := collect(t, f, awsx.Env{Accounts: []awsx.Account{{ID: "bad", Name: "c"}}, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX", "deep": "true"})
	last := rows[len(rows)-1]
	if last.Err == nil || last.Cells[0] == "(not found)" {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestDeepCleanNotFound(t *testing.T) {
	f := newFake(fakeSTS{}, "nowhere", nil)
	rows := collect(t, f, awsx.Env{Accounts: accts[:2], Configs: cfgFactory{}}, map[string]string{"key": "AKIAX", "deep": "true"})
	if len(rows) != 1 || rows[0].Cells[0] != "(not found)" || rows[0].Err != nil {
		t.Fatalf("rows=%+v", rows)
	}
}

type noListIAM struct {
	fakeIAM
	keys []iamtypes.AccessKeyMetadata
	err  error
}

func (n noListIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: n.keys}, n.err
}

func TestStatusNeverBlank(t *testing.T) {
	for name, tc := range map[string]struct {
		li   noListIAM
		want string
	}{
		"denied":    {noListIAM{fakeIAM: fakeIAM{has: true}, err: &smithy.GenericAPIError{Code: "AccessDenied"}}, "unknown: ListAccessKeys denied"},
		"notlisted": {noListIAM{fakeIAM: fakeIAM{has: true}}, "key not listed"},
	} {
		tc := tc
		f := &finder{newSTS: func(aws.Config) stsAPI { return fakeSTS{acct: "222"} }, newIAM: func(aws.Config) iamAPI { return tc.li }, run: fanoutRun}
		rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
		if len(rows) != 1 || rows[0].Cells[3] != tc.want {
			t.Fatalf("%s: %+v", name, rows)
		}
	}
}

func TestLookupAccount(t *testing.T) {
	as := []awsx.Account{{Profile: "prod", Name: "prod"}, {ID: "222", Name: "b"}}
	if a, ok := lookupAccount(as, "222"); !ok || a.Name != "b" {
		t.Fatal("id match")
	}
	if a, ok := lookupAccount(as, "prod"); !ok || a.Profile != "prod" {
		t.Fatal("profile match")
	}
	if _, ok := lookupAccount(as, "333"); ok {
		t.Fatal("unexpected match")
	}
}

func TestValidation(t *testing.T) {
	f := newFake(fakeSTS{}, "", nil)
	if _, err := f.Run(context.Background(), awsx.Env{}, map[string]string{}); err == nil {
		t.Fatal("expected error for missing key")
	}
	if _, err := f.Run(context.Background(), awsx.Env{}, map[string]string{"key": "x", "deep": "maybe"}); err == nil {
		t.Fatal("expected error for bad deep")
	}
}

// The owner is known from STS, so details must be looked up even when that
// account was not selected.
func TestFastPathLooksUpUnselectedOwner(t *testing.T) {
	f := newFake(fakeSTS{acct: "999"}, "999", nil)
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	if len(rows) != 1 || rows[0].Cells[1] != "999" || rows[0].Cells[2] != "alice" || rows[0].Cells[3] != "Active" || rows[0].Cells[4] == "never" {
		t.Fatalf("unselected owner should still be enriched: %+v", rows)
	}
}

// A failed IAM lookup must say why in the visible cells, not only in Detail.
func TestFastPathLookupFailureIsVisible(t *testing.T) {
	f := newFake(fakeSTS{acct: "bad"}, "bad", nil) // ConfigFor("bad") fails
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	if len(rows) != 1 || rows[0].Cells[3] != "lookup failed" || rows[0].Cells[4] != "cannot access account" || rows[0].Detail == "" {
		t.Fatalf("failure should be visible in cells: %+v", rows)
	}
	f = newFake(fakeSTS{acct: "222"}, "222", map[string]error{"222": &smithy.GenericAPIError{Code: "AccessDenied", Message: "no iam"}})
	rows = collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "AKIAX"})
	if rows[0].Cells[4] != "no IAM read access" {
		t.Fatalf("got %+v", rows[0].Cells)
	}
}

func TestFastPathKeyNotInIAM(t *testing.T) {
	f := newFake(fakeSTS{acct: "222"}, "", nil) // IAM says NoSuchEntity
	rows := collect(t, f, awsx.Env{Accounts: accts, Configs: cfgFactory{}}, map[string]string{"key": "ASIAX"})
	if len(rows) != 1 || rows[0].Cells[3] != "not found in IAM" || rows[0].Cells[4] != "temporary (ASIA) key: no IAM user" {
		t.Fatalf("got %+v", rows)
	}
}
