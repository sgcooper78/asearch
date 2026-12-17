package awsx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
)

type fakeOrg struct {
	pages []*organizations.ListAccountsOutput
}

func (f *fakeOrg) ListAccounts(_ context.Context, in *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	i := 0
	if in.NextToken != nil {
		i = int((*in.NextToken)[0] - 48)
	}
	return f.pages[i], nil
}

func TestOrgSource(t *testing.T) {
	f := &fakeOrg{pages: []*organizations.ListAccountsOutput{
		{Accounts: []orgtypes.Account{
			{Id: aws.String("111"), Name: aws.String("a"), Email: aws.String("a@x"), Status: orgtypes.AccountStatusActive},
			{Id: aws.String("222"), Name: aws.String("s"), Status: orgtypes.AccountStatusSuspended},
		}, NextToken: aws.String("1")},
		{Accounts: []orgtypes.Account{{Id: aws.String("333"), Name: aws.String("c"), Status: orgtypes.AccountStatusActive}}},
	}}
	got, err := NewOrgSourceWithClient(f).Accounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Account{{ID: "111", Name: "a", Email: "a@x"}, {ID: "333", Name: "c"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	src := NewOrgSourceWithClient(f)
	src.Accounts(context.Background())
	if src.Skipped() != 1 {
		t.Fatalf("skipped=%d", src.Skipped())
	}
}

func TestProfileSource(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config")
	os.WriteFile(p, []byte(`[default]
region = us-east-1
[profile dev]
sso_account_id = 123456789012
[profile ops]
role_arn = arn:aws:iam::210987654321:role/x
[sso-session foo]
sso_region = us-east-1
`), 0o600)
	got, err := NewProfileSource(p).Accounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Account{
		{ID: "123456789012", Name: "dev", Profile: "dev"},
		{ID: "210987654321", Name: "ops", Profile: "ops"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestRoleConfigFactory(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "eu-west-1"}, "R")
	var arns []string
	profLoads := 0
	f.assume = func(b aws.Config, arn, _ string) aws.Config { arns = append(arns, arn); return b }
	f.loadProfile = func(_ context.Context, p string) (aws.Config, error) {
		profLoads++
		return aws.Config{Region: "p-" + p}, nil
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := f.ConfigFor(ctx, Account{ID: "111111111111"}); err != nil {
			t.Fatal(err)
		}
		c, _ := f.ConfigFor(ctx, Account{ID: "222222222222", Profile: "dev"})
		if c.Region != "p-dev" {
			t.Fatal("profile not used")
		}
	}
	if len(arns) != 1 || !strings.HasSuffix(arns[0], "iam::111111111111:role/R") || profLoads != 1 {
		t.Fatalf("arns=%v profLoads=%d", arns, profLoads)
	}
	if _, err := f.ConfigFor(ctx, Account{}); err == nil {
		t.Fatal("want error")
	}
}

func TestRoleConfigFactoryPartitionAndRegionFallback(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "us-gov-west-1"}, "R")
	var arn string
	f.assume = func(b aws.Config, a, _ string) aws.Config { arn = a; return b }
	f.loadProfile = func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil }
	ctx := context.Background()
	if _, err := f.ConfigFor(ctx, Account{ID: "111111111111"}); err != nil {
		t.Fatal(err)
	}
	if arn != "arn:aws-us-gov:iam::111111111111:role/R" || f.Partition() != "aws-us-gov" {
		t.Fatalf("arn=%q part=%q", arn, f.Partition())
	}
	c, err := f.ConfigFor(ctx, Account{Profile: "p"})
	if err != nil || c.Region != "us-gov-west-1" {
		t.Fatalf("region=%q err=%v", c.Region, err)
	}
}

func TestRoleConfigFactoryNoLockDuringLoadAndSingleflight(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "us-east-1"}, "R")
	started := make(chan struct{})
	release := make(chan struct{})
	var loads int32
	f.loadProfile = func(_ context.Context, p string) (aws.Config, error) {
		if p == "slow" {
			atomic.AddInt32(&loads, 1)
			select {
			case <-started:
			default:
				close(started)
			}
			<-release
		}
		return aws.Config{Region: "r"}, nil
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.ConfigFor(ctx, Account{Profile: "slow"}) }()
	}
	<-started
	done := make(chan struct{})
	go func() { f.ConfigFor(ctx, Account{Profile: "fast"}); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("other key blocked behind slow load")
	}
	close(release)
	wg.Wait()
	if n := atomic.LoadInt32(&loads); n != 1 {
		t.Fatalf("slow profile loaded %d times", n)
	}
}

func TestRoleConfigFactoryFailureNotCached(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "us-east-1"}, "R")
	n := 0
	f.loadProfile = func(context.Context, string) (aws.Config, error) {
		n++
		if n == 1 {
			return aws.Config{}, errors.New("sso expired")
		}
		return aws.Config{Region: "r"}, nil
	}
	if _, err := f.ConfigFor(context.Background(), Account{Profile: "p"}); err == nil {
		t.Fatal("want error")
	}
	if _, err := f.ConfigFor(context.Background(), Account{Profile: "p"}); err != nil {
		t.Fatal(err)
	}
}

func TestProfileSourceCommentsCaseDedupe(t *testing.T) {
	cfg := `[default]
region = us-east-1
[profile Prod]
SSO_Account_ID = 123456789012   # prod account
[profile prod-admin]
role_arn = arn:aws:iam::123456789012:role/admin ; admin
[profile other]
sso_account_id = 999999999999 ;x
`
	got, err := parseProfiles(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[0].ID != "123456789012" {
		t.Fatalf("raw parse: %+v", got)
	}
	u := usableAccounts(got)
	want := []Account{
		{ID: "123456789012", Name: "Prod, prod-admin", Profile: "Prod"},
		{ID: "999999999999", Name: "other", Profile: "other"},
	}
	sort.Slice(u, func(i, j int) bool { return u[i].ID < u[j].ID })
	if !reflect.DeepEqual(u, want) {
		t.Fatalf("got %+v", u)
	}
}

func TestProfileSourceOnlyIDLessProfilesKept(t *testing.T) {
	got, _ := parseProfiles(strings.NewReader("[default]\n[profile a]\n"))
	if u := usableAccounts(got); len(u) != 2 {
		t.Fatalf("got %+v", u)
	}
}
