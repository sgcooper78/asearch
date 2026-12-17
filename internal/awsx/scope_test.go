package awsx

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/smithy-go"
)

type fakeScopeOrg struct {
	desc    *organizations.DescribeOrganizationOutput
	descErr error
	listErr error
}

func (f fakeScopeOrg) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	return f.desc, f.descErr
}
func (f fakeScopeOrg) ListAccounts(_ context.Context, in *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	if in.MaxResults == nil || *in.MaxResults != 1 {
		return nil, errors.New("MaxResults must be 1")
	}
	return &organizations.ListAccountsOutput{}, f.listErr
}

func orgOut(mgmt string) *organizations.DescribeOrganizationOutput {
	return &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{
		Id: aws.String("o-abc"), MasterAccountId: aws.String(mgmt)}}
}

func TestDetectScope(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}
	tests := []struct {
		name string
		f    fakeScopeOrg
		want ScopeKind
		list bool
		mgmt string
	}{
		{"management", fakeScopeOrg{desc: orgOut("111")}, ScopeManagement, true, "111"},
		{"delegated", fakeScopeOrg{desc: orgOut("999")}, ScopeDelegatedAdmin, true, "999"},
		{"member list denied", fakeScopeOrg{desc: orgOut("999"), listErr: denied}, ScopeMember, false, "999"},
		{"standalone", fakeScopeOrg{descErr: &orgtypes.AWSOrganizationsNotInUseException{}}, ScopeStandalone, false, ""},
		{"describe denied", fakeScopeOrg{descErr: denied}, ScopeMember, false, ""},
		{"describe other error", fakeScopeOrg{descErr: errors.New("boom")}, ScopeMember, false, ""},
		{"arn fallback", fakeScopeOrg{desc: &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{
			MasterAccountArn: aws.String("arn:aws:organizations::111:account/o-abc/111")}}}, ScopeManagement, true, "111"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := detectScope(context.Background(), tc.f, Identity{Account: "111"})
			if err != nil {
				t.Fatal(err)
			}
			if sc.Kind != tc.want || sc.CanListAccounts != tc.list || sc.ManagementAccountID != tc.mgmt || sc.CallerAccountID != "111" {
				t.Fatalf("%+v", sc)
			}
			if (tc.want == ScopeMember || tc.want == ScopeStandalone) && sc.Reason == "" {
				t.Fatal("want a reason")
			}
		})
	}
}

func TestDetectScopeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := detectScope(ctx, fakeScopeOrg{desc: orgOut("111")}, Identity{Account: "111"}); err == nil {
		t.Fatal("want ctx error")
	}
}

type fakeAlias struct {
	out *iam.ListAccountAliasesOutput
	err error
}

func (f fakeAlias) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	return f.out, f.err
}

func TestSelfSource(t *testing.T) {
	id := Identity{Account: "222"}
	for _, tc := range []struct {
		name string
		a    aliasAPI
		want string
	}{
		{"alias", fakeAlias{out: &iam.ListAccountAliasesOutput{AccountAliases: []string{"foo"}}}, "foo"},
		{"denied", fakeAlias{err: errors.New("denied")}, "this account"},
		{"none", fakeAlias{out: &iam.ListAccountAliasesOutput{}}, "this account"},
	} {
		got, err := (&selfSource{id: id, alias: tc.a}).Accounts(context.Background())
		if err != nil || len(got) != 1 || got[0].ID != "222" || got[0].Name != tc.want {
			t.Fatalf("%s: %+v %v", tc.name, got, err)
		}
	}
}

func TestSelfConfigFactory(t *testing.T) {
	f := NewSelfConfigFactory(aws.Config{Region: "eu-west-1"}, Identity{Account: "222"})
	c, err := f.ConfigFor(context.Background(), Account{ID: "222"})
	if err != nil || c.Region != "eu-west-1" {
		t.Fatal(c, err)
	}
	if _, err := f.ConfigFor(context.Background(), Account{ID: "333"}); err == nil {
		t.Fatal("want error for other account")
	}
}

func TestRoleFactoryWithSelf(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "us-east-1"}, "").WithSelf("111")
	f.assume = func(aws.Config, string, string) aws.Config { t.Fatal("assumed role for self"); return aws.Config{} }
	c, err := f.ConfigFor(context.Background(), Account{ID: "111"})
	if err != nil || c.Region != "us-east-1" {
		t.Fatal(c, err)
	}
	called := false
	f.assume = func(b aws.Config, arn, _ string) aws.Config { called = true; return b }
	if _, err := f.ConfigFor(context.Background(), Account{ID: "222"}); err != nil || !called {
		t.Fatal("other accounts must assume", err)
	}
}
