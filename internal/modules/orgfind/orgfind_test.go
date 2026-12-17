package orgfind

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/identitystore"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/ssoadmin/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

func collect(t *testing.T, m module.Module, params map[string]string) []module.Row {
	t.Helper()
	ch, err := m.Run(context.Background(), awsx.Env{}, params)
	if err != nil {
		t.Fatal(err)
	}
	var rows []module.Row
	for r := range ch {
		if len(r.Cells) != len(m.Columns()) {
			t.Fatalf("row has %d cells, want %d", len(r.Cells), len(m.Columns()))
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 || !rows[len(rows)-1].Summary {
		t.Fatal("last row must be Summary")
	}
	return rows
}

func data(rows []module.Row) []module.Row {
	var out []module.Row
	for _, r := range rows {
		if !r.Summary {
			out = append(out, r)
		}
	}
	return out
}

type fakeOrg struct {
	orgAPI
	err      error // returned by DescribeOrganization
	pageSize int
	policies map[string][]orgtypes.PolicySummary
	content  map[string]string
	targets  map[string][]orgtypes.PolicyTargetSummary
}

func (f *fakeOrg) DescribeOrganization(ctx context.Context, in *organizations.DescribeOrganizationInput, _ ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{MasterAccountId: aws.String("111111111111")}}, nil
}

func (f *fakeOrg) ListAccounts(ctx context.Context, in *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	all := []orgtypes.Account{
		{Id: aws.String("111111111111"), Name: aws.String("mgmt"), Email: aws.String("m@x.com"), State: orgtypes.AccountStateActive, JoinedMethod: orgtypes.AccountJoinedMethodCreated},
		{Id: aws.String("222222222222"), Name: aws.String("pay"), Email: aws.String("pay@x.com"), State: orgtypes.AccountStateActive, JoinedMethod: orgtypes.AccountJoinedMethodCreated},
		{Id: aws.String("333333333333"), Name: aws.String("old"), Email: aws.String("old@x.com"), State: orgtypes.AccountStateSuspended, JoinedMethod: orgtypes.AccountJoinedMethodInvited},
	}
	start := 0
	if in.NextToken != nil {
		start = int((*in.NextToken)[0] - '0')
	}
	end := start + 1
	if end >= len(all) {
		return &organizations.ListAccountsOutput{Accounts: all[start:]}, nil
	}
	return &organizations.ListAccountsOutput{Accounts: all[start:end], NextToken: aws.String(string(rune('0' + end)))}, nil
}

func (f *fakeOrg) ListRoots(context.Context, *organizations.ListRootsInput, ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	return &organizations.ListRootsOutput{Roots: []orgtypes.Root{{Id: aws.String("r-1"), Name: aws.String("Root")}}}, nil
}

func (f *fakeOrg) ListOrganizationalUnitsForParent(_ context.Context, in *organizations.ListOrganizationalUnitsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	switch aws.ToString(in.ParentId) {
	case "r-1":
		return &organizations.ListOrganizationalUnitsForParentOutput{OrganizationalUnits: []orgtypes.OrganizationalUnit{{Id: aws.String("ou-prod"), Name: aws.String("Prod")}}}, nil
	case "ou-prod":
		return &organizations.ListOrganizationalUnitsForParentOutput{OrganizationalUnits: []orgtypes.OrganizationalUnit{{Id: aws.String("ou-pay"), Name: aws.String("Payments")}}}, nil
	}
	return &organizations.ListOrganizationalUnitsForParentOutput{}, nil
}

func (f *fakeOrg) ListAccountsForParent(_ context.Context, in *organizations.ListAccountsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	m := map[string]string{"r-1": "111111111111", "ou-pay": "222222222222", "ou-prod": "333333333333"}
	if id, ok := m[aws.ToString(in.ParentId)]; ok {
		return &organizations.ListAccountsForParentOutput{Accounts: []orgtypes.Account{{Id: aws.String(id)}}}, nil
	}
	return &organizations.ListAccountsForParentOutput{}, nil
}

func (f *fakeOrg) ListPolicies(_ context.Context, in *organizations.ListPoliciesInput, _ ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error) {
	l := f.policies[string(in.Filter)]
	if in.NextToken == nil && len(l) > 1 {
		return &organizations.ListPoliciesOutput{Policies: l[:1], NextToken: aws.String("n")}, nil
	}
	if in.NextToken != nil {
		return &organizations.ListPoliciesOutput{Policies: l[1:]}, nil
	}
	return &organizations.ListPoliciesOutput{Policies: l}, nil
}

func (f *fakeOrg) DescribePolicy(_ context.Context, in *organizations.DescribePolicyInput, _ ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	return &organizations.DescribePolicyOutput{Policy: &orgtypes.Policy{Content: aws.String(f.content[aws.ToString(in.PolicyId)])}}, nil
}

func (f *fakeOrg) ListTargetsForPolicy(_ context.Context, in *organizations.ListTargetsForPolicyInput, _ ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error) {
	return &organizations.ListTargetsForPolicyOutput{Targets: f.targets[aws.ToString(in.PolicyId)]}, nil
}

func (f *fakeOrg) ListDelegatedAdministrators(context.Context, *organizations.ListDelegatedAdministratorsInput, ...func(*organizations.Options)) (*organizations.ListDelegatedAdministratorsOutput, error) {
	return &organizations.ListDelegatedAdministratorsOutput{DelegatedAdministrators: []orgtypes.DelegatedAdministrator{{Id: aws.String("222222222222"), Name: aws.String("sec")}}}, nil
}

func (f *fakeOrg) ListDelegatedServicesForAccount(context.Context, *organizations.ListDelegatedServicesForAccountInput, ...func(*organizations.Options)) (*organizations.ListDelegatedServicesForAccountOutput, error) {
	return &organizations.ListDelegatedServicesForAccountOutput{DelegatedServices: []orgtypes.DelegatedService{{ServicePrincipal: aws.String("guardduty.amazonaws.com")}}}, nil
}

func (f *fakeOrg) ListAWSServiceAccessForOrganization(context.Context, *organizations.ListAWSServiceAccessForOrganizationInput, ...func(*organizations.Options)) (*organizations.ListAWSServiceAccessForOrganizationOutput, error) {
	return &organizations.ListAWSServiceAccessForOrganizationOutput{EnabledServicePrincipals: []orgtypes.EnabledServicePrincipal{{ServicePrincipal: aws.String("sso.amazonaws.com"), DateEnabled: aws.Time(time.Unix(0, 0))}}}, nil
}

func orgOf(f *fakeOrg) orgFactory { return func(awsx.Env) orgAPI { return f } }

func TestAccountsOUPathAndFilters(t *testing.T) {
	m := &accountsModule{newOrg: orgOf(&fakeOrg{})}
	rows := data(collect(t, m, nil))
	if len(rows) != 3 {
		t.Fatalf("pagination: got %d rows", len(rows))
	}
	byID := map[string]module.Row{}
	for _, r := range rows {
		byID[r.Cells[0]] = r
	}
	if byID["222222222222"].Cells[6] != "Root/Prod/Payments" {
		t.Errorf("path = %q", byID["222222222222"].Cells[6])
	}
	if byID["111111111111"].Cells[7] != "yes" || byID["222222222222"].Cells[7] != "" {
		t.Error("management marker wrong")
	}
	if !strings.Contains(byID["333333333333"].Detail, "OrganizationAccountAccessRole") {
		t.Error("INVITED note missing")
	}
	if r := data(collect(t, m, map[string]string{"status": "suspended"})); len(r) != 1 || r[0].Cells[0] != "333333333333" {
		t.Errorf("status filter: %v", r)
	}
	if r := data(collect(t, m, map[string]string{"joined": "CREATED"})); len(r) != 2 {
		t.Errorf("joined filter: %d", len(r))
	}
	if r := data(collect(t, m, map[string]string{"ou": "prod/pay"})); len(r) != 1 {
		t.Errorf("ou filter: %d", len(r))
	}
	if r := data(collect(t, m, map[string]string{"query": "OLD@"})); len(r) != 1 {
		t.Errorf("query filter: %d", len(r))
	}
	if _, err := m.Run(context.Background(), awsx.Env{}, map[string]string{"status": "bogus"}); err == nil {
		t.Error("bad status should error")
	}
}

func TestNotInOrgErrorRow(t *testing.T) {
	for _, code := range []string{"AWSOrganizationsNotInUseException", "AccessDeniedException"} {
		f := &fakeOrg{err: apiErr{code}}
		mods := []module.Module{&accountsModule{newOrg: orgOf(f)}}
		for _, m := range mods {
			rows := collect(t, m, nil)
			if len(rows) != 2 || rows[0].Err == nil || !strings.Contains(rows[0].Err.Error(), "single-account mode") {
				t.Fatalf("%s: rows = %+v", code, rows)
			}
			if !errors.Is(rows[0].Err, errNeedsMgmt) {
				t.Error("not errNeedsMgmt")
			}
		}
	}
}

func TestPoliciesSearchAndDeny(t *testing.T) {
	f := &fakeOrg{
		policies: map[string][]orgtypes.PolicySummary{
			"SERVICE_CONTROL_POLICY": {
				{Id: aws.String("p-1"), Name: aws.String("FullAWSAccess"), AwsManaged: true},
				{Id: aws.String("p-2"), Name: aws.String("DenyRegions"), Description: aws.String("region lock")},
				{Id: aws.String("p-3"), Name: aws.String("Allowlist")},
			},
			"TAG_POLICY": {{Id: aws.String("p-4"), Name: aws.String("Tags")}},
		},
		content: map[string]string{
			"p-1": `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
			"p-2": `{"Statement":[{"Effect":"Deny","Action":"ec2:RunInstances","Resource":"*"}]}`,
			"p-3": `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`,
			"p-4": `{"tags":{"CostCenter":{}}}`,
		},
		targets: map[string][]orgtypes.PolicyTargetSummary{"p-2": {{TargetId: aws.String("ou-prod"), Name: aws.String("Prod"), Type: orgtypes.TargetTypeOrganizationalUnit}}},
	}
	m := &policiesModule{newOrg: orgOf(f)}
	all := data(collect(t, m, nil))
	if len(all) != 4 {
		t.Fatalf("pagination/all: %d", len(all))
	}
	d := data(collect(t, m, map[string]string{"deny": "true"}))
	if len(d) != 1 || d[0].Cells[0] != "DenyRegions" || d[0].Cells[3] != "1" {
		t.Errorf("deny: %+v", d)
	}
	if !strings.Contains(d[0].Detail, "ou-prod") || !strings.Contains(d[0].Detail, "  \"Statement\"") {
		t.Errorf("detail: %s", d[0].Detail)
	}
	q := data(collect(t, m, map[string]string{"query": "ec2:runinstances"}))
	if len(q) != 1 || q[0].Cells[0] != "DenyRegions" {
		t.Errorf("content search: %+v", q)
	}
	if r := data(collect(t, m, map[string]string{"type": "tag_policy"})); len(r) != 1 {
		t.Errorf("type: %d", len(r))
	}
	if !hasDeny(`{"Statement":{"Effect":"Deny"}}`) || hasDeny(`not json`) {
		t.Error("hasDeny")
	}
	if _, err := m.Run(context.Background(), awsx.Env{}, map[string]string{"type": "TAG_POLICY", "deny": "true"}); err == nil {
		t.Error("deny with TAG_POLICY should error")
	}
}

func TestDelegated(t *testing.T) {
	m := &delegatedModule{newOrg: orgOf(&fakeOrg{})}
	rows := data(collect(t, m, nil))
	if len(rows) != 2 || rows[0].Cells[0] != "delegated-admin" || rows[0].Cells[3] != "guardduty.amazonaws.com" || rows[1].Cells[0] != "trusted-service" {
		t.Errorf("rows: %+v", rows)
	}
	if r := data(collect(t, m, map[string]string{"query": "sso."})); len(r) != 1 {
		t.Errorf("query: %d", len(r))
	}
}

type fakeSSO struct {
	instances []ssotypes.InstanceMetadata
}

func (f *fakeSSO) ListInstances(context.Context, *ssoadmin.ListInstancesInput, ...func(*ssoadmin.Options)) (*ssoadmin.ListInstancesOutput, error) {
	return &ssoadmin.ListInstancesOutput{Instances: f.instances}, nil
}
func (f *fakeSSO) ListPermissionSets(_ context.Context, in *ssoadmin.ListPermissionSetsInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListPermissionSetsOutput, error) {
	if in.NextToken == nil {
		return &ssoadmin.ListPermissionSetsOutput{PermissionSets: []string{"ps-admin"}, NextToken: aws.String("x")}, nil
	}
	return &ssoadmin.ListPermissionSetsOutput{PermissionSets: []string{"ps-ro"}}, nil
}
func (f *fakeSSO) DescribePermissionSet(_ context.Context, in *ssoadmin.DescribePermissionSetInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.DescribePermissionSetOutput, error) {
	n := map[string]string{"ps-admin": "AdministratorAccess", "ps-ro": "ReadOnly"}[aws.ToString(in.PermissionSetArn)]
	return &ssoadmin.DescribePermissionSetOutput{PermissionSet: &ssotypes.PermissionSet{Name: aws.String(n)}}, nil
}
func (f *fakeSSO) ListAccountsForProvisionedPermissionSet(_ context.Context, in *ssoadmin.ListAccountsForProvisionedPermissionSetInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListAccountsForProvisionedPermissionSetOutput, error) {
	return &ssoadmin.ListAccountsForProvisionedPermissionSetOutput{AccountIds: []string{"111111111111", "222222222222"}}, nil
}
func (f *fakeSSO) ListAccountAssignments(_ context.Context, in *ssoadmin.ListAccountAssignmentsInput, _ ...func(*ssoadmin.Options)) (*ssoadmin.ListAccountAssignmentsOutput, error) {
	// the same group is assigned everywhere; a user only to admin in account 2
	out := []ssotypes.AccountAssignment{{PrincipalId: aws.String("g-1"), PrincipalType: ssotypes.PrincipalTypeGroup}}
	if aws.ToString(in.PermissionSetArn) == "ps-admin" && aws.ToString(in.AccountId) == "222222222222" {
		out = append(out, ssotypes.AccountAssignment{PrincipalId: aws.String("u-1"), PrincipalType: ssotypes.PrincipalTypeUser})
	}
	return &ssoadmin.ListAccountAssignmentsOutput{AccountAssignments: out}, nil
}

type fakeIDS struct{ users, groups atomic.Int32 }

func (f *fakeIDS) DescribeUser(context.Context, *identitystore.DescribeUserInput, ...func(*identitystore.Options)) (*identitystore.DescribeUserOutput, error) {
	f.users.Add(1)
	return &identitystore.DescribeUserOutput{UserName: aws.String("alice")}, nil
}
func (f *fakeIDS) DescribeGroup(context.Context, *identitystore.DescribeGroupInput, ...func(*identitystore.Options)) (*identitystore.DescribeGroupOutput, error) {
	f.groups.Add(1)
	return &identitystore.DescribeGroupOutput{DisplayName: aws.String("Platform")}, nil
}

func ssoMod(s *fakeSSO, ids *fakeIDS) *ssoModule {
	return &ssoModule{
		newSSO: func(awsx.Env) ssoAPI { return s },
		newIDS: func(awsx.Env) idsAPI { return ids },
		newOrg: orgOf(&fakeOrg{}),
	}
}

func TestSSOAssignmentsJoinAndCache(t *testing.T) {
	s := &fakeSSO{instances: []ssotypes.InstanceMetadata{{InstanceArn: aws.String("arn:i"), IdentityStoreId: aws.String("d-1")}}}
	ids := &fakeIDS{}
	m := ssoMod(s, ids)
	rows := data(collect(t, m, nil))
	// 2 permission sets x 2 accounts of group + 1 user = 5
	if len(rows) != 5 {
		t.Fatalf("rows = %d", len(rows))
	}
	if ids.groups.Load() != 1 || ids.users.Load() != 1 {
		t.Errorf("name cache: groups=%d users=%d", ids.groups.Load(), ids.users.Load())
	}
	u := data(collect(t, m, map[string]string{"principal_type": "user"}))
	if len(u) != 1 || u[0].Cells[0] != "222222222222" || u[0].Cells[1] != "pay" || u[0].Cells[2] != "AdministratorAccess" || u[0].Cells[4] != "alice" {
		t.Errorf("user rows: %+v", u)
	}
	if r := data(collect(t, m, map[string]string{"permission_set": "readonly"})); len(r) != 2 {
		t.Errorf("permission_set filter: %d", len(r))
	}
	if r := data(collect(t, m, map[string]string{"account": "111111111111"})); len(r) != 2 {
		t.Errorf("account filter: %d", len(r))
	}
	if r := data(collect(t, m, map[string]string{"query": "alice"})); len(r) != 1 {
		t.Errorf("query: %d", len(r))
	}
}

func TestSSONoInstanceRow(t *testing.T) {
	rows := collect(t, ssoMod(&fakeSSO{}, &fakeIDS{}), nil)
	if len(rows) != 2 || rows[0].Err == nil || !strings.Contains(rows[0].Err.Error(), "no IAM Identity Center instance") {
		t.Fatalf("rows: %+v", rows)
	}
}
