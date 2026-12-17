package iamdeep

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

var (
	now  = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	acct = awsx.Account{ID: "111111111111", Name: "prod"}
)

func ago(days int) *time.Time { t := now.AddDate(0, 0, -days); return &t }

func enc(s string) *string { e := url.QueryEscape(s); return &e }

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

type fake struct {
	iamAPI
	authPages []*iam.GetAccountAuthorizationDetailsOutput
	authCalls int

	users     []iamtypes.User
	login     map[string]error // missing = ok
	mfa       map[string]int
	keys      map[string][]iamtypes.AccessKeyMetadata
	keyUsed   map[string]*iamtypes.AccessKeyLastUsed
	groupsErr error

	policies []iamtypes.Policy
	docs     map[string]string // arn -> encoded doc
	entRoles map[string][]string
	entCalls int
	mu       sync.Mutex

	summary map[string]int32
	pwErr   error
	pw      *iamtypes.PasswordPolicy
}

func (f *fake) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	i := f.authCalls
	if in.Marker != nil {
		i = int((*in.Marker)[0] - '0')
	}
	f.authCalls++
	return f.authPages[i], nil
}
func (f *fake) ListUsers(context.Context, *iam.ListUsersInput, ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	return &iam.ListUsersOutput{Users: f.users}, nil
}
func (f *fake) GetLoginProfile(_ context.Context, in *iam.GetLoginProfileInput, _ ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error) {
	if err := f.login[*in.UserName]; err != nil {
		return nil, err
	}
	return &iam.GetLoginProfileOutput{}, nil
}
func (f *fake) ListMFADevices(_ context.Context, in *iam.ListMFADevicesInput, _ ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error) {
	return &iam.ListMFADevicesOutput{MFADevices: make([]iamtypes.MFADevice, f.mfa[*in.UserName])}, nil
}
func (f *fake) ListAccessKeys(_ context.Context, in *iam.ListAccessKeysInput, _ ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: f.keys[*in.UserName]}, nil
}
func (f *fake) GetAccessKeyLastUsed(_ context.Context, in *iam.GetAccessKeyLastUsedInput, _ ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error) {
	return &iam.GetAccessKeyLastUsedOutput{AccessKeyLastUsed: f.keyUsed[*in.AccessKeyId]}, nil
}
func (f *fake) ListGroupsForUser(context.Context, *iam.ListGroupsForUserInput, ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	if f.groupsErr != nil {
		return nil, f.groupsErr
	}
	return &iam.ListGroupsForUserOutput{Groups: []iamtypes.Group{{GroupName: aws.String("devs")}}}, nil
}
func (f *fake) ListAttachedUserPolicies(context.Context, *iam.ListAttachedUserPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error) {
	return &iam.ListAttachedUserPoliciesOutput{}, nil
}
func (f *fake) ListPolicies(context.Context, *iam.ListPoliciesInput, ...func(*iam.Options)) (*iam.ListPoliciesOutput, error) {
	return &iam.ListPoliciesOutput{Policies: f.policies}, nil
}
func (f *fake) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: enc(f.docs[*in.PolicyArn])}}, nil
}
func (f *fake) ListEntitiesForPolicy(_ context.Context, in *iam.ListEntitiesForPolicyInput, _ ...func(*iam.Options)) (*iam.ListEntitiesForPolicyOutput, error) {
	f.mu.Lock()
	f.entCalls++
	f.mu.Unlock()
	var rs []iamtypes.PolicyRole
	for _, n := range f.entRoles[*in.PolicyArn] {
		rs = append(rs, iamtypes.PolicyRole{RoleName: aws.String(n)})
	}
	return &iam.ListEntitiesForPolicyOutput{PolicyRoles: rs}, nil
}
func (f *fake) GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error) {
	return &iam.GetAccountSummaryOutput{SummaryMap: f.summary}, nil
}
func (f *fake) GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	if f.pwErr != nil {
		return nil, f.pwErr
	}
	return &iam.GetAccountPasswordPolicyOutput{PasswordPolicy: f.pw}, nil
}
func (f *fake) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	return &iam.ListAccountAliasesOutput{AccountAliases: []string{"acme"}}, nil
}
func (f *fake) ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error) {
	return &iam.ListOpenIDConnectProvidersOutput{OpenIDConnectProviderList: make([]iamtypes.OpenIDConnectProviderListEntry, 2)}, nil
}
func (f *fake) ListSAMLProviders(context.Context, *iam.ListSAMLProvidersInput, ...func(*iam.Options)) (*iam.ListSAMLProvidersOutput, error) {
	return &iam.ListSAMLProvidersOutput{}, nil
}

// ---- roles ----

const (
	trustSvc  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	trustAcct = `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::222222222222:root","*"]},"Action":"sts:AssumeRole"}}`
	trustOIDC = `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"},{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::1:saml-provider/Okta"},"Action":"sts:AssumeRoleWithSAML"}]}`
	adminDoc  = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	s3Doc     = `{"Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::data/*"}]}`
	notActDoc = `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`
)

type authPage = iam.GetAccountAuthorizationDetailsOutput

func fakeRoles() *fake {
	roles := []iamtypes.RoleDetail{
		{RoleName: aws.String("web-app"), Path: aws.String("/"), AssumeRolePolicyDocument: enc(trustSvc), CreateDate: ago(400),
			RoleLastUsed:   &iamtypes.RoleLastUsed{LastUsedDate: ago(5), Region: aws.String("us-east-1")},
			Tags:           []iamtypes.Tag{{Key: aws.String("team"), Value: aws.String("payments")}},
			RolePolicyList: []iamtypes.PolicyDetail{{PolicyName: aws.String("s3rw"), PolicyDocument: enc(s3Doc)}}},
		{RoleName: aws.String("cross"), Path: aws.String("/"), AssumeRolePolicyDocument: enc(trustAcct), CreateDate: ago(300),
			RoleLastUsed:            &iamtypes.RoleLastUsed{LastUsedDate: ago(200), Region: aws.String("eu-west-1")},
			AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyName: aws.String("AdministratorAccess"), PolicyArn: aws.String("arn:aws:iam::aws:policy/AdministratorAccess")}}},
		{RoleName: aws.String("gh"), Path: aws.String("/ci/"), AssumeRolePolicyDocument: enc(trustOIDC), CreateDate: ago(100),
			AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyName: aws.String("custom-s3"), PolicyArn: aws.String("arn:aws:iam::111111111111:policy/custom-s3")}}},
		{RoleName: aws.String("AWSServiceRoleForX"), Path: aws.String("/aws-service-role/x/"), AssumeRolePolicyDocument: enc(trustSvc)},
		{RoleName: aws.String("notact"), Path: aws.String("/"), AssumeRolePolicyDocument: enc(trustSvc),
			RolePolicyList: []iamtypes.PolicyDetail{{PolicyName: aws.String("na"), PolicyDocument: enc(notActDoc)}}},
		{RoleName: aws.String("inlineadmin"), Path: aws.String("/"), AssumeRolePolicyDocument: enc(trustSvc),
			RoleLastUsed:   &iamtypes.RoleLastUsed{LastUsedDate: ago(1)},
			RolePolicyList: []iamtypes.PolicyDetail{{PolicyName: aws.String("everything"), PolicyDocument: enc(adminDoc)}}},
	}
	mp := iamtypes.ManagedPolicyDetail{Arn: aws.String("arn:aws:iam::111111111111:policy/custom-s3"), PolicyName: aws.String("custom-s3"), DefaultVersionId: aws.String("v2"),
		PolicyVersionList: []iamtypes.PolicyVersion{{VersionId: aws.String("v1"), Document: enc(adminDoc)}, {VersionId: aws.String("v2"), IsDefaultVersion: true, Document: enc(`{"Statement":[{"Effect":"Allow","Action":"s3:DeleteBucket","Resource":"*"}]}`)}}}
	// three pages: roles spread, managed policy only on the last page
	return &fake{authPages: []*authPage{
		{RoleDetailList: roles[:2], IsTruncated: true, Marker: aws.String("1")},
		{RoleDetailList: roles[2:5], IsTruncated: true, Marker: aws.String("2")},
		{RoleDetailList: roles[5:], Policies: []iamtypes.ManagedPolicyDetail{mp}},
	}}
}

func names(rows []module.Row) []string {
	var n []string
	for _, r := range rows {
		n = append(n, r.Cells[1])
	}
	return n
}

func runRoles(t *testing.T, f *fake, p roleParams) []module.Row {
	t.Helper()
	m := &rolesModule{now: func() time.Time { return now }}
	rows, err := m.account(context.Background(), f, acct, p)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func sameSet(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(sorted(got), ",") != strings.Join(sorted(want), ",") {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestDecodeDoc(t *testing.T) {
	if got := decodeDoc("%7B%22A%22%3A%22s3%3A*%22%7D"); got != `{"A":"s3:*"}` {
		t.Fatal(got)
	}
	if got := decodeDoc(`{"A":"1+1"}`); got != `{"A":"1+1"}` {
		t.Fatal("already decoded JSON must be untouched:", got)
	}
}

func TestRolesPaginationAndDefaults(t *testing.T) {
	f := fakeRoles()
	rows := runRoles(t, f, roleParams{scope: "all"})
	if f.authCalls != 3 {
		t.Fatalf("pages fetched = %d", f.authCalls)
	}
	// service-linked hidden by default
	sameSet(t, names(rows), "web-app", "cross", "gh", "notact", "inlineadmin")
	rows = runRoles(t, fakeRoles(), roleParams{scope: "all", serviceLinked: true})
	if len(rows) != 6 {
		t.Fatalf("with service linked: %v", names(rows))
	}
	for _, r := range rows {
		if r.Detail == "" || len(r.Cells) != 8 || r.Cells[0] != "prod" {
			t.Fatalf("bad row %+v", r)
		}
	}
}

func TestRoleScopes(t *testing.T) {
	// name scope: role name, path and tags only
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "name", query: "payments"})), "web-app")
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "name", query: "/ci/"})), "gh")
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "name", query: "lambda"})))
	// trust scope
	rows := runRoles(t, fakeRoles(), roleParams{scope: "trust", query: "lambda"})
	sameSet(t, names(rows), "web-app", "notact", "inlineadmin")
	if rows[0].Cells[2] != "trust" {
		t.Fatalf("matched in = %q", rows[0].Cells[2])
	}
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "trust", query: "222222222222"})), "cross")
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "trust", query: "s3rw"})))
	// policy scope: inline name and doc text, attached names, managed doc text
	rows = runRoles(t, fakeRoles(), roleParams{scope: "policy", query: "s3"})
	sameSet(t, names(rows), "web-app", "gh")
	for _, r := range rows {
		if r.Cells[1] == "web-app" && !strings.Contains(r.Cells[2], "inline policy s3rw") {
			t.Fatal(r.Cells[2])
		}
		if r.Cells[1] == "gh" && !strings.Contains(r.Cells[2], "attached policy custom-s3") {
			t.Fatal(r.Cells[2])
		}
	}
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "policy", query: "AdministratorAccess"})), "cross")
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "policy", query: "payments"})))
	// all: combines
	rows = runRoles(t, fakeRoles(), roleParams{scope: "all", query: "lambda"})
	sameSet(t, names(rows), "web-app", "notact", "inlineadmin")
	rows = runRoles(t, fakeRoles(), roleParams{scope: "all", query: "web-app"})
	if len(rows) != 1 || rows[0].Cells[2] != "name" {
		t.Fatalf("%v", rows)
	}
}

func TestRoleActionMatching(t *testing.T) {
	// inline doc (list form) and managed local doc (default version, not v1)
	rows := runRoles(t, fakeRoles(), roleParams{scope: "all", action: "s3:PutObject"})
	sameSet(t, names(rows), "web-app")
	rows = runRoles(t, fakeRoles(), roleParams{scope: "all", action: "s3:DeleteBucket"})
	sameSet(t, names(rows), "gh")
	if !strings.Contains(rows[0].Cells[2], "action in managed policy custom-s3") || !strings.Contains(rows[0].Detail, "s3:DeleteBucket") {
		t.Fatal(rows[0].Cells[2], rows[0].Detail)
	}
	// "*" matches Action "*" string form, and s3:* style actions would too
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "all", action: "*"})), "inlineadmin")
	sameSet(t, names(runRoles(t, fakeRoles(), roleParams{scope: "all", action: "iam:"})))
}

func TestRoleAdminLike(t *testing.T) {
	rows := runRoles(t, fakeRoles(), roleParams{scope: "all", admin: true})
	sameSet(t, names(rows), "cross", "inlineadmin") // AdministratorAccess ARN, Action * Resource *
	// NotAction + Resource * is not counted; v1 admin doc of a managed policy is not the default version
	for _, r := range runRoles(t, fakeRoles(), roleParams{scope: "all"}) {
		want := "no"
		if r.Cells[1] == "cross" || r.Cells[1] == "inlineadmin" {
			want = "yes"
		}
		if r.Cells[4] != want {
			t.Fatalf("%s admin=%s", r.Cells[1], r.Cells[4])
		}
	}
}

func TestStatementShapes(t *testing.T) {
	cases := map[string]bool{
		`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`:          true,
		`{"Statement":[{"Effect":"Allow","Action":["*"],"Resource":["*"]}]}`:    true,
		`{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`:         false,
		`{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`:     false,
		`{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`: false,
		`not json`: false,
	}
	for doc, want := range cases {
		if got := docAdmin(doc); got != want {
			t.Errorf("docAdmin(%s)=%v", doc, got)
		}
	}
}

func TestRoleUnusedDays(t *testing.T) {
	rows := runRoles(t, fakeRoles(), roleParams{scope: "all", unused: 90, hasUnused: true})
	// cross (200d) and never-used gh/notact qualify; web-app (5d) and inlineadmin (1d) do not
	sameSet(t, names(rows), "cross", "gh", "notact")
	for _, r := range rows {
		if r.Cells[1] == "gh" && r.Cells[6] != "never" {
			t.Fatal(r.Cells[6])
		}
		if r.Cells[1] == "cross" && r.Cells[6] != "2024-11-13 (eu-west-1)" {
			t.Fatal(r.Cells[6])
		}
	}
}

func TestTrustSummary(t *testing.T) {
	got := strings.Join(summarizeTrust(trustAcct), ",")
	if got != "*,acct:222222222222" {
		t.Fatal(got)
	}
	got = strings.Join(summarizeTrust(trustOIDC), ",")
	if got != "OIDC:token.actions.githubusercontent.com,SAML:Okta" {
		t.Fatal(got)
	}
	if got := strings.Join(summarizeTrust(trustSvc), ","); got != "svc:lambda.amazonaws.com" {
		t.Fatal(got)
	}
}

// ---- users ----

func fakeUsers() *fake {
	u := func(n string, created int, pw *time.Time) iamtypes.User {
		return iamtypes.User{UserName: aws.String(n), Arn: aws.String("arn:aws:iam::1:user/" + n), CreateDate: ago(created), PasswordLastUsed: pw}
	}
	key := func(id, status string, age int) iamtypes.AccessKeyMetadata {
		return iamtypes.AccessKeyMetadata{AccessKeyId: aws.String(id), Status: iamtypes.StatusType(status), CreateDate: ago(age)}
	}
	return &fake{
		users: []iamtypes.User{
			u("alice", 500, ago(3)),  // console, mfa, recent login, old active key
			u("bob", 500, ago(400)),  // console, no mfa, stale
			u("ci-bot", 500, nil),    // no console, old key used recently
			u("ghost", 500, nil),     // never active, no keys
			u("newbie", 10, nil),     // too young for inactive
			u("denied", 500, ago(1)), // GetLoginProfile denied
		},
		login: map[string]error{
			"ci-bot": apiErr{"NoSuchEntity"}, "ghost": apiErr{"NoSuchEntity"}, "newbie": apiErr{"NoSuchEntity"},
			"denied": apiErr{"AccessDenied"},
		},
		mfa: map[string]int{"alice": 1},
		keys: map[string][]iamtypes.AccessKeyMetadata{
			"alice":  {key("AKIAALICE", "Active", 120)},
			"ci-bot": {key("AKIABOT1", "Active", 800), key("AKIABOT2", "Inactive", 900)},
			"bob":    {key("AKIABOB", "Inactive", 700)},
		},
		keyUsed: map[string]*iamtypes.AccessKeyLastUsed{
			"AKIAALICE": {LastUsedDate: ago(2), ServiceName: aws.String("s3"), Region: aws.String("us-east-1")},
			"AKIABOT1":  {LastUsedDate: ago(10), ServiceName: aws.String("sts"), Region: aws.String("us-west-2")},
			"AKIABOT2":  {},
			"AKIABOB":   {},
		},
	}
}

func runUsers(t *testing.T, f *fake, p userParams) []module.Row {
	t.Helper()
	m := &usersModule{now: func() time.Time { return now }}
	rows, err := m.account(context.Background(), f, acct, p)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestUsersDefaultAndToleratedDenial(t *testing.T) {
	rows := runUsers(t, fakeUsers(), userParams{})
	if len(rows) != 6 {
		t.Fatalf("rows=%d", len(rows))
	}
	by := map[string][]string{}
	for _, r := range rows {
		by[r.Cells[1]] = r.Cells
		if r.Err != nil || r.Detail == "" || !strings.Contains(r.Detail, "Groups:") {
			t.Fatalf("bad row %+v", r)
		}
	}
	if by["denied"][2] != "n/a" {
		t.Fatalf("denied console = %q", by["denied"][2])
	}
	if by["ci-bot"][2] != "no" || by["alice"][2] != "yes" || by["alice"][4] != "yes" || by["bob"][4] != "no" {
		t.Fatalf("%v", by)
	}
	if by["ci-bot"][5] != "1/2" || by["ci-bot"][6] != "800" || by["ci-bot"][7] != "2025-05-22" || by["ci-bot"][8] != "2025-05-22" {
		t.Fatalf("ci-bot %v", by["ci-bot"])
	}
	if by["ghost"][3] != "never" || by["ghost"][8] != "never" || by["ghost"][6] != "-" {
		t.Fatalf("ghost %v", by["ghost"])
	}
}

func TestUsersFilters(t *testing.T) {
	get := func(p userParams) []string { return names(runUsers(t, fakeUsers(), p)) }
	sameSet(t, get(userParams{query: "AL"}), "alice")
	sameSet(t, get(userParams{console: "no"}), "ci-bot", "ghost", "newbie")
	sameSet(t, get(userParams{console: "yes"}), "alice", "bob")
	// console users without MFA: bob, and 'denied' (n/a but has PasswordLastUsed) has no MFA too
	sameSet(t, get(userParams{mfa: "missing"}), "bob", "denied")
	// inactive 90d: bob (400d), ghost (never); not alice/ci-bot/denied active; newbie too young
	sameSet(t, get(userParams{inactive: 90, hasInactive: true}), "bob", "ghost")
	sameSet(t, get(userParams{keyAge: 365, hasKeyAge: true}), "ci-bot")
	sameSet(t, get(userParams{keyAge: 100, hasKeyAge: true}), "alice", "ci-bot")
	sameSet(t, get(userParams{keyStatus: "inactive"}), "bob", "ci-bot")
}

func TestUsersKeysView(t *testing.T) {
	rows := runUsers(t, fakeUsers(), userParams{keysView: true})
	if len(rows) != 4 {
		t.Fatalf("key rows=%d", len(rows))
	}
	for _, r := range rows {
		if len(r.Cells) != 9 || r.Detail == "" {
			t.Fatalf("%+v", r)
		}
		if r.Cells[2] == "AKIABOT1" && (r.Cells[3] != "Active" || r.Cells[5] != "800" || r.Cells[7] != "sts" || r.Cells[8] != "us-west-2") {
			t.Fatalf("%v", r.Cells)
		}
		if r.Cells[2] == "AKIABOT2" && (r.Cells[6] != "never" || r.Cells[7] != "-") {
			t.Fatalf("%v", r.Cells)
		}
	}
	rows = runUsers(t, fakeUsers(), userParams{keysView: true, keyStatus: "active", keyAge: 365, hasKeyAge: true})
	if len(rows) != 1 || rows[0].Cells[2] != "AKIABOT1" {
		t.Fatalf("%v", rows)
	}
}

func TestUserDetailSubcallDenied(t *testing.T) {
	f := fakeUsers()
	f.groupsErr = errors.New("boom")
	rows := runUsers(t, f, userParams{query: "alice"})
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "ListGroupsForUser") {
		t.Fatalf("%+v", rows)
	}
}

// ---- policies ----

func fakePolicies() *fake {
	mk := func(n string) iamtypes.Policy {
		return iamtypes.Policy{PolicyName: aws.String(n), Arn: aws.String("arn:aws:iam::1:policy/" + n), DefaultVersionId: aws.String("v1"), CreateDate: ago(30), UpdateDate: ago(3)}
	}
	return &fake{
		policies: []iamtypes.Policy{mk("s3-reader"), mk("admin-all"), mk("res-star"), mk("iam-wild")},
		docs: map[string]string{
			"arn:aws:iam::1:policy/s3-reader": `{"Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteBucket"],"Resource":"arn:aws:s3:::logs/*"}]}`,
			"arn:aws:iam::1:policy/admin-all": adminDoc,
			"arn:aws:iam::1:policy/res-star":  `{"Statement":{"Effect":"Allow","Action":"ec2:Describe*","Resource":"*"}}`,
			"arn:aws:iam::1:policy/iam-wild":  `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"},{"Effect":"Allow","Action":"iam:*","Resource":"arn:aws:iam::1:role/x"}]}`,
		},
		entRoles: map[string][]string{"arn:aws:iam::1:policy/s3-reader": {"r1", "r2"}},
	}
}

func runPolicies(t *testing.T, f *fake, p policyParams) []module.Row {
	t.Helper()
	rows, err := (&policiesModule{}).account(context.Background(), f, acct, p)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestPolicies(t *testing.T) {
	f := fakePolicies()
	rows := runPolicies(t, f, policyParams{})
	if len(rows) != 4 || f.entCalls != 4 {
		t.Fatalf("rows=%d ent=%d", len(rows), f.entCalls)
	}
	f = fakePolicies()
	rows = runPolicies(t, f, policyParams{action: "s3:DeleteBucket"})
	if len(rows) != 1 || rows[0].Cells[1] != "s3-reader" || rows[0].Cells[2] != "2/0/0" || rows[0].Cells[4] != "no" || f.entCalls != 1 {
		t.Fatalf("%+v ent=%d", rows, f.entCalls)
	}
	if !strings.Contains(rows[0].Detail, "r1, r2") || !strings.Contains(rows[0].Detail, `"s3:GetObject"`) {
		t.Fatal(rows[0].Detail)
	}
	sameSet(t, names(runPolicies(t, fakePolicies(), policyParams{wildcard: true})), "admin-all", "res-star")
	sameSet(t, names(runPolicies(t, fakePolicies(), policyParams{action: "iam:*"})), "iam-wild")
	sameSet(t, names(runPolicies(t, fakePolicies(), policyParams{resource: "logs/"})), "s3-reader")
	sameSet(t, names(runPolicies(t, fakePolicies(), policyParams{query: "ADMIN"})), "admin-all")
	// '*' action substring: any action containing '*'
	sameSet(t, names(runPolicies(t, fakePolicies(), policyParams{action: "*"})), "admin-all", "res-star", "iam-wild")
}

// ---- posture ----

func TestPosture(t *testing.T) {
	m := &postureModule{}
	f := &fake{summary: map[string]int32{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1, "Users": 4, "Roles": 9}, pwErr: apiErr{"NoSuchEntity"}}
	rows, err := m.account(context.Background(), f, acct, true)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	c := rows[0].Cells
	if c[1] != "acme" || c[2] != "no" || c[3] != "yes" || c[4] != "none" || c[5] != "4" || c[7] != "2/0" {
		t.Fatal(c)
	}
	for _, s := range []string{"no MFA", "access keys", "No account password policy"} {
		if !strings.Contains(rows[0].Detail, s) {
			t.Fatalf("detail missing %q: %s", s, rows[0].Detail)
		}
	}
	// healthy account is hidden under risky; denied policy read is n/a, not a risk
	f = &fake{summary: map[string]int32{"AccountMFAEnabled": 1}, pwErr: apiErr{"AccessDenied"}}
	if rows, _ := m.account(context.Background(), f, acct, true); len(rows) != 0 {
		t.Fatal("healthy account listed as risky")
	}
	rows, _ = m.account(context.Background(), f, acct, false)
	if len(rows) != 1 || rows[0].Cells[4] != "n/a" {
		t.Fatalf("%+v", rows)
	}
	f = &fake{summary: map[string]int32{"AccountMFAEnabled": 1}, pw: &iamtypes.PasswordPolicy{MinimumPasswordLength: aws.Int32(14), MaxPasswordAge: aws.Int32(90)}}
	rows, _ = m.account(context.Background(), f, acct, false)
	if rows[0].Cells[4] != "min 14 / 90d max age" {
		t.Fatal(rows[0].Cells[4])
	}
}

func TestRegistered(t *testing.T) {
	ids := map[string]bool{}
	for _, m := range module.All() {
		ids[m.ID()] = m.Category() == "IAM"
	}
	for _, id := range []string{"iam-roles-deep", "iam-users-deep", "iam-policies", "iam-account-posture"} {
		if !ids[id] {
			t.Errorf("%s not registered in IAM", id)
		}
	}
}
