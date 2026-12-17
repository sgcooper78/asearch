package rolediscover

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

func denied() error { return &smithy.GenericAPIError{Code: "AccessDenied", Message: "nope"} }

// fakeFactory encodes account+role into cfg.AppID.
type fakeFactory struct{ role string }

func (f fakeFactory) ConfigFor(_ context.Context, a awsx.Account) (aws.Config, error) {
	return aws.Config{AppID: a.ID + "/" + f.role}, nil
}

// works: account -> set of working roles; errs: account/role -> error.
func newTestDisc(works map[string][]string, errs map[string]error) (*discoverer, *[]string) {
	var mu sync.Mutex
	var calls []string
	d := &discoverer{
		newFactory: func(_ aws.Config, role string) awsx.ConfigFactory { return fakeFactory{role} },
		identity: func(_ context.Context, c aws.Config) (string, error) {
			mu.Lock()
			calls = append(calls, c.AppID)
			mu.Unlock()
			parts := strings.SplitN(c.AppID, "/", 2)
			if e := errs[c.AppID]; e != nil {
				return "", e
			}
			if e := errs[parts[0]]; e != nil {
				return "", e
			}
			for _, r := range works[parts[0]] {
				if r == parts[1] {
					return "arn:aws:sts::" + parts[0] + ":assumed-role/" + r + "/s", nil
				}
			}
			return "", denied()
		},
	}
	return d, &calls
}

func accts(ids ...string) []awsx.Account {
	var a []awsx.Account
	for _, id := range ids {
		a = append(a, awsx.Account{ID: id, Name: "acct-" + id})
	}
	return a
}

func collect(t *testing.T, d *discoverer, env awsx.Env, p map[string]string) []module.Row {
	t.Helper()
	ch, err := d.Run(context.Background(), env, p)
	if err != nil {
		t.Fatal(err)
	}
	var rows []module.Row
	for r := range ch {
		rows = append(rows, r)
	}
	return rows
}

func byID(rows []module.Row, id string) module.Row {
	for _, r := range rows {
		if r.Cells[1] == id {
			return r
		}
	}
	return module.Row{}
}

func TestProbeFindsSecondCandidate(t *testing.T) {
	d, _ := newTestDisc(map[string][]string{"1": {"AWSControlTowerExecution"}}, nil)
	rows := collect(t, d, awsx.Env{Accounts: accts("1")}, map[string]string{"stop": "true"})
	r := rows[0]
	if r.Cells[2] != "AWSControlTowerExecution" || r.Cells[3] != "3" || r.Cells[5] != "ok" || !strings.Contains(r.Cells[4], "assumed-role") {
		t.Fatalf("cells %v", r.Cells)
	}
	if !strings.Contains(r.Detail, "DENIED") || !strings.Contains(r.Detail, "WORKS") {
		t.Fatalf("detail %s", r.Detail)
	}
}

func TestProbeNoneFoundAndSummary(t *testing.T) {
	works := map[string][]string{"1": {"Admin"}, "2": {"Admin"}, "3": {"Admin", "ReadOnly"}}
	d, _ := newTestDisc(works, nil)
	rows := collect(t, d, awsx.Env{Accounts: accts("1", "2", "3", "4")}, nil)
	r4 := byID(rows, "4")
	if r4.Cells[2] != "-" || r4.Cells[3] != strconv.Itoa(len(DefaultCandidates)) || !strings.Contains(r4.Cells[5], "no working candidate") {
		t.Fatalf("cells %v", r4.Cells)
	}
	s := rows[len(rows)-1]
	if s.Cells[0] != "SUMMARY" || !strings.Contains(s.Cells[5], "Admin works in 3/4; 1 accounts have no working candidate") ||
		!strings.Contains(s.Cells[5], ":role Admin") {
		t.Fatalf("summary %q", s.Cells[5])
	}
}

func TestProbeStopFalse(t *testing.T) {
	d, _ := newTestDisc(map[string][]string{"1": {"Admin", "ReadOnly"}}, nil)
	rows := collect(t, d, awsx.Env{Accounts: accts("1")}, map[string]string{"stop": "false"})
	if rows[0].Cells[2] != "Admin, ReadOnly" || rows[0].Cells[3] != strconv.Itoa(len(DefaultCandidates)) {
		t.Fatalf("cells %v", rows[0].Cells)
	}
	rows = collect(t, d, awsx.Env{Accounts: accts("1")}, map[string]string{"stop": "true"})
	if rows[0].Cells[2] != "Admin" {
		t.Fatalf("cells %v", rows[0].Cells)
	}
}

func TestProbeExpiredAborts(t *testing.T) {
	d, calls := newTestDisc(nil, map[string]error{"1": errors.New("operation error STS: AssumeRole, ExpiredToken: The security token included in the request is expired")})
	rows := collect(t, d, awsx.Env{Accounts: accts("1")}, nil)
	if len(*calls) != 1 {
		t.Fatalf("calls=%d, want abort after 1", len(*calls))
	}
	if !strings.Contains(rows[0].Cells[5], "expired") || rows[0].Cells[3] != "1" {
		t.Fatalf("cells %v", rows[0].Cells)
	}
}

func TestProbeSampleAndCandidates(t *testing.T) {
	d, calls := newTestDisc(map[string][]string{"1": {"Foo"}, "2": {"Foo"}}, nil)
	rows := collect(t, d, awsx.Env{Accounts: accts("1", "2", "3")}, map[string]string{"sample": "2", "candidates": " Bar, Foo ,Bar"})
	if len(rows) != 3 || len(*calls) != 4 {
		t.Fatalf("rows=%d calls=%d", len(rows), len(*calls))
	}
	if !strings.Contains(rows[2].Cells[5], "Foo works in 2/2") {
		t.Fatalf("summary %q", rows[2].Cells[5])
	}
	if _, err := d.Run(context.Background(), awsx.Env{}, map[string]string{"sample": "x"}); err == nil {
		t.Fatal("expected sample error")
	}
	if _, err := d.Run(context.Background(), awsx.Env{}, map[string]string{"mode": "zzz"}); err == nil {
		t.Fatal("expected mode error")
	}
}

// ---- list mode ----

type fakeSTS struct{}

func (fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String("111111111111")}, nil
}

type fakeIAM struct{ pages [][]types.Role }

func (f fakeIAM) ListRoles(_ context.Context, in *iam.ListRolesInput, _ ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	i := 0
	if in.Marker != nil {
		i = int((*in.Marker)[0] - '0')
	}
	o := &iam.ListRolesOutput{Roles: f.pages[i]}
	if i+1 < len(f.pages) {
		o.IsTruncated = true
		o.Marker = aws.String(string(rune('0' + i + 1)))
	}
	return o, nil
}

func (f fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	lu := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	return &iam.GetRoleOutput{Role: &types.Role{RoleName: in.RoleName, RoleLastUsed: &types.RoleLastUsed{LastUsedDate: &lu}}}, nil
}

func role(name, doc string) types.Role {
	lu := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	return types.Role{
		RoleName: aws.String(name), Arn: aws.String("arn:aws:iam::111111111111:role/" + name),
		AssumeRolePolicyDocument: aws.String(doc),
		CreateDate:               &lu, RoleLastUsed: &types.RoleLastUsed{LastUsedDate: &lu},
	}
}

func TestListTrustParsing(t *testing.T) {
	cross := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::222222222222:root","111111111111"]},"Action":"sts:AssumeRole"}]}`)
	sso := `{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111111111111:saml-provider/AWSSSO_abc_DO_NOT_DELETE"},"Action":"sts:AssumeRoleWithSAML"}}`
	svc := `{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}}]}`
	d := &discoverer{
		newSTS: func(aws.Config) stsAPI { return fakeSTS{} },
		newIAM: func(aws.Config) iamAPI {
			return fakeIAM{pages: [][]types.Role{
				{role("Deployer", cross), role("AWSReservedSSO_Admin_123", sso)},
				{role("ec2-role", svc)},
			}}
		},
	}
	rows := collect(t, d, awsx.Env{}, map[string]string{"mode": "list"})
	if len(rows) != 3 {
		t.Fatalf("rows=%d", len(rows))
	}
	r := rows[0]
	if r.Cells[0] != "111111111111" || r.Cells[3] != "acct:111111111111, acct:222222222222" || r.Cells[4] != "n/a (use detail=true)" || r.Cells[6] != "cross-account" {
		t.Fatalf("cells %v", r.Cells)
	}
	if !strings.Contains(r.Detail, `"Effect": "Allow"`) {
		t.Fatalf("detail %s", r.Detail)
	}
	if rows[1].Cells[6] != "SSO (Identity Center)" || !strings.HasPrefix(rows[1].Cells[3], "SAML:AWSSSO_abc") {
		t.Fatalf("sso cells %v", rows[1].Cells)
	}
	if rows[2].Cells[3] != "OIDC:token.actions.githubusercontent.com, svc:ec2.amazonaws.com" || rows[2].Cells[6] != "" {
		t.Fatalf("svc cells %v", rows[2].Cells)
	}
	rows = collect(t, d, awsx.Env{}, map[string]string{"mode": "list", "query": "EC2"})
	if len(rows) != 1 || rows[0].Cells[1] != "ec2-role" {
		t.Fatalf("filter rows %v", rows)
	}
}

func TestListDetailAndNote(t *testing.T) {
	d := &discoverer{
		newSTS: func(aws.Config) stsAPI { return fakeSTS{} },
		newIAM: func(aws.Config) iamAPI {
			return fakeIAM{pages: [][]types.Role{{role("A", `{"Statement":[]}`), role("B", `{"Statement":[]}`)}}}
		},
	}
	rows := collect(t, d, awsx.Env{Accounts: accts("5")}, map[string]string{"mode": "list", "detail": "true", "query": "a"})
	if len(rows) != 2 || !strings.Contains(rows[0].Cells[6], "only covers the signed-in account") || rows[1].Cells[4] != "2025-01-02" {
		t.Fatalf("rows %+v", rows)
	}
}

func TestDeniedWithTimeoutWordStaysDenied(t *testing.T) {
	err := &smithy.GenericAPIError{Code: "AccessDenied", Message: "role Timeout-Geofence: connection timeout eof"}
	if !isDenied(err) {
		t.Fatal("should be denied")
	}
	if isDenied(errors.New("dial tcp: i/o timeout")) {
		t.Fatal("network is not denial")
	}
}

func TestSummaryAllAbortedAndMinority(t *testing.T) {
	exp := errors.New("ExpiredToken: expired")
	d, _ := newTestDisc(nil, map[string]error{"1": exp, "2": exp})
	rows := collect(t, d, awsx.Env{Accounts: accts("1", "2")}, nil)
	s := rows[len(rows)-1].Cells[5]
	if !strings.Contains(s, "no result: all 2 accounts failed with expired") || strings.Contains(s, "no candidate worked") {
		t.Fatalf("summary %q", s)
	}
	d, _ = newTestDisc(map[string][]string{"1": {"Admin"}}, nil)
	rows = collect(t, d, awsx.Env{Accounts: accts("1", "2", "3")}, nil)
	s = rows[len(rows)-1].Cells[5]
	if strings.Contains(s, ":role") || !strings.Contains(s, "Admin works in 1/3") {
		t.Fatalf("summary %q", s)
	}
	rows = collect(t, d, awsx.Env{Accounts: []awsx.Account{{Name: "p", Profile: "p"}}}, nil)
	s = rows[len(rows)-1].Cells[5]
	if strings.Contains(s, "any of 0") || !strings.Contains(s, "none of the 1 accounts could be probed") {
		t.Fatalf("summary %q", s)
	}
}

func trustDoc(acct string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}]}`
}

func TestProbeReportsAllWorkingByDefault(t *testing.T) {
	d, _ := newTestDisc(map[string][]string{"1": {"AwsMgmtTuiReadOnly", "Admin"}}, nil)
	rows := collect(t, d, awsx.Env{Accounts: accts("1")}, nil)
	if rows[0].Cells[2] != "AwsMgmtTuiReadOnly, Admin" {
		t.Fatalf("want every working role, got %v", rows[0].Cells)
	}
}

func TestProbeDiscoversRolesTrustingCaller(t *testing.T) {
	d, _ := newTestDisc(map[string][]string{"1": {"Admin", "Custom-Deployer"}}, nil)
	d.newSTS = func(aws.Config) stsAPI { return fakeSTS{} } // caller account 111111111111
	d.newIAM = func(aws.Config) iamAPI {
		sso := role("AWSReservedSSO_Admin_abc", trustDoc("111111111111"))
		other := role("Unrelated", trustDoc("999999999999"))
		return fakeIAM{pages: [][]types.Role{{role("Custom-Deployer", trustDoc("111111111111")), other, sso, role("Admin", trustDoc("111111111111"))}}}
	}
	rows := collect(t, d, awsx.Env{Accounts: accts("1")}, nil)
	r := rows[0]
	if r.Cells[2] != "Admin, Custom-Deployer" {
		t.Fatalf("cells %v", r.Cells)
	}
	if !strings.Contains(r.Detail, "Discovered by listing") || !strings.Contains(r.Detail, "Custom-Deployer") ||
		strings.Contains(r.Detail, "Unrelated") || strings.Contains(r.Detail, "AWSReservedSSO") {
		t.Fatalf("detail %s", r.Detail)
	}
	// expand=false turns discovery off.
	rows = collect(t, d, awsx.Env{Accounts: accts("1")}, map[string]string{"expand": "false"})
	if rows[0].Cells[2] != "Admin" {
		t.Fatalf("expand=false cells %v", rows[0].Cells)
	}
}
