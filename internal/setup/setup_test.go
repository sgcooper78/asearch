package setup

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

const mgmtID = "111111111111"

type fakeCFN struct {
	writes    []string
	reads     []string
	exists    bool
	tags      []cftypes.Tag
	instances []cftypes.StackInstanceSummary
	createIn  *cloudformation.CreateStackInstancesInput
	deleteIn  *cloudformation.DeleteStackInstancesInput
	stackSeen bool
	opStates  []cftypes.StackSetOperationStatus
	opCalls   int
}

func (f *fakeCFN) w(n string) { f.writes = append(f.writes, n) }
func (f *fakeCFN) ValidateTemplate(context.Context, *cloudformation.ValidateTemplateInput, ...func(*cloudformation.Options)) (*cloudformation.ValidateTemplateOutput, error) {
	f.reads = append(f.reads, "ValidateTemplate")
	return &cloudformation.ValidateTemplateOutput{}, nil
}
func (f *fakeCFN) DescribeStackSet(context.Context, *cloudformation.DescribeStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOutput, error) {
	if !f.exists {
		return nil, &cftypes.StackSetNotFoundException{}
	}
	return &cloudformation.DescribeStackSetOutput{StackSet: &cftypes.StackSet{Tags: f.tags}}, nil
}
func (f *fakeCFN) ListStackInstances(context.Context, *cloudformation.ListStackInstancesInput, ...func(*cloudformation.Options)) (*cloudformation.ListStackInstancesOutput, error) {
	return &cloudformation.ListStackInstancesOutput{Summaries: f.instances}, nil
}
func (f *fakeCFN) DescribeStackSetOperation(context.Context, *cloudformation.DescribeStackSetOperationInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOperationOutput, error) {
	st := cftypes.StackSetOperationStatusSucceeded
	if f.opCalls < len(f.opStates) {
		st = f.opStates[f.opCalls]
	}
	f.opCalls++
	return &cloudformation.DescribeStackSetOperationOutput{StackSetOperation: &cftypes.StackSetOperation{Status: st}}, nil
}
func (f *fakeCFN) DescribeStacks(context.Context, *cloudformation.DescribeStacksInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	if f.stackSeen {
		return &cloudformation.DescribeStacksOutput{}, nil
	}
	return nil, errors.New("ValidationError: Stack with id X does not exist")
}
func (f *fakeCFN) CreateStackSet(context.Context, *cloudformation.CreateStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.CreateStackSetOutput, error) {
	f.w("CreateStackSet")
	f.exists = true
	return &cloudformation.CreateStackSetOutput{}, nil
}
func (f *fakeCFN) CreateStackInstances(_ context.Context, in *cloudformation.CreateStackInstancesInput, _ ...func(*cloudformation.Options)) (*cloudformation.CreateStackInstancesOutput, error) {
	f.w("CreateStackInstances")
	f.createIn = in
	return &cloudformation.CreateStackInstancesOutput{OperationId: aws.String("op-1")}, nil
}
func (f *fakeCFN) DeleteStackInstances(_ context.Context, in *cloudformation.DeleteStackInstancesInput, _ ...func(*cloudformation.Options)) (*cloudformation.DeleteStackInstancesOutput, error) {
	f.w("DeleteStackInstances")
	f.deleteIn = in
	return &cloudformation.DeleteStackInstancesOutput{OperationId: aws.String("op-2")}, nil
}
func (f *fakeCFN) DeleteStackSet(context.Context, *cloudformation.DeleteStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.DeleteStackSetOutput, error) {
	f.w("DeleteStackSet")
	return &cloudformation.DeleteStackSetOutput{}, nil
}
func (f *fakeCFN) CreateStack(context.Context, *cloudformation.CreateStackInput, ...func(*cloudformation.Options)) (*cloudformation.CreateStackOutput, error) {
	f.w("CreateStack")
	return &cloudformation.CreateStackOutput{}, nil
}

type fakeOrg struct {
	trusted  bool
	accounts []orgtypes.Account
	ouAccts  map[string][]string
}

func (o *fakeOrg) ListAWSServiceAccessForOrganization(context.Context, *organizations.ListAWSServiceAccessForOrganizationInput, ...func(*organizations.Options)) (*organizations.ListAWSServiceAccessForOrganizationOutput, error) {
	out := &organizations.ListAWSServiceAccessForOrganizationOutput{}
	if o.trusted {
		out.EnabledServicePrincipals = []orgtypes.EnabledServicePrincipal{{ServicePrincipal: aws.String(TrustedAccessPrinc)}}
	}
	return out, nil
}
func (o *fakeOrg) ListAccounts(context.Context, *organizations.ListAccountsInput, ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	return &organizations.ListAccountsOutput{Accounts: o.accounts}, nil
}
func (o *fakeOrg) ListRoots(context.Context, *organizations.ListRootsInput, ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	return &organizations.ListRootsOutput{Roots: []orgtypes.Root{{Id: aws.String("r-abcd")}}}, nil
}
func (o *fakeOrg) ListAccountsForParent(_ context.Context, in *organizations.ListAccountsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	out := &organizations.ListAccountsForParentOutput{}
	for _, id := range o.ouAccts[aws.ToString(in.ParentId)] {
		out.Accounts = append(out.Accounts, orgtypes.Account{Id: aws.String(id)})
	}
	return out, nil
}
func (o *fakeOrg) ListOrganizationalUnitsForParent(context.Context, *organizations.ListOrganizationalUnitsForParentInput, ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	return &organizations.ListOrganizationalUnitsForParentOutput{}, nil
}

func acct(id, name string, invited bool) orgtypes.Account {
	jm := orgtypes.AccountJoinedMethodCreated
	if invited {
		jm = orgtypes.AccountJoinedMethodInvited
	}
	return orgtypes.Account{Id: aws.String(id), Name: aws.String(name), State: orgtypes.AccountStateActive, JoinedMethod: jm}
}

func inst(id, status string) cftypes.StackInstanceSummary {
	return cftypes.StackInstanceSummary{Account: aws.String(id), Region: aws.String("us-east-1"), Status: cftypes.StackInstanceStatus(status)}
}

var ownerTag = []cftypes.Tag{{Key: aws.String(OwnerTagKey), Value: aws.String(OwnerTagValue)}}

func newRunner(cf *fakeCFN, org *fakeOrg, unlocked bool) *Runner {
	r := &Runner{CFN: cf, Org: org, Lock: &setupapi.Lock{},
		Scope: func(context.Context) (awsx.Scope, error) {
			return awsx.Scope{Kind: awsx.ScopeManagement, CallerAccountID: mgmtID, ManagementAccountID: mgmtID}, nil
		}}
	if unlocked {
		r.Lock.Unlock()
	}
	return r
}

func defaultOrg() *fakeOrg {
	return &fakeOrg{trusted: true, accounts: []orgtypes.Account{
		acct(mgmtID, "mgmt", false), acct("222222222222", "prod", false),
		acct("333333333333", "dev", false), acct("444444444444", "legacy", true), acct("555555555555", "sandbox", false),
	}}
}

func TestTemplateInSyncWithDeploy(t *testing.T) {
	b, err := os.ReadFile("../../deploy/readonly-role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != TemplateBody {
		t.Fatal("internal/setup/readonly-role.yaml differs from deploy/readonly-role.yaml; copy one over the other")
	}
	if len(TemplateHash()) != 64 {
		t.Fatal("bad hash")
	}
}

func TestPreviewMakesZeroWrites(t *testing.T) {
	cf := &fakeCFN{}
	r := newRunner(cf, defaultOrg(), true)
	for _, a := range []Action{ActionApply, ActionRemove, ActionMgmtStack} {
		p, err := r.BuildPlan(context.Background(), Options{Action: a})
		if err != nil {
			t.Fatal(err)
		}
		_ = p.Render()
	}
	if len(cf.writes) != 0 {
		t.Fatalf("preview wrote: %v", cf.writes)
	}
}

func TestPlanContents(t *testing.T) {
	r := newRunner(&fakeCFN{}, defaultOrg(), false)
	p, err := r.BuildPlan(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Targets) != 4 || p.TargetOU != "r-abcd" || p.Opts.Region != "us-east-1" {
		t.Fatalf("targets=%v ou=%s", p.Targets, p.TargetOU)
	}
	txt := p.Render()
	for _, want := range []string{"sha256:" + TemplateHash(), "AwsMgmtTuiReadOnly", "ManagementAccountId = " + mgmtID, "444444444444", "CreateStackSet", "CreateStackInstances", "management account"} {
		if !strings.Contains(txt, want) {
			t.Errorf("render missing %q:\n%s", want, txt)
		}
	}
}

func TestApplyNeedsUnlockAndConfirmation(t *testing.T) {
	cf := &fakeCFN{}
	locked := newRunner(cf, defaultOrg(), false)
	p, _ := locked.BuildPlan(context.Background(), Options{})
	if err := locked.Apply(context.Background(), p, Confirmation{Yes: true}, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked apply: %v", err)
	}
	if err := locked.Apply(context.Background(), p, Confirmation{Typed: p.ConfirmPhrase()}, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked apply: %v", err)
	}
	un := newRunner(cf, defaultOrg(), true)
	for _, c := range []Confirmation{{}, {Typed: "yes"}, {Typed: "2"}, {Typed: "03"}} {
		if err := un.Apply(context.Background(), p, c, nil); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("confirmation %+v accepted: %v", c, err)
		}
	}
	if len(cf.writes) != 0 {
		t.Fatalf("writes without confirmation: %v", cf.writes)
	}
	var ctxNil *Runner = &Runner{} // zero runner is locked
	if ctxNil.Unlocked() {
		t.Fatal("zero runner unlocked")
	}
}

func TestApplyConfirmedWritesAndProgress(t *testing.T) {
	cf := &fakeCFN{opStates: []cftypes.StackSetOperationStatus{cftypes.StackSetOperationStatusRunning}}
	r := newRunner(cf, defaultOrg(), true)
	p, _ := r.BuildPlan(context.Background(), Options{Pilot: 2})
	if len(p.Targets) != 2 {
		t.Fatalf("pilot targets: %v", p.Targets)
	}
	var snaps []Progress
	if err := r.Apply(context.Background(), p, Confirmation{Typed: "2"}, func(g Progress) { snaps = append(snaps, g) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cf.writes, ",") != "CreateStackSet,CreateStackInstances" {
		t.Fatalf("writes: %v", cf.writes)
	}
	in := cf.createIn
	if len(in.DeploymentTargets.Accounts) != 2 || in.DeploymentTargets.AccountFilterType != cftypes.AccountFilterTypeIntersection || in.Regions[0] != "us-east-1" {
		t.Fatalf("bad create input: %+v", in)
	}
	if len(snaps) < 2 || !snaps[len(snaps)-1].Done || snaps[len(snaps)-1].Instances[0].Status == "" {
		t.Fatalf("progress: %+v", snaps)
	}
}

func TestIdempotentSkipsExisting(t *testing.T) {
	cf := &fakeCFN{exists: true, tags: ownerTag, instances: []cftypes.StackInstanceSummary{inst("222222222222", "CURRENT"), inst("333333333333", "OUTDATED")}}
	r := newRunner(cf, defaultOrg(), true)
	p, _ := r.BuildPlan(context.Background(), Options{})
	var ids []string
	for _, a := range p.Targets {
		ids = append(ids, a.ID)
	}
	if strings.Join(ids, ",") != "444444444444,555555555555" {
		t.Fatalf("targets %v", ids)
	}
	if !strings.Contains(p.Render(), "already has a stack instance") || !strings.Contains(p.Render(), "not CURRENT") {
		t.Fatal("skip reasons / warning missing")
	}
	for _, c := range p.WriteCalls {
		if strings.Contains(c, "CreateStackSet") {
			t.Fatal("must not recreate existing StackSet")
		}
	}
	// Everything already deployed: nothing to write, even with --yes.
	cf2 := &fakeCFN{exists: true, tags: ownerTag, instances: []cftypes.StackInstanceSummary{
		inst("222222222222", "CURRENT"), inst("333333333333", "CURRENT"), inst("444444444444", "CURRENT"), inst("555555555555", "CURRENT")}}
	r2 := newRunner(cf2, defaultOrg(), true)
	p2, _ := r2.BuildPlan(context.Background(), Options{})
	if p2.Writes() || r2.Apply(context.Background(), p2, Confirmation{Yes: true}, nil) != nil || len(cf2.writes) != 0 {
		t.Fatal("expected no-op")
	}
}

func TestTrustedAccessMissingStopsBeforeWrites(t *testing.T) {
	cf := &fakeCFN{}
	org := defaultOrg()
	org.trusted = false
	r := newRunner(cf, org, true)
	p, err := r.BuildPlan(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Blockers) == 0 || !strings.Contains(p.Render(), EnableTrustedAccessCommand) {
		t.Fatalf("expected blocker with enable command:\n%s", p.Render())
	}
	if err := r.Apply(context.Background(), p, Confirmation{Yes: true}, nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("got %v", err)
	}
	if len(cf.writes) != 0 {
		t.Fatal("wrote despite blocker")
	}
}

func TestNotManagementAccountBlocks(t *testing.T) {
	cf := &fakeCFN{}
	r := newRunner(cf, defaultOrg(), true)
	r.Scope = func(context.Context) (awsx.Scope, error) {
		return awsx.Scope{Kind: awsx.ScopeMember, CallerAccountID: "222222222222"}, nil
	}
	p, _ := r.BuildPlan(context.Background(), Options{})
	if len(p.Blockers) == 0 || r.Apply(context.Background(), p, Confirmation{Yes: true}, nil) == nil || len(cf.writes) != 0 {
		t.Fatal("must block non-management caller")
	}
}

func TestUnownedStackSetBlocked(t *testing.T) {
	cf := &fakeCFN{exists: true}
	r := newRunner(cf, defaultOrg(), true)
	for _, a := range []Action{ActionApply, ActionRemove} {
		p, _ := r.BuildPlan(context.Background(), Options{Action: a})
		if len(p.Blockers) == 0 {
			t.Fatalf("%s: unowned StackSet not blocked", a)
		}
	}
}

func TestSelectPilotExcludeAccountsOU(t *testing.T) {
	pool := []awsx.Account{{ID: mgmtID}, {ID: "222222222222"}, {ID: "333333333333"}, {ID: "444444444444"}}
	keep, sk := Select(pool, mgmtID, Options{Exclude: []string{"333333333333"}}, nil)
	if len(keep) != 2 || keep[0].ID != "222222222222" || keep[1].ID != "444444444444" || len(sk) != 2 {
		t.Fatalf("exclude: %v %v", keep, sk)
	}
	keep, _ = Select(pool, mgmtID, Options{Accounts: []string{"333333333333", mgmtID}}, nil)
	if len(keep) != 1 || keep[0].ID != "333333333333" {
		t.Fatalf("accounts must never include mgmt: %v", keep)
	}
	keep, _ = Select(pool, mgmtID, Options{}, map[string]bool{"444444444444": true})
	if len(keep) != 1 || keep[0].ID != "444444444444" {
		t.Fatalf("ou: %v", keep)
	}
	// Pilot + exclude through the planner, and OU mode.
	org := defaultOrg()
	org.ouAccts = map[string][]string{"ou-ab12-cdef3456": {"222222222222", "333333333333", "555555555555"}}
	r := newRunner(&fakeCFN{}, org, false)
	p, _ := r.BuildPlan(context.Background(), Options{OU: "ou-ab12-cdef3456", Exclude: []string{"222222222222"}, Pilot: 1})
	if len(p.Targets) != 1 || p.Targets[0].ID != "333333333333" || p.TargetOU != "ou-ab12-cdef3456" {
		t.Fatalf("targets %v ou %s", p.Targets, p.TargetOU)
	}
	if bad, _ := r.BuildPlan(context.Background(), Options{Accounts: []string{"999999999999"}}); len(bad.Blockers) == 0 {
		t.Fatal("unknown account must block")
	}
	if bad, _ := r.BuildPlan(context.Background(), Options{OU: "nope"}); len(bad.Blockers) == 0 {
		t.Fatal("bad OU must block")
	}
}

func TestRemoveOnlyTouchesOwnInstances(t *testing.T) {
	cf := &fakeCFN{exists: true, tags: ownerTag, instances: []cftypes.StackInstanceSummary{inst("222222222222", "CURRENT"), inst("333333333333", "CURRENT")}}
	r := newRunner(cf, defaultOrg(), true)
	// 555 was never deployed by us; it must not be in the delete.
	p, _ := r.BuildPlan(context.Background(), Options{Action: ActionRemove, Accounts: []string{"222222222222", "555555555555"}})
	if len(p.Targets) != 1 || p.Targets[0].ID != "222222222222" {
		t.Fatalf("targets %v", p.Targets)
	}
	if err := r.Apply(context.Background(), p, Confirmation{Typed: "1"}, nil); err != nil {
		t.Fatal(err)
	}
	d := cf.deleteIn
	if d == nil || len(d.DeploymentTargets.Accounts) != 1 || d.DeploymentTargets.Accounts[0] != "222222222222" || d.RetainStacks == nil || *d.RetainStacks {
		t.Fatalf("delete input: %+v", d)
	}
	if strings.Join(cf.writes, ",") != "DeleteStackInstances" {
		t.Fatalf("writes %v", cf.writes)
	}
	// Remove everything of ours, delete empty set.
	cf3 := &fakeCFN{exists: true, tags: ownerTag, instances: []cftypes.StackInstanceSummary{inst("222222222222", "CURRENT")}}
	r3 := newRunner(cf3, defaultOrg(), true)
	p3, _ := r3.BuildPlan(context.Background(), Options{Action: ActionRemove, DeleteStackSet: true})
	if !p3.DeleteStackSet {
		t.Fatal("expected delete-stackset")
	}
	cf3.instances = nil // gone after the delete operation
	if err := r3.Apply(context.Background(), p3, Confirmation{Typed: "1"}, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cf3.writes, ",") != "DeleteStackInstances,DeleteStackSet" {
		t.Fatalf("writes %v", cf3.writes)
	}
}

func TestMgmtStackSeparateStep(t *testing.T) {
	cf := &fakeCFN{}
	r := newRunner(cf, defaultOrg(), true)
	p, _ := r.BuildPlan(context.Background(), Options{Action: ActionMgmtStack})
	if len(p.Targets) != 1 || p.Targets[0].ID != mgmtID || p.ConfirmPhrase() != mgmtID {
		t.Fatalf("plan %+v", p.Targets)
	}
	if err := r.Apply(context.Background(), p, Confirmation{Typed: "1"}, nil); !errors.Is(err, ErrNotConfirmed) {
		t.Fatal("must require the account id")
	}
	if err := r.Apply(context.Background(), p, Confirmation{Typed: mgmtID}, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cf.writes, ",") != "CreateStack" {
		t.Fatalf("writes %v", cf.writes)
	}
	cf.stackSeen = true
	if p2, _ := r.BuildPlan(context.Background(), Options{Action: ActionMgmtStack}); p2.Writes() {
		t.Fatal("existing mgmt stack must be skipped")
	}
}

func TestGovCloudWarning(t *testing.T) {
	r := newRunner(&fakeCFN{}, defaultOrg(), false)
	p, _ := r.BuildPlan(context.Background(), Options{Region: "us-gov-west-1"})
	if !strings.Contains(p.Render(), "aws-us-gov") || !strings.Contains(p.Render(), "will not match") {
		t.Fatalf("missing govcloud warnings:\n%s", p.Render())
	}
}

func TestServiceLockedByDefault(t *testing.T) {
	cf := &fakeCFN{}
	svc := &Service{R: newRunner(cf, defaultOrg(), false)}
	pv, err := svc.Plan(context.Background(), setupapi.Request{Action: "apply"})
	if err != nil || !pv.Writes || pv.Phrase != "4" {
		t.Fatalf("%v %+v", err, pv)
	}
	if err := svc.Apply(context.Background(), pv, pv.Phrase, nil); !errors.Is(err, ErrLocked) || len(cf.writes) != 0 {
		t.Fatalf("service must refuse while locked: %v", err)
	}
}

func TestCoverageListsDeployedAndMissingWithoutWriting(t *testing.T) {
	cf := &fakeCFN{exists: true, tags: ownerTag, instances: []cftypes.StackInstanceSummary{
		{Account: aws.String("222222222222"), Region: aws.String(DefaultRegion), Status: cftypes.StackInstanceStatusCurrent},
		{Account: aws.String("333333333333"), Region: aws.String(DefaultRegion), Status: cftypes.StackInstanceStatusOutdated, StatusReason: aws.String("boom")},
	}}
	r := newRunner(cf, defaultOrg(), true)
	rows, err := r.Coverage(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range rows {
		got[c.ID] = c.State
	}
	want := map[string]string{mgmtID: CoverMissing, "222222222222": CoverDeployed, "333333333333": CoverFailed, "444444444444": CoverMissing, "555555555555": CoverMissing}
	for id, s := range want {
		if got[id] != s {
			t.Errorf("%s: got %q want %q (all: %v)", id, got[id], s, got)
		}
	}
	if len(cf.writes) != 0 {
		t.Fatalf("coverage wrote: %v", cf.writes)
	}
}
