package setup

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

// Action is what a plan will do.
type Action string

const (
	ActionApply     Action = "apply"      // create StackSet instances in member accounts
	ActionRemove    Action = "remove"     // delete this tool's StackSet instances
	ActionMgmtStack Action = "mgmt-stack" // plain CreateStack in the management account
)

// Options describe what the user asked for.
type Options struct {
	Action           Action
	StackSetName     string
	Region           string
	ManagerAccountID string   // default: the caller's (management) account
	TrustPattern     string   // "" = template default
	Accounts         []string // explicit account IDs
	OU               string   // OU or root id (mutually exclusive with Accounts)
	Exclude          []string
	Pilot            int  // 0 = no limit; else only the first N accounts that still need the role
	DeleteStackSet   bool // remove only: also delete the StackSet once it is empty
}

var (
	accountRe = regexp.MustCompile(`^\d{12}$`)
	ouRe      = regexp.MustCompile(`^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[0-9a-z]{8,32})$`)
)

// Skip records an account left alone, and why.
type Skip struct {
	Account awsx.Account
	Reason  string
}

// Plan is the fully-resolved, previewable result of read-only preflight.
type Plan struct {
	Opts           Options
	Scope          awsx.Scope
	TemplateHash   string
	Params         [][2]string // ordered key/value for display and the API call
	StackSetExists bool
	Owned          bool
	TargetOU       string // OU/root id used in DeploymentTargets
	Targets        []awsx.Account
	Skipped        []Skip
	Warnings       []string
	Blockers       []string
	DeleteStackSet bool
	WriteCalls     []string // exact AWS write calls Apply will make
}

// StackName is the stack used by the management-account step.
func (p *Plan) StackName() string { return p.Opts.StackSetName + "-management" }

// Writes reports whether applying this plan would change anything.
func (p *Plan) Writes() bool { return len(p.WriteCalls) > 0 }

// ConfirmPhrase is what the user must type to authorise the writes: the number
// of target accounts, or the account id for the single management-account step.
func (p *Plan) ConfirmPhrase() string {
	if p.Opts.Action == ActionMgmtStack && len(p.Targets) == 1 {
		return p.Targets[0].ID
	}
	return strconv.Itoa(len(p.Targets))
}

// Confirmation is the user's explicit go-ahead. The zero value authorises nothing.
type Confirmation struct {
	Yes   bool   // --yes
	Typed string // text typed at the prompt
}

// OK reports whether c authorises plan p.
func (c Confirmation) OK(p *Plan) bool {
	if c.Yes {
		return true
	}
	return c.Typed != "" && strings.TrimSpace(c.Typed) == p.ConfirmPhrase()
}

// Runner holds the clients. Nothing here writes until Apply is called on an
// UNLOCKED runner with a valid Confirmation. The unlock is in memory only.
type Runner struct {
	CFN       CFN
	Org       Org
	Scope     func(ctx context.Context) (awsx.Scope, error)
	PollEvery time.Duration
	// Lock gates every write. nil means locked forever. It is in memory only.
	Lock *setupapi.Lock
}

// Unlocked reports whether writes are enabled.
func (r *Runner) Unlocked() bool { return r.Lock.Unlocked() }

// NewRunner wires a locked Runner to real clients built from cfg.
func NewRunner(cfg aws.Config) *Runner {
	return &Runner{
		CFN: cloudformation.NewFromConfig(cfg),
		Org: organizations.NewFromConfig(cfg),
		Scope: func(ctx context.Context) (awsx.Scope, error) {
			id, err := awsx.CallerIdentity(ctx, cfg)
			if err != nil {
				return awsx.Scope{}, err
			}
			return awsx.DetectScope(ctx, cfg, id)
		},
		PollEvery: 5 * time.Second,
		Lock:      setupapi.Session,
	}
}

// OrgAccount is an organization member with the extra facts setup cares about.
type OrgAccount struct {
	awsx.Account
	Invited bool // joined by invitation, not created in the organization
}

// ListAccounts returns ACTIVE organization accounts (read-only).
func (r *Runner) ListAccounts(ctx context.Context) ([]OrgAccount, error) {
	var out []OrgAccount
	var tok *string
	for {
		page, err := r.Org.ListAccounts(ctx, &organizations.ListAccountsInput{NextToken: tok})
		if err != nil {
			return nil, fmt.Errorf("organizations ListAccounts: %w", err)
		}
		for _, a := range page.Accounts {
			if a.State != orgtypes.AccountStateActive && a.Status != orgtypes.AccountStatusActive {
				continue
			}
			out = append(out, OrgAccount{
				Account: awsx.Account{ID: aws.ToString(a.Id), Name: aws.ToString(a.Name), Email: aws.ToString(a.Email)},
				Invited: a.JoinedMethod == orgtypes.AccountJoinedMethodInvited,
			})
		}
		if page.NextToken == nil || *page.NextToken == "" {
			break
		}
		tok = page.NextToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Select applies the targeting options to pool. ou, when non-nil, is the set of
// account ids under the requested OU. The management account is always skipped.
// Pilot is NOT applied here (it limits what still needs work; see BuildPlan).
func Select(pool []awsx.Account, mgmt string, o Options, ou map[string]bool) (keep []awsx.Account, skipped []Skip) {
	want := map[string]bool{}
	for _, a := range o.Accounts {
		want[a] = true
	}
	excl := map[string]bool{}
	for _, a := range o.Exclude {
		excl[a] = true
	}
	for _, a := range pool {
		switch {
		case a.ID == mgmt:
			skipped = append(skipped, Skip{a, "management account (service-managed StackSets skip it; use the separate management-account step)"})
		case excl[a.ID]:
			skipped = append(skipped, Skip{a, "excluded by --exclude"})
		case len(want) > 0 && !want[a.ID]:
			// not requested: silently outside the selection
		case ou != nil && !ou[a.ID]:
			// outside the OU
		default:
			keep = append(keep, a)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i].ID < keep[j].ID })
	return keep, skipped
}

type instance struct {
	Status string // CURRENT, OUTDATED, INOPERABLE
	Detail string
	Reason string
}

func isNotFound(err error) bool {
	var nf *cftypes.StackSetNotFoundException
	return errors.As(err, &nf)
}

func (r *Runner) describeSet(ctx context.Context, name string) (exists, owned bool, err error) {
	out, err := r.CFN.DescribeStackSet(ctx, &cloudformation.DescribeStackSetInput{StackSetName: aws.String(name)})
	if err != nil {
		if isNotFound(err) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("DescribeStackSet: %w", err)
	}
	if out.StackSet != nil {
		for _, t := range out.StackSet.Tags {
			if aws.ToString(t.Key) == OwnerTagKey && aws.ToString(t.Value) == OwnerTagValue {
				owned = true
			}
		}
	}
	return true, owned, nil
}

// listInstances returns this StackSet's instances in region, keyed by account.
func (r *Runner) listInstances(ctx context.Context, name, region string) (map[string]instance, error) {
	res := map[string]instance{}
	var tok *string
	for {
		out, err := r.CFN.ListStackInstances(ctx, &cloudformation.ListStackInstancesInput{StackSetName: aws.String(name), NextToken: tok})
		if err != nil {
			if isNotFound(err) {
				return res, nil
			}
			return nil, fmt.Errorf("ListStackInstances: %w", err)
		}
		for _, s := range out.Summaries {
			if region != "" && aws.ToString(s.Region) != region {
				continue
			}
			in := instance{Status: string(s.Status), Reason: aws.ToString(s.StatusReason)}
			if s.StackInstanceStatus != nil {
				in.Detail = string(s.StackInstanceStatus.DetailedStatus)
			}
			res[aws.ToString(s.Account)] = in
		}
		if out.NextToken == nil || *out.NextToken == "" {
			return res, nil
		}
		tok = out.NextToken
	}
}

// ouAccounts returns every account id under an OU/root, recursively.
func (r *Runner) ouAccounts(ctx context.Context, parent string) (map[string]bool, error) {
	res := map[string]bool{}
	var walk func(p string) error
	walk = func(p string) error {
		var tok *string
		for {
			out, err := r.Org.ListAccountsForParent(ctx, &organizations.ListAccountsForParentInput{ParentId: aws.String(p), NextToken: tok})
			if err != nil {
				return fmt.Errorf("organizations ListAccountsForParent(%s): %w", p, err)
			}
			for _, a := range out.Accounts {
				res[aws.ToString(a.Id)] = true
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			tok = out.NextToken
		}
		tok = nil
		for {
			out, err := r.Org.ListOrganizationalUnitsForParent(ctx, &organizations.ListOrganizationalUnitsForParentInput{ParentId: aws.String(p), NextToken: tok})
			if err != nil {
				return fmt.Errorf("organizations ListOrganizationalUnitsForParent(%s): %w", p, err)
			}
			for _, ou := range out.OrganizationalUnits {
				if err := walk(aws.ToString(ou.Id)); err != nil {
					return err
				}
			}
			if out.NextToken == nil || *out.NextToken == "" {
				return nil
			}
			tok = out.NextToken
		}
	}
	return res, walk(parent)
}

func (r *Runner) rootID(ctx context.Context) (string, error) {
	out, err := r.Org.ListRoots(ctx, &organizations.ListRootsInput{})
	if err != nil {
		return "", fmt.Errorf("organizations ListRoots: %w", err)
	}
	if len(out.Roots) == 0 {
		return "", errors.New("organization has no root")
	}
	return aws.ToString(out.Roots[0].Id), nil
}

func (r *Runner) trustedAccess(ctx context.Context) (bool, error) {
	var tok *string
	for {
		out, err := r.Org.ListAWSServiceAccessForOrganization(ctx, &organizations.ListAWSServiceAccessForOrganizationInput{NextToken: tok})
		if err != nil {
			return false, fmt.Errorf("organizations ListAWSServiceAccessForOrganization: %w", err)
		}
		for _, p := range out.EnabledServicePrincipals {
			if aws.ToString(p.ServicePrincipal) == TrustedAccessPrinc {
				return true, nil
			}
		}
		if out.NextToken == nil || *out.NextToken == "" {
			return false, nil
		}
		tok = out.NextToken
	}
}

// BuildPlan runs the read-only preflight and resolves targets. It issues NO
// write calls. Problems that forbid applying are recorded in Plan.Blockers; a
// non-nil error means preflight itself could not complete.
func (r *Runner) BuildPlan(ctx context.Context, o Options) (*Plan, error) {
	if o.Action == "" {
		o.Action = ActionApply
	}
	if o.StackSetName == "" {
		o.StackSetName = DefaultStackSetName
	}
	if o.Region == "" {
		o.Region = DefaultRegion
	}
	p := &Plan{Opts: o, TemplateHash: TemplateHash()}
	block := func(f string, a ...any) { p.Blockers = append(p.Blockers, fmt.Sprintf(f, a...)) }
	warn := func(f string, a ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(f, a...)) }

	for _, a := range append(append([]string{}, o.Accounts...), o.Exclude...) {
		if !accountRe.MatchString(a) {
			block("%q is not a 12-digit account id", a)
		}
	}
	if o.OU != "" && !ouRe.MatchString(o.OU) {
		block("%q is not an OU or root id (ou-xxxx-xxxxxxxx / r-xxxx)", o.OU)
	}
	if o.OU != "" && len(o.Accounts) > 0 {
		block("--ou and --accounts are mutually exclusive")
	}
	if o.Pilot < 0 {
		block("--pilot must be >= 0")
	}
	if o.ManagerAccountID != "" && !accountRe.MatchString(o.ManagerAccountID) {
		block("--manager-account-id %q is not a 12-digit account id", o.ManagerAccountID)
	}

	// Preflight 1: caller must be the management account.
	sc, err := r.Scope(ctx)
	if err != nil {
		return nil, fmt.Errorf("detect caller scope: %w", err)
	}
	p.Scope = sc
	if sc.Kind != awsx.ScopeManagement {
		block("caller is %s, not the organization management account; run this from the management account (service-managed StackSets need it)", sc)
		return p, nil
	}
	if p.Opts.ManagerAccountID == "" {
		p.Opts.ManagerAccountID = sc.ManagementAccountID
	}
	if p.Opts.ManagerAccountID != sc.ManagementAccountID {
		warn("--manager-account-id %s differs from the detected management account %s; the role would trust that other account", p.Opts.ManagerAccountID, sc.ManagementAccountID)
	}
	p.Params = [][2]string{{"ManagementAccountId", p.Opts.ManagerAccountID}}
	if o.TrustPattern != "" {
		p.Params = append(p.Params, [2]string{"TrustedPrincipalArnPattern", o.TrustPattern})
	}

	// Preflight 2: StackSets trusted access (read only; never enabled here).
	if o.Action != ActionMgmtStack {
		ok, err := r.trustedAccess(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			block("trusted access for service-managed StackSets is NOT enabled. Enable it yourself, then re-run:\n    %s", EnableTrustedAccessCommand)
		}
	}

	// Preflight 3: the template must validate.
	if _, err := r.CFN.ValidateTemplate(ctx, &cloudformation.ValidateTemplateInput{TemplateBody: aws.String(TemplateBody)}); err != nil {
		block("template failed ValidateTemplate: %v", err)
	}

	// Partition / GovCloud.
	part := awsx.PartitionForRegion(o.Region)
	effPattern := o.TrustPattern
	if effPattern == "" {
		effPattern = DefaultTrustPattern
	}
	if part != "aws" {
		warn("region %s is in partition %s (GovCloud/China/ISO): StackSets and Organizations behave differently there, verify before applying", o.Region, part)
		if strings.HasPrefix(effPattern, "arn:aws:") {
			warn("TrustedPrincipalArnPattern %q uses partition 'aws' but this is %s; callers will not match. Pass --trust-pattern with an arn:%s: pattern", effPattern, part, part)
		}
	}

	accts, err := r.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]OrgAccount{}
	pool := make([]awsx.Account, 0, len(accts))
	for _, a := range accts {
		byID[a.ID] = a
		pool = append(pool, a.Account)
	}

	if o.Action == ActionMgmtStack {
		return r.planMgmt(ctx, p, byID)
	}

	p.StackSetExists, p.Owned, err = r.describeSet(ctx, o.StackSetName)
	if err != nil {
		return nil, err
	}
	if p.StackSetExists && !p.Owned {
		block("StackSet %q exists but is not tagged %s=%s, so it was not created by this tool; refusing to touch it (pick another --stackset-name)", o.StackSetName, OwnerTagKey, OwnerTagValue)
	}
	have := map[string]instance{}
	if p.StackSetExists {
		if have, err = r.listInstances(ctx, o.StackSetName, o.Region); err != nil {
			return nil, err
		}
	}

	var ouSet map[string]bool
	if o.OU != "" && ouRe.MatchString(o.OU) {
		p.TargetOU = o.OU
		if ouSet, err = r.ouAccounts(ctx, o.OU); err != nil {
			return nil, err
		}
	} else if p.TargetOU, err = r.rootID(ctx); err != nil {
		return nil, err
	}

	if o.Action == ActionRemove {
		r.planRemove(p, byID, have, ouSet)
	} else {
		r.planApply(p, byID, pool, have, ouSet)
	}
	p.WriteCalls = r.writeCalls(p)
	return p, nil
}

func (r *Runner) planApply(p *Plan, byID map[string]OrgAccount, pool []awsx.Account, have map[string]instance, ouSet map[string]bool) {
	o := p.Opts
	for _, a := range o.Accounts {
		if _, ok := byID[a]; !ok && accountRe.MatchString(a) {
			p.Blockers = append(p.Blockers, fmt.Sprintf("account %s is not an ACTIVE member of this organization", a))
		}
	}
	keep, skipped := Select(pool, p.Scope.ManagementAccountID, o, ouSet)
	p.Skipped = append(p.Skipped, skipped...)
	var todo []awsx.Account
	for _, a := range keep {
		if in, ok := have[a.ID]; ok {
			p.Skipped = append(p.Skipped, Skip{a, "already has a stack instance in " + o.Region + " (" + in.Status + ")"})
			if in.Status != "CURRENT" {
				p.Warnings = append(p.Warnings, fmt.Sprintf("account %s instance is %s, not CURRENT; it is skipped, check it with `status`", a.ID, in.Status))
			}
			continue
		}
		todo = append(todo, a)
	}
	if o.Pilot > 0 && len(todo) > o.Pilot {
		for _, a := range todo[o.Pilot:] {
			p.Skipped = append(p.Skipped, Skip{a, fmt.Sprintf("outside pilot of %d", o.Pilot)})
		}
		todo = todo[:o.Pilot]
		p.Warnings = append(p.Warnings, fmt.Sprintf("PILOT: only the first %d account(s) that still need the role will be deployed", o.Pilot))
	}
	p.Targets = todo
}

func (r *Runner) planRemove(p *Plan, byID map[string]OrgAccount, have map[string]instance, ouSet map[string]bool) {
	o := p.Opts
	if !p.StackSetExists {
		p.Blockers = append(p.Blockers, fmt.Sprintf("StackSet %q not found; nothing to remove", o.StackSetName))
		return
	}
	// Pool is OUR instances only, so remove can never touch anything else.
	var pool []awsx.Account
	for id := range have {
		a := byID[id].Account
		a.ID = id
		pool = append(pool, a)
	}
	keep, skipped := Select(pool, p.Scope.ManagementAccountID, o, ouSet)
	p.Skipped = append(p.Skipped, skipped...)
	for _, a := range o.Accounts {
		if _, ok := have[a]; !ok && accountRe.MatchString(a) {
			p.Skipped = append(p.Skipped, Skip{awsx.Account{ID: a, Name: byID[a].Name}, "no instance of StackSet " + o.StackSetName + " in " + o.Region + "; not touched"})
		}
	}
	if o.Pilot > 0 && len(keep) > o.Pilot {
		for _, a := range keep[o.Pilot:] {
			p.Skipped = append(p.Skipped, Skip{a, fmt.Sprintf("outside pilot of %d", o.Pilot)})
		}
		keep = keep[:o.Pilot]
	}
	p.Targets = keep
	if o.DeleteStackSet {
		inKeep := map[string]bool{}
		for _, t := range keep {
			inKeep[t.ID] = true
		}
		remaining := 0
		for id := range have {
			if !inKeep[id] {
				remaining++
			}
		}
		// Instances in other regions would also keep the set non-empty; AWS then
		// rejects DeleteStackSet, which is the safe outcome.
		if remaining == 0 {
			p.DeleteStackSet = true
		} else {
			p.Warnings = append(p.Warnings, fmt.Sprintf("--delete-stackset ignored: %d instance(s) would remain", remaining))
		}
	}
}

func (r *Runner) planMgmt(ctx context.Context, p *Plan, byID map[string]OrgAccount) (*Plan, error) {
	m := p.Scope.ManagementAccountID
	acct := byID[m].Account
	acct.ID = m
	_, err := r.CFN.DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: aws.String(p.StackName())})
	switch {
	case err == nil:
		p.Skipped = append(p.Skipped, Skip{acct, "stack " + p.StackName() + " already exists in " + p.Opts.Region})
	case strings.Contains(err.Error(), "does not exist"):
		p.Targets = []awsx.Account{acct}
	default:
		return nil, fmt.Errorf("DescribeStacks: %w", err)
	}
	p.WriteCalls = r.writeCalls(p)
	return p, nil
}

func (r *Runner) writeCalls(p *Plan) []string {
	o := p.Opts
	if len(p.Targets) == 0 && !p.DeleteStackSet {
		return nil
	}
	var c []string
	switch o.Action {
	case ActionMgmtStack:
		c = append(c, fmt.Sprintf("cloudformation:CreateStack name=%s region=%s capabilities=CAPABILITY_NAMED_IAM (management account %s only)", p.StackName(), o.Region, p.Targets[0].ID))
	case ActionApply:
		if !p.StackSetExists {
			c = append(c, fmt.Sprintf("cloudformation:CreateStackSet name=%s permission-model=SERVICE_MANAGED capabilities=CAPABILITY_NAMED_IAM tag=%s=%s auto-deployment=off", o.StackSetName, OwnerTagKey, OwnerTagValue))
		}
		c = append(c, fmt.Sprintf("cloudformation:CreateStackInstances stackset=%s region=%s accounts=%d targets=%s filter=INTERSECTION", o.StackSetName, o.Region, len(p.Targets), p.TargetOU))
		c = append(c, "cloudformation:DescribeStackSetOperation + ListStackInstances (polling, read-only)")
	case ActionRemove:
		if len(p.Targets) > 0 {
			c = append(c, fmt.Sprintf("cloudformation:DeleteStackInstances stackset=%s region=%s accounts=%d targets=%s filter=INTERSECTION retain-stacks=false", o.StackSetName, o.Region, len(p.Targets), p.TargetOU))
			c = append(c, "cloudformation:DescribeStackSetOperation + ListStackInstances (polling, read-only)")
		}
		if p.DeleteStackSet {
			c = append(c, "cloudformation:DeleteStackSet name="+o.StackSetName+" (only if empty)")
		}
	}
	return c
}
