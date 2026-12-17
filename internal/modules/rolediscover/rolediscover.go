// Package rolediscover helps the user find the right role name for
// cross-account access. Read-only: roles are assumed only through
// awsx.RoleConfigFactory and verified with sts:GetCallerIdentity.
package rolediscover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

// DefaultCandidates are the role names tried in probe mode when the
// `candidates` param is empty. They are common names used by AWS
// Organizations, Control Tower and typical landing-zone setups.
var DefaultCandidates = []string{
	"AwsMgmtTuiReadOnly", // the role `asearch setup` deploys
	"OrganizationAccountAccessRole",
	"AWSControlTowerExecution",
	"AWSAFTExecution", // Account Factory for Terraform
	"AWSAFTService",
	"AWSCloudFormationStackSetExecutionRole",
	"AWSControlTowerAdmin",
	"AWSAdministratorAccess",
	"OrganizationAccountAccess",
	"Admin",
	"admin",
	"AdministratorAccess",
	"ReadOnly",
	"ReadOnlyAccess",
	"OrganizationAccountReadOnly",
	"security-audit",
	"SecurityAudit",
	"cross-account-admin",
	"PlatformAdmin",
}

const (
	defaultConcurrency  = 8
	perAccountTimeout   = 60 * time.Second
	perCandidateTimeout = 10 * time.Second
)

type stsAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type iamAPI interface {
	ListRoles(ctx context.Context, in *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
	GetRole(ctx context.Context, in *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
}

type discoverer struct {
	// newFactory builds a role factory for one candidate role name.
	newFactory func(base aws.Config, role string) awsx.ConfigFactory
	// identity forces the assume and returns the caller ARN.
	identity func(ctx context.Context, cfg aws.Config) (string, error)
	newSTS   func(aws.Config) stsAPI
	newIAM   func(aws.Config) iamAPI
}

func init() {
	module.Register(newDiscoverer())
}

func newDiscoverer() *discoverer {
	return &discoverer{
		newFactory: func(base aws.Config, role string) awsx.ConfigFactory {
			return awsx.NewRoleConfigFactory(base, role)
		},
		identity: func(ctx context.Context, cfg aws.Config) (string, error) {
			out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			if err != nil {
				return "", err
			}
			return aws.ToString(out.Arn), nil
		},
		newSTS: func(c aws.Config) stsAPI { return sts.NewFromConfig(c) },
		newIAM: func(c aws.Config) iamAPI { return iam.NewFromConfig(c) },
	}
}

func (d *discoverer) ID() string       { return "role-discover" }
func (d *discoverer) Category() string { return "Diagnostics" }
func (d *discoverer) Name() string     { return "Find the right role" }
func (d *discoverer) Description() string {
	return "Discover which role name works for cross-account access: probe common role names in each account (sts:GetCallerIdentity after assuming), or list the IAM roles in your own account with their trust policies."
}
func (d *discoverer) Columns() []string {
	return []string{"Account", "ID", "Working role(s)", "Tried", "Assumed ARN", "Diagnosis"}
}
func (d *discoverer) Params() []module.Param {
	return []module.Param{
		{Key: "mode", Label: "Mode", Help: "probe = try candidate role names in each selected account; list = list IAM roles in your current identity's own account", Default: "probe"},
		{Key: "prefix", Label: "Name starts with (probe)", Help: "you only remember how the role name starts, e.g. Admin: tries Admin, AdminRole, Admin-Role, AdminAccess, Administrator, AdministratorAccess, AWSAdmin... (AWS can only assume exact names, so these are guesses)"},
		{Key: "candidates", Label: "Candidates (probe)", Help: "comma-separated role names; empty = " + strings.Join(DefaultCandidates, ",")},
		{Key: "sample", Label: "Sample size (probe)", Help: "0 = all selected accounts; N = only the first N", Default: "0"},
		{Key: "stop", Label: "Stop at first (probe)", Help: "false = report every working role per account (default); true = stop at the first working candidate", Default: "false"},
		{Key: "expand", Label: "Discover more (probe)", Help: "true (default) = once a role works in an account, list that account's IAM roles and also try the ones whose trust policy allows your account; false = only try the candidate names", Default: "true"},
		{Key: "query", Label: "Filter (list)", Help: "optional case-insensitive substring of the role name"},
		{Key: "detail", Label: "Last-used detail (list)", Help: "true = call iam:GetRole for each listed role to fill LastUsed (ListRoles does not return it); default false", Default: "false"},
	}
}

func (d *discoverer) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	mode := strings.ToLower(strings.TrimSpace(params["mode"]))
	if mode == "" {
		mode = "probe"
	}
	switch mode {
	case "list":
		out := make(chan module.Row, 16)
		query := strings.TrimSpace(params["query"])
		detail := false
		if v := strings.ToLower(strings.TrimSpace(params["detail"])); v != "" {
			switch v {
			case "true", "yes", "y", "1":
				detail = true
			case "false", "no", "n", "0":
			default:
				return nil, fmt.Errorf("detail must be true or false, got %q", v)
			}
		}
		go func() {
			defer close(out)
			d.runList(ctx, env, query, detail, out)
		}()
		return out, nil
	case "probe":
	default:
		return nil, fmt.Errorf("mode must be probe or list, got %q", mode)
	}

	sample := 0
	if v := strings.TrimSpace(params["sample"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("sample must be a non-negative number, got %q", v)
		}
		sample = n
	}
	stop, err := boolParam(params, "stop", false)
	if err != nil {
		return nil, err
	}
	expand, err := boolParam(params, "expand", true)
	if err != nil {
		return nil, err
	}
	cands := parseCandidates(params["candidates"])
	if px := strings.TrimSpace(params["prefix"]); px != "" {
		// A prefix is the "fuzzy" input: expand to likely variants and try those first.
		cands = mergeCandidates(ExpandPrefix(px), cands)
	}
	accts := env.Accounts
	if sample > 0 && sample < len(accts) {
		accts = accts[:sample]
	}
	out := make(chan module.Row, 16)
	go func() {
		defer close(out)
		d.runProbe(ctx, env, accts, cands, stop, expand, out)
	}()
	return out, nil
}

// ExpandPrefix turns a remembered name start (e.g. "Admin") into the exact
// role names people commonly build from it. AssumeRole needs exact names, so
// this is a guess list, not a search.
func ExpandPrefix(px string) []string {
	px = strings.TrimSpace(px)
	if px == "" {
		return nil
	}
	suffixes := []string{"", "Role", "-Role", "_Role", "Access", "-Access", "_Access", "AccessRole",
		"-Access-Role", "s", "istrator", "istratorAccess", "istrator-Access", "istratorRole", "-Prod", "-Cross-Account"}
	var out []string
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, sfx := range suffixes {
		add(px + sfx)
	}
	for _, sfx := range suffixes {
		add("AWS" + px + sfx)
	}
	lower := strings.ToLower(px)
	if lower != px {
		for _, sfx := range suffixes[:6] {
			add(lower + sfx)
		}
	}
	return out
}

// mergeCandidates returns first followed by the entries of rest not already present.
func mergeCandidates(first, rest []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{first, rest} {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

func parseCandidates(s string) []string {
	var res []string
	seen := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			res = append(res, p)
		}
	}
	if len(res) == 0 {
		return append([]string(nil), DefaultCandidates...)
	}
	return res
}

func send(ctx context.Context, out chan<- module.Row, r module.Row) bool {
	select {
	case out <- r:
		return true
	case <-ctx.Done():
		return false
	}
}

// ---- probe mode ----

type attempt struct {
	role    string
	roleARN string
	result  string // "works", "denied", "error", "skipped"
	arn     string
	elapsed time.Duration
	err     error
}

type probeResult struct {
	working    []attempt
	tried      int
	aborted    error // non-AccessDenied failure that stopped probing
	attempt    []attempt
	discovered []string // names found by listing roles, not from the candidate list
}

func boolParam(params map[string]string, key string, def bool) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(params[key])); v {
	case "":
		return def, nil
	case "true", "yes", "y", "1":
		return true, nil
	case "false", "no", "n", "0":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false, got %q", key, v)
	}
}

func (d *discoverer) runProbe(ctx context.Context, env awsx.Env, accts []awsx.Account, cands []string, stop, expand bool, out chan<- module.Row) {
	ncol := len(d.Columns())
	if len(accts) == 0 {
		send(ctx, out, module.Row{Cells: make([]string, ncol), Err: errors.New("no accounts selected")})
		return
	}
	conc := env.Concurrency
	if conc < 1 {
		conc = defaultConcurrency
	}
	callerAcct := ""
	if expand && d.newSTS != nil && d.newIAM != nil {
		if id, err := d.newSTS(env.Base).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err == nil {
			callerAcct = aws.ToString(id.Account)
		}
	}
	res := fanout.Run(ctx, accts, conc, func(ctx context.Context, a awsx.Account) ([]*probeResult, error) {
		if a.ID == "" {
			return nil, errors.New("account has no ID (profile-only); cannot probe role names")
		}
		ctx, cancel := context.WithTimeout(ctx, perAccountTimeout)
		defer cancel()
		return []*probeResult{d.probeAccount(ctx, env.Base, a, cands, stop, callerAcct)}, nil
	})

	total, withRole, failedAccts, notProbed := 0, 0, 0, 0
	counts := map[string]int{}
	var firstAbort error
	for r := range res {
		if r.Err != nil {
			notProbed++
			if !send(ctx, out, module.Row{Account: r.Account, Cells: []string{label(r.Account), r.Account.ID, "-", "0", "-", "not probed"}, Err: r.Err}) {
				return
			}
			continue
		}
		pr := r.Value
		total++
		names := make([]string, 0, len(pr.working))
		for _, w := range pr.working {
			names = append(names, w.role)
			counts[w.role]++
		}
		firstARN := "-"
		if len(pr.working) > 0 {
			firstARN = pr.working[0].arn
			withRole++
		}
		var diag string
		switch {
		case len(pr.working) > 0 && pr.aborted == nil:
			diag = "ok"
		case len(pr.working) > 0:
			diag = "partial: " + diagnoseAbort(pr.aborted)
		case pr.aborted != nil:
			failedAccts++
			if firstAbort == nil {
				firstAbort = pr.aborted
			}
			diag = diagnoseAbort(pr.aborted)
		default:
			diag = fmt.Sprintf("no working candidate: none of the %d tried exist or trust your identity", pr.tried)
		}
		working := "-"
		if len(names) > 0 {
			working = strings.Join(names, ", ")
		}
		if !send(ctx, out, module.Row{
			Account: r.Account,
			Cells:   []string{label(r.Account), r.Account.ID, working, strconv.Itoa(pr.tried), firstARN, diag},
			Detail:  probeDetail(r.Account, pr),
		}) {
			return
		}
	}

	best, bestN := "", 0
	var keys []string
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if counts[k] > bestN {
			best, bestN = k, counts[k]
		}
	}
	none := total - withRole
	var summary string
	switch {
	case total == 0:
		summary = fmt.Sprintf("no result: none of the %d accounts could be probed", notProbed)
	case failedAccts == total:
		summary = fmt.Sprintf("no result: all %d accounts failed with %s", total, diagnoseAbort(firstAbort))
	case bestN == 0:
		summary = fmt.Sprintf("no candidate worked in any of %d probed accounts", total-failedAccts)
		if failedAccts > 0 {
			summary += fmt.Sprintf(" (%d more aborted by errors, not denials)", failedAccts)
		}
	default:
		summary = fmt.Sprintf("%s works in %d/%d; %d accounts have no working candidate", best, bestN, total, none)
		if failedAccts > 0 {
			summary += fmt.Sprintf(" (%d of those aborted by errors, not denials)", failedAccts)
		}
		if bestN*2 > total {
			summary += `. Hint: set it with ":role ` + best + `"`
		} else {
			summary += ". No single role works in a majority of accounts, so no default is suggested"
		}
	}
	if notProbed > 0 {
		summary += fmt.Sprintf(" [%d accounts not probed]", notProbed)
	}
	if ctx.Err() != nil {
		summary = "cancelled: " + summary
	}
	cells := []string{"SUMMARY", "", best, "", "", summary}
	send(ctx, out, module.Row{Cells: cells, Detail: summary, Summary: true})
}

func label(a awsx.Account) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.Profile != "":
		return a.Profile
	}
	return a.ID
}

// try assumes one role in one account and reports what happened.
func (d *discoverer) try(ctx context.Context, base aws.Config, a awsx.Account, role string) attempt {
	t0 := time.Now()
	at := attempt{role: role, roleARN: awsx.RoleARN(base.Region, a.ID, role)}
	cctx, cancel := context.WithTimeout(ctx, perCandidateTimeout)
	defer cancel()
	cfg, err := d.newFactory(base, role).ConfigFor(cctx, a)
	if err == nil {
		at.arn, err = d.identity(cctx, cfg)
	}
	at.elapsed = time.Since(t0)
	switch {
	case err == nil:
		at.result = "works"
	case isDenied(err):
		at.result, at.err = "denied", err
	default:
		at.result, at.err = "error", err
	}
	return at
}

func (d *discoverer) probeAccount(ctx context.Context, base aws.Config, a awsx.Account, cands []string, stop bool, callerAcct string) *probeResult {
	pr := &probeResult{}
	tried := map[string]bool{}
	run := func(role string) bool { // false = stop probing this account
		if ctx.Err() != nil {
			pr.aborted = ctx.Err()
			return false
		}
		at := d.try(ctx, base, a, role)
		tried[role] = true
		pr.tried++
		if at.result == "works" {
			pr.working = append(pr.working, at)
		}
		if at.result == "error" {
			pr.aborted = at.err
		}
		pr.attempt = append(pr.attempt, at)
		return pr.aborted == nil && !(at.result == "works" && stop)
	}
	for _, role := range cands {
		if !run(role) {
			break
		}
	}
	// Discovery: the first working role can list this account's roles; try the
	// ones whose trust policy allows our account, which the fixed list missed.
	if callerAcct != "" && len(pr.working) > 0 && pr.aborted == nil && !stop {
		for _, role := range d.trustingRoles(ctx, base, a, pr.working[0].role, callerAcct) {
			if tried[role] {
				continue
			}
			pr.discovered = append(pr.discovered, role)
			if !run(role) {
				break
			}
		}
	}
	return pr
}

// trustingRoles lists the roles in account a, using the working role, whose
// trust policy allows callerAcct. Failures are quiet: discovery is a bonus.
func (d *discoverer) trustingRoles(ctx context.Context, base aws.Config, a awsx.Account, via, callerAcct string) []string {
	cctx, cancel := context.WithTimeout(ctx, perCandidateTimeout*3)
	defer cancel()
	cfg, err := d.newFactory(base, via).ConfigFor(cctx, a)
	if err != nil {
		return nil
	}
	client := d.newIAM(cfg)
	var names []string
	var marker *string
	for pages := 0; pages < 20; pages++ {
		page, err := client.ListRoles(cctx, &iam.ListRolesInput{Marker: marker})
		if err != nil {
			break
		}
		for _, r := range page.Roles {
			name := aws.ToString(r.RoleName)
			if strings.HasPrefix(name, "AWSReservedSSO_") || strings.HasPrefix(aws.ToString(r.Path), "/aws-service-role/") {
				continue // SSO and service-linked roles cannot be assumed this way
			}
			for _, pcp := range parseTrust(aws.ToString(r.AssumeRolePolicyDocument), a.ID).principals {
				if pcp == "acct:"+callerAcct {
					names = append(names, name)
					break
				}
			}
		}
		if !page.IsTruncated || page.Marker == nil {
			break
		}
		marker = page.Marker
	}
	sort.Strings(names)
	return names
}

func probeDetail(a awsx.Account, pr *probeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Account %s (%s)\n\n", a.ID, label(a))
	for _, at := range pr.attempt {
		switch at.result {
		case "works":
			fmt.Fprintf(&b, "  %-34s WORKS     %6dms  %s\n", at.role, at.elapsed.Milliseconds(), at.arn)
		case "denied":
			fmt.Fprintf(&b, "  %-34s DENIED    %6dms  role missing or trust policy denies you (%s)\n", at.role, at.elapsed.Milliseconds(), at.roleARN)
		default:
			fmt.Fprintf(&b, "  %-34s ERROR     %6dms  %v\n", at.role, at.elapsed.Milliseconds(), at.err)
		}
	}
	if len(pr.discovered) > 0 {
		fmt.Fprintf(&b, "\nDiscovered by listing this account's roles (their trust policy allows your account): %s\n", strings.Join(pr.discovered, ", "))
	}
	if pr.aborted != nil {
		fmt.Fprintf(&b, "\nProbing aborted: %s\n", diagnoseAbort(pr.aborted))
	}
	return b.String()
}

type errKind int

const (
	kindOther errKind = iota
	kindDenied
	kindExpired
	kindThrottled
	kindNetwork
	kindCancelled
	kindCreds
)

var (
	deniedCodes   = map[string]bool{"AccessDenied": true, "AccessDeniedException": true, "UnauthorizedOperation": true, "UnauthorizedAccess": true}
	expiredCodes  = map[string]bool{"ExpiredToken": true, "ExpiredTokenException": true, "RequestExpired": true, "InvalidClientTokenId": true}
	throttleCodes = map[string]bool{"Throttling": true, "ThrottlingException": true, "ThrottledException": true, "RequestLimitExceeded": true, "TooManyRequestsException": true}
)

// errCode returns the typed smithy.APIError code, or else the first whole
// word of the message that is a known code (never a substring match, so a
// role named e.g. Geofence cannot look like an EOF).
func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	for _, w := range strings.FieldsFunc(err.Error(), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		if deniedCodes[w] || expiredCodes[w] || throttleCodes[w] {
			return w
		}
	}
	return ""
}

// classify decides what an assume/identity failure means. The error code
// decides first: an AccessDenied stays a denial whatever its message says.
func classify(err error) errKind {
	if err == nil {
		return kindOther
	}
	code := errCode(err)
	switch {
	case deniedCodes[code]:
		return kindDenied
	case expiredCodes[code]:
		return kindExpired
	case throttleCodes[code]:
		return kindThrottled
	case code != "":
		return kindOther
	}
	if errors.Is(err, context.Canceled) {
		return kindCancelled
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne) {
		return kindNetwork
	}
	m := strings.ToLower(err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(m, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("token has expired", "sso session", "security token included in the request is expired"):
		return kindExpired
	case has("dial tcp", "no such host", "connection refused", "connection reset", "i/o timeout", "tls handshake", "deadline exceeded"):
		return kindNetwork
	case has("not authorized to perform: sts:assumerole"):
		return kindDenied
	case has("context canceled"):
		return kindCancelled
	case has("no valid credential", "failed to retrieve credentials", "unable to locate credentials", "nocredentialproviders"):
		return kindCreds
	}
	return kindOther
}

// isDenied reports whether err is the "role missing / trust denies" outcome
// of an assume, as opposed to credential, throttling or network trouble.
func isDenied(err error) bool { return classify(err) == kindDenied }

func diagnoseAbort(err error) string {
	if err == nil {
		return "unknown error"
	}
	switch classify(err) {
	case kindExpired:
		return "expired or invalid credentials; refresh them (e.g. aws sso login) and re-run"
	case kindThrottled:
		return "throttled by AWS; lower concurrency and retry"
	case kindNetwork:
		return "network error or timeout; check connectivity/VPN/proxy"
	case kindCancelled:
		return "cancelled"
	case kindCreds:
		return "missing credentials; configure a profile or log in"
	}
	return "unexpected error (other candidates would fail the same way): " + err.Error()
}
