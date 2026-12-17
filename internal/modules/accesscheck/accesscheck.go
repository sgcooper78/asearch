// Package accesscheck lets the user test a role and/or profile against a few
// accounts before running searches across all of them. Read-only.
package accesscheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

type stsAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}
type iamAPI interface {
	ListUsers(ctx context.Context, in *iam.ListUsersInput, optFns ...func(*iam.Options)) (*iam.ListUsersOutput, error)
}
type s3API interface {
	ListBuckets(ctx context.Context, in *s3.ListBucketsInput, optFns ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
}
type ec2API interface {
	DescribeRegions(ctx context.Context, in *ec2.DescribeRegionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

const (
	defaultConcurrency = 8
	perAccountTimeout  = 60 * time.Second
)

type checker struct {
	newSTS func(aws.Config) stsAPI
	newIAM func(aws.Config) iamAPI
	newS3  func(aws.Config) s3API
	newEC2 func(aws.Config) ec2API

	// newFactory builds a role factory for the role override.
	newFactory func(base aws.Config, role string) awsx.ConfigFactory
	// loadProfile loads a shared-config profile for the profile override.
	loadProfile func(ctx context.Context, profile string) (aws.Config, error)
	// resolveRegions picks regions for the deep EC2 probe.
	resolveRegions func(ctx context.Context, env awsx.Env) ([]string, error)
}

func init() {
	module.Register(&checker{
		newSTS: func(c aws.Config) stsAPI { return sts.NewFromConfig(c) },
		newIAM: func(c aws.Config) iamAPI { return iam.NewFromConfig(c) },
		newS3:  func(c aws.Config) s3API { return s3.NewFromConfig(c) },
		newEC2: func(c aws.Config) ec2API { return ec2.NewFromConfig(c) },
		newFactory: func(base aws.Config, role string) awsx.ConfigFactory {
			return awsx.NewRoleConfigFactory(base, role)
		},
		loadProfile: func(ctx context.Context, p string) (aws.Config, error) {
			return config.LoadDefaultConfig(ctx, config.WithSharedConfigProfile(p))
		},
		resolveRegions: awsx.ResolveRegions,
	})
}

func (c *checker) ID() string       { return "access-check" }
func (c *checker) Category() string { return "Diagnostics" }
func (c *checker) Name() string     { return "Access check (test role/profile)" }
func (c *checker) Description() string {
	return "Test a role and/or profile against a few accounts before a wide search: assume the role, call sts:GetCallerIdentity, optionally probe IAM/S3/EC2 read access, and explain failures."
}
func (c *checker) Columns() []string {
	return []string{"Account", "ID", "Access", "Identity", "IAM", "S3", "EC2", "Latency", "Diagnosis"}
}
func (c *checker) Params() []module.Param {
	return []module.Param{
		{Key: "role", Label: "Role name", Help: "role to assume in each account; empty = currently configured role (does not change saved settings)"},
		{Key: "profile", Label: "Profile", Help: "shared-config profile used as the base identity for assuming; empty = current base (with a profile and no role, the default role name is used)"},
		{Key: "sample", Label: "Sample size", Help: "0 = all selected accounts; N = only the first N (try 2-3 first)", Default: "0"},
		{Key: "deep", Label: "Deep", Help: "true = also probe iam:ListUsers, s3:ListBuckets, ec2:DescribeRegions/DescribeInstances", Default: "false"},
	}
}

func (c *checker) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	role := strings.TrimSpace(params["role"])
	profile := strings.TrimSpace(params["profile"])
	sample := 0
	if v := strings.TrimSpace(params["sample"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("sample must be a non-negative number, got %q", v)
		}
		sample = n
	}
	deep := false
	if v := strings.TrimSpace(params["deep"]); v != "" {
		switch strings.ToLower(v) {
		case "true", "yes", "y", "1":
			deep = true
		case "false", "no", "n", "0":
		default:
			return nil, fmt.Errorf("deep must be true or false, got %q", v)
		}
	}
	accts := env.Accounts
	if sample > 0 && sample < len(accts) {
		accts = accts[:sample]
	}
	conc := env.Concurrency
	if conc < 1 {
		conc = defaultConcurrency
	}

	out := make(chan module.Row, 16)
	go func() {
		defer close(out)
		c.run(ctx, env, accts, role, profile, deep, conc, out)
	}()
	return out, nil
}

func send(ctx context.Context, out chan<- module.Row, r module.Row) bool {
	select {
	case out <- r:
		return true
	case <-ctx.Done():
		return false
	}
}

func blankCells(n int) []string { return make([]string, n) }

func (c *checker) run(ctx context.Context, env awsx.Env, accts []awsx.Account, paramRole, profile string, deep bool, conc int, out chan<- module.Row) {
	ncol := len(c.Columns())
	overridden := paramRole != "" || profile != ""
	role := paramRole
	// Testing only a different profile must keep using the user's configured
	// role, not silently fall back to the default role name.
	roleKnown := true
	if role == "" && profile != "" {
		if rn, ok := env.Configs.(interface{ RoleName() string }); ok {
			role = rn.RoleName()
		} else {
			roleKnown = false
		}
	}
	roleName := role
	if role == "" {
		roleName = "(configured role)"
		if profile != "" && !roleKnown {
			roleName = "(default role: " + awsx.DefaultRoleName + ")"
		} else if rn, ok := env.Configs.(interface{ RoleName() string }); ok && rn.RoleName() != "" {
			roleName = rn.RoleName()
		}
	}

	// Resolve the factory (role/profile overrides).
	factory := env.Configs
	if overridden {
		base := env.Base
		if profile != "" {
			pc, err := c.loadProfile(ctx, profile)
			if err != nil {
				send(ctx, out, module.Row{
					Cells:  blankCells(ncol),
					Err:    fmt.Errorf("cannot load profile %q: %w", profile, err),
					Detail: "Check that the profile exists in ~/.aws/config (or $AWS_CONFIG_FILE) and its credentials are valid (e.g. run aws sso login).",
				})
				return
			}
			base = pc
			env.Base = pc
		}
		factory = c.newFactory(base, role)
	}
	if factory == nil {
		send(ctx, out, module.Row{Cells: blankCells(ncol), Err: errors.New("no config factory available; select accounts/role first")})
		return
	}
	if len(accts) == 0 {
		send(ctx, out, module.Row{Cells: blankCells(ncol), Err: errors.New("no accounts selected")})
		return
	}

	var regions []string
	regionNote := ""
	if deep {
		rs, err := c.resolveRegions(ctx, env)
		regions = rs
		switch {
		case errors.Is(err, awsx.ErrRegionsFallback):
			regionNote = "Region list lookup failed; used a static fallback list: " + err.Error()
		case err != nil:
			regionNote = "Region list lookup failed: " + err.Error()
			regions = nil
		}
	}
	baseRegion := env.Base.Region

	var okCount, failCount, skipCount atomic.Int64
	results := fanout.Run(ctx, accts, conc, func(ctx context.Context, a awsx.Account) ([]module.Row, error) {
		ctx, cancel := context.WithTimeout(ctx, perAccountTimeout)
		defer cancel()
		target := a
		note := ""
		if overridden && a.Profile != "" {
			if a.ID == "" {
				skipCount.Add(1)
				cells := []string{label(a), a.ID, "SKIPPED", "", "-", "-", "-", "", "override cannot be applied to profile-sourced accounts (this account only has a profile, no account ID to assume a role in)"}
				return []module.Row{{Account: a, Cells: cells, Detail: "The role/profile override was NOT tested here: this account is sourced from profile " + a.Profile + " and has no account ID, so the override role cannot be assumed. Testing its own profile would not exercise the override, so no access was attempted."}}, nil
			}
			target.Profile = ""
			note = "Account also has profile " + a.Profile + "; ignored so the override role/profile is what is tested."
		}
		row := c.check(ctx, factory, target, role, deep, regions, regionNote, baseRegion)
		row.Account = a
		if note != "" {
			row.Detail += "\n" + note
		}
		if row.Cells[2] == "OK" {
			okCount.Add(1)
		} else {
			failCount.Add(1)
		}
		return []module.Row{row}, nil
	})
	for r := range results {
		if r.Err != nil {
			failCount.Add(1)
			if !send(ctx, out, module.Row{Account: r.Account, Cells: blankCells(ncol), Err: r.Err}) {
				break
			}
			continue
		}
		if !send(ctx, out, r.Value) {
			break
		}
	}

	ok, failed, skipped := okCount.Load(), failCount.Load(), skipCount.Load()
	summary := fmt.Sprintf("%d/%d accounts OK (%d failed)", ok, len(accts), failed)
	if skipped > 0 {
		summary += fmt.Sprintf(" (%d skipped: override not applicable to profile-only accounts)", skipped)
	}
	cancelled := ctx.Err() != nil
	if cancelled {
		checked := ok + failed + skipped
		summary = fmt.Sprintf("cancelled: %d/%d checked (%d OK, %d failed)", checked, len(accts), ok, failed)
	}
	cells := blankCells(ncol)
	cells[0] = "SUMMARY"
	cells[8] = summary
	row := module.Row{
		Account: awsx.Account{Name: "SUMMARY"},
		Summary: true,
		Cells:   cells,
		Detail: fmt.Sprintf("%s\nRole tested: %s\nDeep probes: %v\nChecked %d account(s).",
			summary, roleName, deep, len(accts)),
	}
	if regionNote != "" {
		row.Detail += "\n" + regionNote
	}
	// The run context may be cancelled; still try briefly to deliver the summary.
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	send(sctx, out, row)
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

// check tests one account. It never returns an error: failures are rows.
func (c *checker) check(ctx context.Context, factory awsx.ConfigFactory, a awsx.Account, role string, deep bool, regions []string, regionNote, baseRegion string) module.Row {
	start := time.Now()
	var steps []string
	step := func(format string, args ...any) {
		steps = append(steps, fmt.Sprintf("[%6s] ", time.Since(start).Round(time.Millisecond))+fmt.Sprintf(format, args...))
	}
	cells := []string{label(a), a.ID, "FAILED", "", "-", "-", "-", "", ""}

	roleARN := ""
	switch {
	case a.Profile != "":
		roleARN = "(profile " + a.Profile + ", no role assumed)"
	case a.ID != "":
		rn := role
		if rn == "" {
			rn = awsx.DefaultRoleName
		}
		roleARN = awsx.RoleARN(baseRegion, a.ID, rn)
	}

	finish := func(err error, assumed string) module.Row {
		cells[7] = time.Since(start).Round(time.Millisecond).String()
		diag, fix := "ok", ""
		if err != nil {
			diag, fix = diagnose(err)
		}
		cells[8] = diag
		detail := strings.Join(steps, "\n")
		detail += "\n\nRole attempted: " + roleARN
		if assumed != "" {
			detail += "\nAssumed identity: " + assumed
		}
		if err != nil {
			detail += "\nError: " + err.Error()
			detail += "\nDiagnosis: " + diag + "\nSuggested fix: " + fix
		}
		return module.Row{Account: a, Cells: cells, Detail: detail}
	}

	t := time.Now()
	cfg, err := factory.ConfigFor(ctx, a)
	if err != nil {
		step("config for account: FAILED after %s: %v", time.Since(t).Round(time.Millisecond), err)
		return finish(err, "")
	}
	step("config for account: ok (%s)", time.Since(t).Round(time.Millisecond))
	if cfg.Region == "" {
		cfg.Region = awsx.DefaultRegionFor(baseRegion)
	}

	t = time.Now()
	id, err := c.newSTS(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		step("sts:GetCallerIdentity: FAILED after %s: %v", time.Since(t).Round(time.Millisecond), err)
		return finish(err, "")
	}
	assumed := aws.ToString(id.Arn)
	step("sts:GetCallerIdentity: ok (%s) -> %s", time.Since(t).Round(time.Millisecond), assumed)
	cells[2] = "OK"
	cells[3] = assumed

	if deep {
		cells[4] = c.probeIAM(ctx, cfg, step)
		cells[5] = c.probeS3(ctx, cfg, step)
		region := pickRegion(regions, cfg.Region)
		if regionNote != "" {
			step("%s", regionNote)
		}
		cells[6] = c.probeEC2(ctx, cfg, region, step)
	}
	row := finish(nil, assumed)
	if deep {
		var denied []string
		for i, n := range []string{"IAM", "S3", "EC2"} {
			if cells[4+i] != "ok" {
				denied = append(denied, n+"="+cells[4+i])
			}
		}
		if len(denied) > 0 {
			row.Cells[8] = "ok (assume works); limited read access: " + strings.Join(denied, ", ")
			row.Detail += "\nNote: the role lacks some read permissions that other modules need; grant the matching List*/Describe* actions or ignore if not needed."
		}
	}
	return row
}

// pickRegion returns the first resolved region in the same partition as
// home, else home itself (never a region from another partition).
func pickRegion(regions []string, home string) string {
	p := awsx.PartitionForRegion(home)
	for _, r := range regions {
		if awsx.PartitionForRegion(r) == p {
			return r
		}
	}
	return awsx.DefaultRegionFor(home)
}

var deniedCodes = map[string]bool{"AccessDenied": true, "AccessDeniedException": true, "UnauthorizedOperation": true,
	"UnauthorizedAccess": true, "Forbidden": true, "AuthorizationError": true}

var expiredCodes = map[string]bool{"ExpiredToken": true, "ExpiredTokenException": true, "RequestExpired": true}
var throttleCodes = map[string]bool{"Throttling": true, "ThrottlingException": true, "ThrottledException": true,
	"RequestLimitExceeded": true, "TooManyRequestsException": true}
var regionCodes = map[string]bool{"RegionDisabledException": true, "InvalidClientTokenId": true, "OptInRequired": true}

// errCode returns the AWS error code: the typed smithy.APIError code when
// present, else the first whole word of the message that is a known code
// (never a substring, so role names like Admin-MFA cannot match).
func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	for _, w := range strings.FieldsFunc(err.Error(), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		if deniedCodes[w] || expiredCodes[w] || throttleCodes[w] || regionCodes[w] {
			return w
		}
	}
	return ""
}

func isNetwork(err error) bool {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne) {
		return true
	}
	m := strings.ToLower(err.Error())
	for _, s := range []string{"dial tcp", "no such host", "connection refused", "connection reset", "i/o timeout", "tls handshake", "deadline exceeded"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

func isDenied(err error) bool { return deniedCodes[errCode(err)] }

func status(err error) string {
	switch {
	case err == nil:
		return "ok"
	case isDenied(err):
		return "denied"
	}
	return "error"
}

func probe(name string, err error, t time.Time, step func(string, ...any)) string {
	s := status(err)
	if err != nil {
		step("%s: %s after %s: %v", strings.ToUpper(s), name, time.Since(t).Round(time.Millisecond), err)
	} else {
		step("%s: ok (%s)", name, time.Since(t).Round(time.Millisecond))
	}
	return s
}

func (c *checker) probeIAM(ctx context.Context, cfg aws.Config, step func(string, ...any)) string {
	t := time.Now()
	_, err := c.newIAM(cfg).ListUsers(ctx, &iam.ListUsersInput{MaxItems: aws.Int32(1)})
	return probe("iam:ListUsers", err, t, step)
}

func (c *checker) probeS3(ctx context.Context, cfg aws.Config, step func(string, ...any)) string {
	t := time.Now()
	_, err := c.newS3(cfg).ListBuckets(ctx, &s3.ListBucketsInput{})
	return probe("s3:ListBuckets", err, t, step)
}

func (c *checker) probeEC2(ctx context.Context, cfg aws.Config, region string, step func(string, ...any)) string {
	api := c.newEC2(awsx.WithRegion(cfg, region))
	t := time.Now()
	_, err1 := api.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	s1 := probe("ec2:DescribeRegions ("+region+")", err1, t, step)
	t = time.Now()
	_, err2 := api.DescribeInstances(ctx, &ec2.DescribeInstancesInput{MaxResults: aws.Int32(5)})
	s2 := probe("ec2:DescribeInstances ("+region+")", err2, t, step)
	if s1 == s2 {
		return s1
	}
	return fmt.Sprintf("regions:%s instances:%s", s1, s2)
}

// diagnose maps an error to a plain-language cause and a suggested fix. It
// classifies on the typed error code first; message text is only consulted
// for distinctive phrases, never for role names.
func diagnose(err error) (cause, fix string) {
	code := errCode(err)
	low := strings.ToLower(err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(low, s) {
				return true
			}
		}
		return false
	}
	switch {
	case expiredCodes[code] || (code == "" && has("token has expired", "sso session", "token is expired", "security token included in the request is expired")):
		return "expired credentials", "Refresh your credentials (e.g. aws sso login --profile <profile>) and re-run."
	case throttleCodes[code]:
		return "throttled by AWS", "Lower the concurrency or retry shortly."
	case regionCodes[code]:
		return "region disabled or invalid token for this region", "The region may not be enabled in the account (opt-in region), or STS tokens are not valid there; use an enabled region."
	case deniedCodes[code] && has("multifactorauthentication"):
		return "MFA required", "The role's trust policy requires MFA; use a profile that supplies an MFA-authenticated session."
	case (deniedCodes[code] || code == "") && has("service control policy", "with an explicit deny"):
		return "blocked by an SCP or explicit deny", "An organization SCP or an explicit Deny blocks this action; ask the org admin to allow it for this role."
	case code == "" && isNetwork(err):
		return "network error or timeout", "Check connectivity/VPN/proxy and DNS to AWS endpoints, then retry."
	case code == "" && has("nocredentialproviders", "failed to retrieve credentials", "no valid credential sources", "unable to locate credentials"):
		return "missing credentials", "No usable credentials were found; configure a profile or log in, then re-run."
	case deniedCodes[code] || (code == "" && has("not authorized to perform: sts:assumerole")):
		return "role does not exist or its trust policy does not allow your identity",
			"Verify the role exists in the account with this exact name and that its trust policy allows your base identity to sts:AssumeRole (and that your identity has sts:AssumeRole permission)." +
				" NOTE: this role name is the role assumed INSIDE each member account (default OrganizationAccountAccessRole). It is NOT the permission set you sign in with (e.g. AWSAdministratorAccess); if you set it to your login role, set it back with :role OrganizationAccountAccessRole."
	}
	return "unexpected error", "See the error text in the detail view: " + err.Error()
}
