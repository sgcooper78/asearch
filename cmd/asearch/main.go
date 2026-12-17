// Command asearch is a generic multi-account AWS TUI. Features are plugins
// under internal/modules; import them below to enable them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/sgcooper78/asearch/internal/awsx"
	_ "github.com/sgcooper78/asearch/internal/modules/accesscheck"
	_ "github.com/sgcooper78/asearch/internal/modules/appfind"
	_ "github.com/sgcooper78/asearch/internal/modules/datastores"
	_ "github.com/sgcooper78/asearch/internal/modules/ec2fleet"
	_ "github.com/sgcooper78/asearch/internal/modules/ec2search"
	_ "github.com/sgcooper78/asearch/internal/modules/everything"
	_ "github.com/sgcooper78/asearch/internal/modules/finders"
	_ "github.com/sgcooper78/asearch/internal/modules/iamdeep"
	_ "github.com/sgcooper78/asearch/internal/modules/inventory"
	_ "github.com/sgcooper78/asearch/internal/modules/keyfinder"
	_ "github.com/sgcooper78/asearch/internal/modules/netfind"
	_ "github.com/sgcooper78/asearch/internal/modules/opsfind"
	_ "github.com/sgcooper78/asearch/internal/modules/orgfind"
	_ "github.com/sgcooper78/asearch/internal/modules/platform"
	_ "github.com/sgcooper78/asearch/internal/modules/rolediscover"
	_ "github.com/sgcooper78/asearch/internal/modules/securityfind"
	_ "github.com/sgcooper78/asearch/internal/modules/setupmod"
	"github.com/sgcooper78/asearch/internal/settings"
	"github.com/sgcooper78/asearch/internal/tui"
)

// overrides are one-off command-line values for profile/role/source.
type overrides struct{ profile, role, source string }

func (o overrides) empty() bool { return o.profile == "" && o.role == "" && o.source == "" }

func (o overrides) validate() error {
	switch o.source {
	case "", "auto", "org", "account", "profiles":
	default:
		return fmt.Errorf("unknown --source %q (want auto, org, account or profiles)", o.source)
	}
	return nil
}

func (o overrides) apply(s *settings.Settings) {
	if o.profile != "" {
		s.Profile = o.profile
	}
	if o.role != "" {
		s.Role = o.role
	}
	if o.source != "" {
		s.Source = o.source
	}
}

const usageText = `asearch: search AWS accounts (read-only).

Usage: asearch [flags] [report -module ID [-param k=v] [-accounts ...] [-out DIR] | setup coverage|plan|apply|status|remove]

Scopes (chosen automatically with --source auto, the default):
  org      Management account (or delegated admin): search ALL member accounts,
           reaching each one by assuming --role.
  account  Just the ONE account you are signed into; no role assumption and no
           AWS Organizations access needed.
Auto picks org when your credentials can list the organization's accounts and
account otherwise. Use --account to force the single-account scope.

Flags:
`

// parseGlobal parses the global flags and returns the remaining arguments
// (the first of which may be a subcommand such as "report").
func parseGlobal(args []string, errOut io.Writer) (ov overrides, save bool, rest []string, err error) {
	fs := flag.NewFlagSet("asearch", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&ov.profile, "profile", "", "base AWS profile (this run only unless --save)")
	fs.StringVar(&ov.role, "role", "", "role to assume in member accounts (this run only unless --save)")
	fs.StringVar(&ov.source, "source", "", "account source: auto, org, account or profiles (this run only unless --save)")
	acct := fs.Bool("account", false, "search only the account you are signed into (same as --source account)")
	org := fs.Bool("org", false, "search all accounts of the AWS Organization (same as --source org)")
	fs.BoolVar(&save, "save", false, "persist --profile/--role/--source to the settings file")
	fs.Usage = func() { fmt.Fprint(errOut, usageText); fs.PrintDefaults() }
	if err = fs.Parse(args); err != nil {
		return
	}
	if *acct && *org {
		return ov, save, nil, errors.New("--account and --org are mutually exclusive")
	}
	for _, sh := range []struct {
		on  bool
		val string
	}{{*acct, "account"}, {*org, "org"}} {
		if !sh.on {
			continue
		}
		if ov.source != "" && ov.source != sh.val {
			return ov, save, nil, fmt.Errorf("--%s conflicts with --source %s", sh.val, ov.source)
		}
		ov.source = sh.val
	}
	return ov, save, fs.Args(), ov.validate()
}

func main() {
	ov, save, rest, err := parseGlobal(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		switch {
		case len(rest) > 0 && rest[0] == "report":
			err = runReport(ov, rest[1:])
		case len(rest) > 0 && rest[0] == "setup":
			err = runSetup(ov, rest[1:])
		case len(rest) > 0:
			err = fmt.Errorf("unknown command %q (want: report, setup)", rest[0])
		default:
			err = run(ov, save)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// openStore opens settings, prints any non-fatal warning, and applies the
// one-off overrides in memory (persisting them only when save is set).
func openStore(ov overrides, save bool) (*settings.Store, error) {
	store, err := settings.Open("")
	if err != nil {
		return nil, fmt.Errorf("open settings: %w", err)
	}
	if w := store.Warning(); w != "" {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	if !ov.empty() {
		if save {
			if err := store.Update(ov.apply); err != nil {
				return nil, err
			}
		} else {
			store.Override(ov.apply)
		}
	}
	return store, nil
}

func run(ov overrides, save bool) error {
	store, err := openStore(ov, save)
	if err != nil {
		return err
	}

	profiles := func() []string {
		p, _ := awsx.ListProfiles("")
		return p
	}
	return tui.Run(store, build, profiles)
}

// build turns settings into a live session. The TUI calls it on startup and
// whenever settings change; on error the previous session stays active.
func build(ctx context.Context, s settings.Settings) (tui.Session, error) {
	var opts []func(*config.LoadOptions) error
	if s.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(s.Profile))
	}
	base, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return tui.Session{}, fmt.Errorf("load aws config: %w", err)
	}
	base.Region = awsx.DefaultRegionFor(base.Region)
	awsx.ResetRegionCache() // new session: drop region lists from any previous identity/partition

	var ident, partition string
	var id awsx.Identity
	idCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	idOK := false
	if i, err := awsx.CallerIdentity(idCtx, base); err == nil {
		id, idOK = i, true
		ident = id.Account + " " + id.ARN
		partition = awsx.PartitionFromARN(id.ARN)
	} else {
		ident = identityFailure(err, s.Profile)
	}

	rf := roleFactory(base, s.Role, partition)
	var (
		src    awsx.Source
		cf     awsx.ConfigFactory = rf
		mode   string
		single bool
	)
	switch {
	case s.Source == "profiles":
		src = awsx.NewCachedSource(awsx.NewProfileSource(""), 10*time.Minute)
	case !idOK:
		// Cannot tell who we are: behave as before (org listing, role assumption).
		src = awsx.NewCachedSource(awsx.NewOrgSource(base), 10*time.Minute)
	default:
		sc, err := awsx.DetectScope(ctx, base, id)
		if err != nil {
			return tui.Session{}, fmt.Errorf("detect scope: %w", err)
		}
		useOrg, err := resolveScope(s.Source, sc)
		if err != nil {
			return tui.Session{}, err
		}
		if useOrg {
			src = awsx.NewCachedSource(awsx.NewOrgSource(base), 10*time.Minute)
			rf.WithSelf(id.Account)
			mode = orgMode(sc)
		} else {
			cs := awsx.NewCachedSource(awsx.NewSelfSource(base, id), 10*time.Minute)
			src, cf, single = cs, awsx.NewSelfConfigFactory(base, id), true
			alias := ""
			if accts, err := cs.Accounts(ctx); err == nil && len(accts) == 1 && accts[0].Name != "this account" {
				alias = accts[0].Name
			}
			mode = singleMode(sc, alias)
		}
	}

	sess := tui.Session{
		Env: awsx.Env{
			Base:        base,
			Regions:     s.Regions,
			Concurrency: s.Concurrency,
			Configs:     cf,
		},
		Source:        src,
		Identity:      ident,
		Mode:          mode,
		SingleAccount: single,
	}
	if r, ok := src.(awsx.RefreshableSource); ok {
		sess.Refresh = r.Refresh
	}
	return sess, nil
}

// resolveScope decides between the org source (true) and the single-account
// source (false) from the configured source and the detected scope.
func resolveScope(source string, sc awsx.Scope) (useOrg bool, err error) {
	switch source {
	case "account":
		return false, nil
	case "org":
		if !sc.CanListAccounts {
			return false, fmt.Errorf("--source org needs management or delegated-admin credentials; this identity is %s. Use --account to search just this account", sc.Kind)
		}
		return true, nil
	default: // auto (and anything unrecognised)
		return sc.CanListAccounts, nil
	}
}

// orgMode describes an organization-wide session. The account count is left
// out: the TUI shows it once the list has been fetched.
func orgMode(sc awsx.Scope) string {
	org := ""
	if sc.OrgID != "" {
		org = " in org " + sc.OrgID
	}
	if sc.Kind == awsx.ScopeManagement {
		if sc.OrgID != "" {
			org = " (org " + sc.OrgID + ")"
		}
		return "management account " + sc.CallerAccountID + org
	}
	return "delegated admin " + sc.CallerAccountID + org
}

// singleMode describes a single-account session.
func singleMode(sc awsx.Scope, alias string) string {
	var notes []string
	if alias != "" {
		notes = append(notes, "alias "+alias)
	}
	switch sc.Kind {
	case awsx.ScopeStandalone:
		notes = append(notes, "not in an AWS Organization")
	case awsx.ScopeMember:
		r := sc.Reason
		if r == "" {
			r = "member account"
		}
		notes = append(notes, "no AWS Organizations access: "+r)
	}
	m := "single account " + sc.CallerAccountID
	if len(notes) > 0 {
		m += " (" + strings.Join(notes, "; ") + ")"
	}
	return m
}

// identityFailure turns a failed identity lookup into actionable text.
func identityFailure(err error, profile string) string {
	login := "aws sso login"
	if profile != "" {
		login += " --profile " + profile
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "identity check timed out (network down?); if credentials expired run: " + login
	}
	return "credentials expired or missing: run " + login + " (" + err.Error() + ")"
}

// roleFactory builds the cross-account role factory. The caller's own ARN is the
// authoritative partition (aws, aws-us-gov, aws-cn); the region is only a fallback.
func roleFactory(base aws.Config, role, partition string) *awsx.RoleConfigFactory {
	f := awsx.NewRoleConfigFactory(base, role)
	if partition != "" {
		f.WithPartition(partition)
	}
	return f
}
