package main

// The `setup` subcommand: the only part of asearch that can write to AWS. All
// write-capable code lives in internal/setup; this file only parses flags. It
// is never reachable from search modules or `report`.

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/setup"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

func init() {
	setupapi.Factory = func(base aws.Config) setupapi.Service {
		return &setup.Service{R: setup.NewRunner(base)}
	}
}

const setupUsage = `asearch setup: deploy the read-only role (AwsMgmtTuiReadOnly) via a StackSet.

Usage: asearch [--profile P] setup coverage|plan|apply|status|remove [flags]

coverage, plan and status are read-only (coverage shows every account and whether it has the role). apply and remove WRITE to AWS and are locked:
they need --allow-setup, then show the plan and ask you to type the number of
target accounts (or pass --yes). Nothing is ever applied unattended.

Flags:
`

func csv(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func runSetup(ov overrides, args []string) error {
	for i, a := range args { // accept --profile after the subcommand too
		if (a == "--profile" || a == "-profile") && i+1 < len(args) {
			ov.profile = args[i+1]
		} else if v, ok := strings.CutPrefix(strings.TrimLeft(a, "-"), "profile="); ok && strings.HasPrefix(a, "-") {
			ov.profile = v
		}
	}
	store, err := openStore(ov, false)
	if err != nil {
		return err
	}
	var opts []func(*config.LoadOptions) error
	if p := store.Get().Profile; p != "" {
		opts = append(opts, config.WithSharedConfigProfile(p))
	}
	ctx := context.Background()
	base, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return fmt.Errorf("load aws config: %w", err)
	}
	base.Region = awsx.DefaultRegionFor(base.Region)
	return runSetupWith(ctx, setup.NewRunner(base), args, os.Stdin, os.Stdout, os.Stderr)
}

// runSetupWith is the testable core.
func runSetupWith(ctx context.Context, r *setup.Runner, args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(errOut, setupUsage)
		return errors.New("setup needs a subcommand: plan, apply, status, coverage or remove")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("setup "+sub, flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		accounts = fs.String("accounts", "", "comma-separated account ids (default: all member accounts)")
		ou       = fs.String("ou", "", "OU or root id to target")
		exclude  = fs.String("exclude", "", "comma-separated account ids to skip")
		pilot    = fs.Int("pilot", 0, "only the first N accounts that still need the role")
		region   = fs.String("region", setup.DefaultRegion, "region for the stack instances (IAM is global)")
		ssName   = fs.String("stackset-name", setup.DefaultStackSetName, "StackSet name")
		mgr      = fs.String("manager-account-id", "", "management account id the role trusts (default: auto-detected)")
		trust    = fs.String("trust-pattern", "", "TrustedPrincipalArnPattern (default: template default; use arn:aws-us-gov: in GovCloud)")
		yes      = fs.Bool("yes", false, "skip the typed confirmation (still requires --allow-setup)")
		allow    = fs.Bool("allow-setup", false, "unlock writes for this run")
		mgmt     = fs.Bool("mgmt-stack", false, "operate on the management account with a plain stack instead of the StackSet")
		_        = fs.String("profile", "", "AWS profile (same as the global --profile)")
		delSet   = fs.Bool("delete-stackset", false, "remove: also delete the StackSet once it is empty")
	)
	fs.Usage = func() { fmt.Fprint(errOut, setupUsage); fs.PrintDefaults() }
	if err := fs.Parse(rest); err != nil {
		return err
	}
	o := setup.Options{
		StackSetName: *ssName, Region: *region, ManagerAccountID: *mgr, TrustPattern: *trust,
		Accounts: csv(*accounts), OU: *ou, Exclude: csv(*exclude), Pilot: *pilot, DeleteStackSet: *delSet,
	}
	switch sub {
	case "plan", "apply", "status", "coverage":
		o.Action = setup.ActionApply
		if *mgmt {
			o.Action = setup.ActionMgmtStack
		}
	case "remove":
		o.Action = setup.ActionRemove
	default:
		return fmt.Errorf("unknown setup subcommand %q (want plan, apply, status, coverage, remove)", sub)
	}
	if *allow {
		setupapi.Session.Unlock() // this process only; never persisted
		r.Lock = setupapi.Session
	}
	if sub == "coverage" {
		rows, err := r.Coverage(ctx, o)
		if err != nil {
			return err
		}
		missing := 0
		for _, c := range rows {
			if c.State == setup.CoverMissing {
				missing++
			}
			fmt.Fprintf(out, "%-12s %-28s %-12s %s\n", c.ID, c.Name, c.State, c.Detail)
		}
		fmt.Fprintf(out, "\n%d of %d accounts deployed, %d missing.", len(rows)-missing, len(rows), missing)
		if missing > 0 {
			fmt.Fprint(out, " Extend with: asearch setup plan, then apply --allow-setup (use --pilot N to start small).")
		}
		fmt.Fprintln(out)
		return nil
	}
	if sub == "status" {
		s, err := r.Status(ctx, o)
		if err != nil {
			return err
		}
		fmt.Fprint(out, s)
		return nil
	}
	p, err := r.BuildPlan(ctx, o)
	if err != nil {
		return err
	}
	fmt.Fprint(out, p.Render())
	if sub == "plan" {
		return nil
	}
	if len(p.Blockers) > 0 {
		return setup.ErrBlocked
	}
	if !p.Writes() {
		fmt.Fprintln(out, "\nNothing to do.")
		return nil
	}
	if !r.Unlocked() {
		return setup.ErrLocked
	}
	c := setup.Confirmation{Yes: *yes}
	if !*yes {
		fmt.Fprintf(out, "\nType %q to apply: ", p.ConfirmPhrase())
		line, _ := bufio.NewReader(in).ReadString('\n')
		c.Typed = strings.TrimSpace(line)
	}
	err = r.Apply(ctx, p, c, func(g setup.Progress) { fmt.Fprint(out, "\n"+g.Render()) })
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\nDone.")
	return nil
}
