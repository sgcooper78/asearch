// Package scan is the shared engine for "look at every account (and region)"
// modules. A module supplies only the per-target AWS calls; scan handles region
// resolution, concurrency, disabled-region skipping, visible errors, the
// region-fallback warning, cancellation and the final SUMMARY row, so every
// module behaves the same way and an empty result is never ambiguous.
package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

// Options describes the module's table.
type Options struct {
	// Columns is len(Module.Columns()). Rows are padded/truncated to it.
	Columns int
	// Global means one call per account (e.g. IAM, S3, Route 53): no region
	// fan-out. Regional modules use column 0 = Account, column 1 = Region;
	// global modules use column 0 = Account.
	Global bool
}

// TargetFunc does the AWS calls for one (account, region) target using cfg
// (already scoped to the account and, for regional scans, the region). It
// returns the matching rows; it should set Cells and Detail and may leave
// Account unset. Return an error only for real failures; "nothing matched"
// is an empty slice and nil.
type TargetFunc func(ctx context.Context, cfg aws.Config, acct awsx.Account, region string) ([]module.Row, error)

// Run scans env.Accounts (x regions unless Options.Global) and streams rows.
// The last row is always a Summary row. The channel closes when done or ctx is
// cancelled.
func Run(ctx context.Context, env awsx.Env, opt Options, fn TargetFunc) (<-chan module.Row, error) {
	if env.Configs == nil {
		return nil, errors.New("no config factory (not signed in?)")
	}
	if len(env.Accounts) == 0 {
		return nil, errors.New("no accounts selected")
	}
	var regions []string
	var warn error
	if !opt.Global {
		rs, err := awsx.ResolveRegions(ctx, env)
		if err != nil && !errors.Is(err, awsx.ErrRegionsFallback) {
			return nil, fmt.Errorf("resolve regions: %w", err)
		}
		if len(rs) == 0 {
			return nil, errors.New("no regions to search")
		}
		regions, warn = rs, err
	}

	out := make(chan module.Row, 32)
	go func() {
		defer close(out)
		send := func(r module.Row) bool {
			r.Cells = pad(r.Cells, opt.Columns)
			select {
			case out <- r:
				return true
			case <-ctx.Done():
				return false
			}
		}
		if warn != nil {
			send(module.Row{
				Cells: []string{"WARNING", fmt.Sprintf("could not list enabled regions; searched a fallback list of %d regions - results may be incomplete", len(regions))},
				Err:   warn,
				Detail: "Looking up the enabled regions failed, so a built-in list was used instead. " +
					"Fix: check your credentials (aws sso login), then re-run.\nCause: " + warn.Error(),
			})
		}

		var ok, skipped, errs, matches atomic.Int64
		work := func(ctx context.Context, a awsx.Account, region string) ([]module.Row, error) {
			cfg, err := env.Configs.ConfigFor(ctx, a)
			if err != nil {
				return nil, fmt.Errorf("cannot access account: %w", err)
			}
			if opt.Global {
				if cfg.Region == "" {
					cfg.Region = awsx.DefaultRegionFor(cfg.Region)
				}
			} else {
				cfg = awsx.WithRegion(cfg, region)
			}
			return fn(ctx, cfg, a, region)
		}

		var results <-chan fanout.Result[module.Row]
		if opt.Global {
			results = fanout.Run(ctx, env.Accounts, env.Concurrency, func(ctx context.Context, a awsx.Account) ([]module.Row, error) {
				return work(ctx, a, "")
			})
		} else {
			results = fanout.RunRegional(ctx, env.Accounts, regions, env.Concurrency, work)
		}
		for r := range results {
			switch {
			case r.Err != nil && !opt.Global && Skippable(r.Err):
				skipped.Add(1)
			case r.Err != nil:
				errs.Add(1)
				if !send(ErrRow(r.Account, r.Region, opt, r.Err)) {
					drain(results)
					return
				}
			default:
				row := r.Value
				if row.Account.ID == "" && row.Account.Name == "" {
					row.Account = r.Account
				}
				// Convention: column 0 = Account, column 1 = Region (regional scans).
				// Fill them from the target when a module left them empty.
				if !row.Summary && len(row.Cells) > 0 {
					if row.Cells[0] == "" {
						row.Cells[0] = Label(r.Account)
					}
					if !opt.Global && len(row.Cells) > 1 && row.Cells[1] == "" {
						row.Cells[1] = r.Region
					}
				}
				if row.Err == nil && !row.Summary {
					matches.Add(1)
				}
				if !send(row) {
					drain(results)
					return
				}
			}
		}
		ok.Store(totalTargets(env, regions, opt) - skipped.Load() - errs.Load())
		txt := summaryText(env, regions, opt, ok.Load(), skipped.Load(), errs.Load(), matches.Load(), ctx.Err() != nil)
		send(module.Row{Cells: []string{"SUMMARY", txt}, Detail: txt, Summary: true})
	}()
	return out, nil
}

func drain(c <-chan fanout.Result[module.Row]) {
	go func() {
		for range c {
		}
	}()
}

func totalTargets(env awsx.Env, regions []string, opt Options) int64 {
	if opt.Global {
		return int64(len(env.Accounts))
	}
	return int64(len(env.Accounts) * len(regions))
}

func summaryText(env awsx.Env, regions []string, opt Options, ok, skipped, errs, matches int64, cancelled bool) string {
	var b strings.Builder
	if opt.Global {
		fmt.Fprintf(&b, "searched %d accounts: %d ok, %d errors; %d matches", len(env.Accounts), ok, errs, matches)
	} else {
		fmt.Fprintf(&b, "searched %d accounts x %d regions: %d targets ok, %d skipped (region not enabled), %d errors; %d matches",
			len(env.Accounts), len(regions), ok, skipped, errs, matches)
	}
	if !opt.Global && skipped > 0 && ok <= 0 {
		b.WriteString(" - NOTHING WAS SEARCHED: every target was skipped, which usually means expired or invalid credentials, not an empty result")
	}
	if cancelled {
		b.WriteString(" (CANCELLED - results incomplete)")
	}
	return b.String()
}

// ErrRow builds a visible, padded error row with a diagnosis in Detail.
func ErrRow(a awsx.Account, region string, opt Options, err error) module.Row {
	cells := make([]string, opt.Columns)
	if len(cells) > 0 {
		cells[0] = Label(a)
	}
	if !opt.Global && len(cells) > 1 {
		cells[1] = region
	}
	reason, fix := Diagnose(err)
	if reason != "" && len(cells) > 2 {
		cells[len(cells)-1] = reason
	}
	where := Label(a)
	if region != "" {
		where += " / " + region
	}
	return module.Row{
		Account: a,
		Cells:   cells,
		Err:     fmt.Errorf("%s: %w", where, err),
		Detail:  fmt.Sprintf("Account: %s\nRegion: %s\nError: %v\nWhat it means: %s\nFix: %s", Label(a), region, err, reason, fix),
	}
}

func pad(c []string, n int) []string {
	if n <= 0 {
		return c
	}
	if len(c) == n {
		return c
	}
	out := make([]string, n)
	copy(out, c)
	return out
}

// Label is the account label convention: Name, else Profile, else ID.
func Label(a awsx.Account) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.Profile != "":
		return a.Profile
	}
	return a.ID
}

// Contains is a case-insensitive substring test; an empty query matches all.
func Contains(s, q string) bool {
	return q == "" || strings.Contains(strings.ToLower(s), strings.ToLower(q))
}

// Code returns the AWS API error code, or "".
func Code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// Skippable reports errors that mean "this target does not exist here" (region
// not enabled for the account, service not offered in the region). They are
// counted in the summary instead of being shown as failures.
func Skippable(err error) bool {
	switch Code(err) {
	case "OptInRequired", "InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure":
		// AuthFailure/InvalidClientTokenId commonly mean a disabled opt-in region.
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return true // service endpoint does not exist in this region/partition
	}
	return false
}

// Diagnose gives a plain-language reason and fix for an AWS error.
func Diagnose(err error) (reason, fix string) {
	switch c := Code(err); c {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess":
		return "access denied", "The role can be assumed but lacks permission for this read call (or an SCP blocks it). Use a role with read access."
	case "ExpiredToken", "ExpiredTokenException", "RequestExpired":
		return "credentials expired", "Sign in again (aws sso login) and re-run."
	case "Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException":
		return "throttled", "AWS rate-limited the scan. Lower concurrency in Settings (ctrl+s) and re-run."
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "cannot access account"):
		return "cannot access account", "Your role cannot be assumed here. Use Diagnostics > Access check or Find the right role. Check the role setting: it is the role assumed INSIDE member accounts (default OrganizationAccountAccessRole), not your sign-in permission set (e.g. AWSAdministratorAccess); fix with :role OrganizationAccountAccessRole."
	case strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "context deadline"):
		return "timed out", "Network timeout. Check connectivity and re-run."
	}
	return "unexpected error", "See the error text."
}
