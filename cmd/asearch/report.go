package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/report"
)

type paramFlags map[string]string

func (p paramFlags) String() string { return fmt.Sprint(map[string]string(p)) }
func (p paramFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("want key=value, got %q", v)
	}
	p[k] = val
	return nil
}

// prepareOutDir creates dir (0700) if needed and proves it is writable, so a
// long run is not wasted on an unusable -out.
func prepareOutDir(dir string) error {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("-out %q: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".asearch-write-test-*")
	if err != nil {
		return fmt.Errorf("-out %q is not writable: %w", dir, err)
	}
	f.Close()
	os.Remove(f.Name())
	return nil
}

// validateParams rejects -param keys the module does not declare.
func validateParams(mod module.Module, params map[string]string) error {
	known := map[string]bool{}
	var keys []string
	for _, d := range mod.Params() {
		known[d.Key] = true
		keys = append(keys, d.Key)
	}
	var bad []string
	for k := range params {
		if !known[k] {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	sort.Strings(keys)
	return fmt.Errorf("unknown -param %s (module %s accepts: %s)", strings.Join(bad, ", "), mod.ID(), strings.Join(keys, ", "))
}

// selectAccounts filters all by a comma-separated spec of IDs/names/profiles
// ("all" = everything). unmatched lists spec entries that matched nothing.
func selectAccounts(all []awsx.Account, spec string) (sel []awsx.Account, unmatched []string) {
	if spec == "all" {
		return all, nil
	}
	hit := map[string]bool{}
	var order []string
	for _, w := range strings.Split(spec, ",") {
		if w = strings.TrimSpace(w); w != "" && !hit[w] {
			hit[w] = false
			order = append(order, w)
		}
	}
	for _, a := range all {
		m := false
		for _, k := range []string{a.ID, a.Name, a.Profile} {
			if _, ok := hit[k]; ok && k != "" {
				hit[k] = true
				m = true
			}
		}
		if m {
			sel = append(sel, a)
		}
	}
	for _, w := range order {
		if !hit[w] {
			unmatched = append(unmatched, w)
		}
	}
	return sel, unmatched
}

// runReport is the headless path: `asearch [--profile p] report -module ec2search -param query=web -out .`
// It uses the saved settings (profile/role/source/regions) with the global
// one-off overrides applied in memory (never persisted), and writes CSV(s).
// It returns an error (non-zero exit) if any row errored or the run was
// interrupted; the partial report is still written.
func runReport(ov overrides, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	modID := fs.String("module", "", "module ID to run (see -list)")
	list := fs.Bool("list", false, "list available modules and exit")
	accts := fs.String("accounts", "all", "comma-separated account IDs/names, or 'all'")
	out := fs.String("out", ".", "directory for the CSV report (created if missing)")
	params := paramFlags{}
	fs.Var(params, "param", "module parameter key=value (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if *list {
		for _, m := range module.All() {
			if m.Category() == reportDeniedCategory {
				continue
			}
			fmt.Printf("%-16s %-10s %s\n", m.ID(), m.Category(), m.Description())
		}
		return nil
	}
	var mod module.Module
	for _, m := range module.All() {
		if m.ID() == *modID {
			mod = m
		}
	}
	if mod != nil && mod.Category() == reportDeniedCategory {
		return fmt.Errorf("module %q is not available to report: it can write to AWS (use `asearch setup`)", *modID)
	}
	if mod == nil {
		return fmt.Errorf("unknown or missing -module (use -list)")
	}
	if err := validateParams(mod, params); err != nil {
		return err
	}
	// Apply defaults, then check required params.
	p := map[string]string{}
	for _, d := range mod.Params() {
		p[d.Key] = d.Default
	}
	for k, v := range params {
		p[k] = v
	}
	for _, d := range mod.Params() {
		if d.Required && p[d.Key] == "" {
			return fmt.Errorf("missing required -param %s=...", d.Key)
		}
	}
	if err := prepareOutDir(*out); err != nil {
		return err
	}

	store, err := openStore(ov, false) // overrides apply to this run only
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	sess, err := build(ctx, store.Get())
	if err != nil {
		return err
	}
	if sess.Mode != "" {
		fmt.Fprintln(os.Stderr, "mode:", sess.Mode)
	}
	all, err := sess.Source.Accounts(ctx)
	if err != nil {
		return fmt.Errorf("list accounts: %w", err)
	}
	sel, unmatched := selectAccounts(all, *accts)
	for _, u := range unmatched {
		fmt.Fprintf(os.Stderr, "warning: -accounts entry %q matched no account\n", u)
	}
	if len(sel) == 0 {
		return fmt.Errorf("no accounts matched")
	}
	env := sess.Env
	env.Accounts = sel

	ch, err := mod.Run(ctx, env, p)
	if err != nil {
		return err
	}
	var rows []module.Row
	errs := 0
	for r := range ch {
		if r.Err != nil {
			errs++
		}
		rows = append(rows, r)
	}
	cancelled := ctx.Err() != nil
	paths, saveErr := report.Save(*out, mod, rows, time.Now())
	for _, pth := range paths {
		fmt.Println("wrote", pth)
	}
	status := "complete"
	if errs > 0 || cancelled {
		status = "PARTIAL"
	}
	fmt.Printf("%s: %d accounts, %d rows, %d errors", status, len(sel), len(rows)-errs, errs)
	if cancelled {
		fmt.Print(", interrupted before finishing")
	}
	fmt.Println()
	switch {
	case saveErr != nil:
		return saveErr
	case cancelled:
		return fmt.Errorf("interrupted: report is partial")
	case errs > 0:
		return fmt.Errorf("%d target(s) failed; see the -errors.csv file (report is partial)", errs)
	}
	return nil
}

// reportDeniedCategory is the one module category (Setup) that can write; the
// read-only report command refuses it.
const reportDeniedCategory = "Setup"
