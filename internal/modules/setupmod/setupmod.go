// Package setupmod is the "Setup" screen: deploy the read-only role to member
// accounts. It is the only module with a write path, and it reaches it solely
// through setupapi.Service, which refuses to write while the session lock
// (setupapi.Session, unlocked by :unlock-setup) is engaged. Plan and status are
// always read-only. It imports no AWS SDK package itself.
package setupmod

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

func init() { module.Register(mod{}) }

type mod struct{}

func (mod) ID() string       { return "setup" }
func (mod) Category() string { return "Setup" }
func (mod) Name() string     { return "Deploy read-only role" }
func (mod) Description() string {
	return "Deploy the AwsMgmtTuiReadOnly role via a StackSet. plan/status are read-only; apply/remove need :unlock-setup and a typed confirmation."
}
func (mod) Columns() []string { return []string{"Account", "ID", "State", "Detail"} }
func (mod) Params() []module.Param {
	return []module.Param{
		{Key: "action", Label: "Action", Default: "coverage", Help: "coverage (which accounts have the role) | plan | status | apply | remove | mgmt (management-account stack). Only apply/remove/mgmt write."},
		{Key: "scope", Label: "Accounts", Default: "selected", Help: "selected (the accounts you ticked) | all"},
		{Key: "ou", Label: "OU id", Help: "optional OU/root id; overrides the account selection"},
		{Key: "exclude", Label: "Exclude", Help: "comma-separated account ids to skip"},
		{Key: "pilot", Label: "Pilot N", Help: "only the first N accounts that still need the role"},
		{Key: "region", Label: "Region", Default: "us-east-1", Help: "single region for the stack instances (IAM is global)"},
		{Key: "confirm", Label: "Confirm", Help: "for apply/remove: run once to preview, then type the shown number of accounts here and run again"},
	}
}

func split(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, f)
	}
	return out
}

func (mod) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	if setupapi.Factory == nil {
		return nil, errors.New("setup is not available in this build")
	}
	svc := setupapi.Factory(env.Base)
	req := setupapi.Request{Action: strings.ToLower(strings.TrimSpace(p["action"])), OU: strings.TrimSpace(p["ou"]),
		Exclude: split(p["exclude"]), Region: strings.TrimSpace(p["region"])}
	if req.Action == "" {
		req.Action = "coverage"
	}
	if n := strings.TrimSpace(p["pilot"]); n != "" {
		v, err := strconv.Atoi(n)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("pilot must be a non-negative number, got %q", n)
		}
		req.Pilot = v
	}
	if req.OU == "" && strings.ToLower(strings.TrimSpace(p["scope"])) != "all" {
		for _, a := range env.Accounts {
			if a.ID != "" {
				req.Accounts = append(req.Accounts, a.ID)
			}
		}
		if len(req.Accounts) == 0 && req.Action != "status" && req.Action != "mgmt" && req.Action != "coverage" {
			return nil, errors.New("no accounts selected: pick accounts, set scope=all, or give an OU id")
		}
	}
	out := make(chan module.Row)
	emit := func(r module.Row) bool {
		select {
		case out <- r:
			return true
		case <-ctx.Done():
			return false
		}
	}
	line := func(state, detail string) module.Row {
		return module.Row{Cells: []string{"", "", state, detail}}
	}
	go func() {
		defer close(out)
		if req.Action == "coverage" {
			rows, err := svc.Coverage(ctx, req)
			if err != nil {
				emit(module.Row{Cells: []string{"", "", "ERROR", err.Error()}, Err: err})
				return
			}
			missing := 0
			for _, c := range rows {
				if c.State == "MISSING" {
					missing++
				}
				if !emit(module.Row{Account: awsx.Account{ID: c.ID, Name: c.Name},
					Cells:  []string{c.Name, c.ID, c.State, c.Detail},
					Detail: fmt.Sprintf("%s (%s)\nRole: AwsMgmtTuiReadOnly\nState: %s\n%s", c.Name, c.ID, c.State, c.Detail)}) {
					return
				}
			}
			next := "every account is covered"
			if missing > 0 {
				next = fmt.Sprintf("%d MISSING. To extend: action=apply (scope=all, or tick the accounts; pilot=N to start small), review the preview, then :unlock-setup and confirm. Roles made outside this tool (AFT, by hand) also show MISSING: check with access-check first.", missing)
			}
			emit(module.Row{Cells: []string{"", "", "COVERAGE", fmt.Sprintf("%d of %d accounts deployed. %s", len(rows)-missing, len(rows), next)}, Summary: true})
			return
		}
		if req.Action == "status" {
			txt, err := svc.Status(ctx, req)
			if err != nil {
				emit(module.Row{Cells: []string{"", "", "ERROR", err.Error()}, Err: err})
				return
			}
			for _, l := range strings.Split(strings.TrimRight(txt, "\n"), "\n") {
				if !emit(line("STATUS", l)) {
					return
				}
			}
			return
		}
		pv, err := svc.Plan(ctx, req)
		if err != nil {
			emit(module.Row{Cells: []string{"", "", "ERROR", err.Error()}, Err: err})
			return
		}
		for _, l := range strings.Split(strings.TrimRight(pv.Text, "\n"), "\n") {
			if l == "" {
				continue
			}
			if !emit(line("PREVIEW", l)) {
				return
			}
		}
		if req.Action == "plan" {
			emit(line("DRY RUN", "nothing was written (action=plan)"))
			return
		}
		switch {
		case pv.Blocked:
			emit(line("STOPPED", "plan has blockers; nothing was written"))
		case !pv.Writes:
			emit(line("DONE", "nothing to do"))
		case !setupapi.Session.Unlocked():
			emit(line("LOCKED", "writes are locked. Type :unlock-setup to enable them for this session, then run again. Nothing was written."))
		case strings.TrimSpace(p["confirm"]) != pv.Phrase:
			emit(line("NEEDS CONFIRM", fmt.Sprintf("preview only. To apply, set Confirm to %q and run again. Nothing was written.", pv.Phrase)))
		default:
			last := map[string]string{}
			defer setupapi.Session.Relock() // one confirmed write per unlock
			err := svc.Apply(ctx, pv, p["confirm"], func(g setupapi.Progress) {
				for _, a := range g.Accounts {
					if last[a.ID] == a.Status+a.Reason {
						continue // only show changes
					}
					last[a.ID] = a.Status + a.Reason
					emit(module.Row{Account: awsx.Account{ID: a.ID, Name: a.Name},
						Cells: []string{a.Name, a.ID, a.Status, strings.TrimSpace(g.Op + " " + a.Reason)}})
				}
			})
			if err != nil {
				emit(module.Row{Cells: []string{"", "", "ERROR", err.Error()}, Err: err})
				return
			}
			emit(module.Row{Cells: []string{"", "", "DONE", "operation finished"}, Summary: true})
		}
	}()
	return out, nil
}
