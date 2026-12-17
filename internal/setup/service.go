package setup

import (
	"context"
	"fmt"

	"github.com/sgcooper78/asearch/internal/setupapi"
)

// Service adapts a Runner to setupapi.Service for the TUI.
type Service struct {
	R            *Runner
	StackSetName string
	TrustPattern string
}

var _ setupapi.Service = (*Service)(nil)

// OptionsFrom converts a UI request into Options.
func (s *Service) OptionsFrom(r setupapi.Request) (Options, error) {
	o := Options{StackSetName: s.StackSetName, TrustPattern: s.TrustPattern, Region: r.Region,
		Accounts: r.Accounts, OU: r.OU, Exclude: r.Exclude, Pilot: r.Pilot, DeleteStackSet: r.DeleteStackSet}
	switch r.Action {
	case "plan", "apply", "":
		o.Action = ActionApply
	case "remove":
		o.Action = ActionRemove
	case "mgmt":
		o.Action = ActionMgmtStack
	case "status", "coverage":
		o.Action = ActionApply
	default:
		return o, fmt.Errorf("unknown setup action %q", r.Action)
	}
	return o, nil
}

// Plan implements setupapi.Service (read-only).
func (s *Service) Plan(ctx context.Context, r setupapi.Request) (setupapi.Preview, error) {
	o, err := s.OptionsFrom(r)
	if err != nil {
		return setupapi.Preview{}, err
	}
	p, err := s.R.BuildPlan(ctx, o)
	if err != nil {
		return setupapi.Preview{}, err
	}
	return setupapi.Preview{Text: p.Render(), Phrase: p.ConfirmPhrase(), Writes: p.Writes(), Blocked: len(p.Blockers) > 0, Handle: p}, nil
}

// Status implements setupapi.Service (read-only).
func (s *Service) Status(ctx context.Context, r setupapi.Request) (string, error) {
	o, err := s.OptionsFrom(r)
	if err != nil {
		return "", err
	}
	return s.R.Status(ctx, o)
}

// Coverage implements setupapi.Service (read-only).
func (s *Service) Coverage(ctx context.Context, r setupapi.Request) ([]setupapi.CoverRow, error) {
	o, err := s.OptionsFrom(r)
	if err != nil {
		return nil, err
	}
	return s.R.Coverage(ctx, o)
}

// Apply implements setupapi.Service.
func (s *Service) Apply(ctx context.Context, pv setupapi.Preview, typed string, progress func(setupapi.Progress)) error {
	p, ok := pv.Handle.(*Plan)
	if !ok {
		return fmt.Errorf("invalid preview handle")
	}
	return s.R.Apply(ctx, p, Confirmation{Typed: typed}, func(g Progress) {
		if progress == nil {
			return
		}
		sp := setupapi.Progress{Op: g.Op, OpStatus: g.OpStatus}
		for _, i := range g.Instances {
			sp.Accounts = append(sp.Accounts, setupapi.AcctStatus{ID: i.Account.ID, Name: i.Account.Name, Status: i.Status, Reason: i.Reason})
		}
		progress(sp)
	})
}
