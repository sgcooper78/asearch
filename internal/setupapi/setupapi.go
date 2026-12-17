// Package setupapi is the tiny, AWS-free contract between the search side of
// asearch (TUI, setup module) and the write-capable internal/setup package.
// Nothing here can write; the only way to reach a write is through
// Service.Apply, which refuses while the session lock is engaged.
package setupapi

import (
	"context"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// Lock is the in-memory "write unlock" for this process. It is deliberately
// never persisted (not in settings.json, not in env or flags files).
type Lock struct{ on atomic.Bool }

// Unlock enables writes until Relock or process exit.
func (l *Lock) Unlock() { l.on.Store(true) }

// Relock disables writes.
func (l *Lock) Relock() { l.on.Store(false) }

// Unlocked reports whether writes are enabled. A nil Lock is locked.
func (l *Lock) Unlocked() bool { return l != nil && l.on.Load() }

// Session is the process-wide lock the TUI header and Setup screen share.
var Session = &Lock{}

// Request describes a setup operation. Action is plan|apply|status|remove|mgmt.
type Request struct {
	Action         string
	Accounts       []string // explicit account ids; empty = all
	OU             string
	Exclude        []string
	Pilot          int
	Region         string
	DeleteStackSet bool
}

// Preview is a rendered, read-only plan plus the facts the UI needs.
type Preview struct {
	Text    string // exact plan to show the user
	Phrase  string // what must be typed to confirm
	Writes  bool   // would applying change anything?
	Blocked bool   // preflight blockers present
	Handle  any    // opaque; pass back to Apply
}

// AcctStatus is one account's live state.
type AcctStatus struct {
	ID, Name, Status, Reason string
}

// Progress is a live snapshot of an apply/remove.
type Progress struct {
	Op, OpStatus string
	Accounts     []AcctStatus
}

// CoverRow is one organization account's role-deployment state.
type CoverRow struct {
	ID, Name string
	State    string // DEPLOYED | IN PROGRESS | FAILED | MISSING
	Detail   string
}

// Service is implemented by internal/setup.
type Service interface {
	Plan(ctx context.Context, r Request) (Preview, error)
	Status(ctx context.Context, r Request) (string, error)
	// Coverage lists every org account and whether the role is deployed (read-only).
	Coverage(ctx context.Context, r Request) ([]CoverRow, error)
	// Apply executes a previewed plan. It refuses unless Session is unlocked and
	// typed equals p.Phrase. progress receives live snapshots.
	Apply(ctx context.Context, p Preview, typed string, progress func(Progress)) error
}

// Factory builds a Service for a base config. cmd/asearch sets it; search
// code only ever sees the Service interface.
var Factory func(base aws.Config) Service
