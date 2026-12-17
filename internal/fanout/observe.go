package fanout

import (
	"context"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// EventKind says what an Event reports.
type EventKind int

const (
	// EventPlan is sent once, before any work starts; Total is the number of targets.
	EventPlan EventKind = iota
	// EventStart: a worker began one (account, region) target.
	EventStart
	// EventDone: a target finished; Rows is how many items it produced, Err why it failed.
	EventDone
	// EventCancelled is sent at most once, when ctx was cancelled before every
	// target started; Total is the number of targets that never started. Every
	// started target still gets its EventDone, so Start/Done stay balanced and
	// Done + Cancelled.Total == Plan.Total.
	EventCancelled
)

// Event is a progress notification. Region is "" for account-only runs.
type Event struct {
	Kind    EventKind
	Account awsx.Account
	Region  string
	Total   int           // EventPlan: all targets; EventCancelled: targets never started
	Rows    int           // EventDone only
	Err     error         // EventDone only
	Elapsed time.Duration // EventDone only
	At      time.Time
}

// Observer receives progress events. It is called concurrently from worker
// goroutines and MUST NOT block (hand off to a buffered channel or tea.Program.Send).
type Observer func(Event)

type obsKey struct{}

// WithObserver returns a ctx whose fan-out runs report progress to obs.
// Modules need no changes: any module that passes its ctx to Run/RunRegional is observed.
func WithObserver(ctx context.Context, obs Observer) context.Context {
	return context.WithValue(ctx, obsKey{}, obs)
}

func observe(ctx context.Context, e Event) {
	if obs, _ := ctx.Value(obsKey{}).(Observer); obs != nil {
		e.At = time.Now()
		defer func() { _ = recover() }() // a misbehaving observer must not kill a worker
		obs(e)
	}
}
