// Package fanout runs a function per AWS account with bounded concurrency
// and streams results on a channel.
package fanout

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// Result is one streamed outcome. Either Err is set (one per failed account)
// or Value holds one item produced by fn.
type Result[T any] struct {
	Account awsx.Account
	Region  string // set by RunRegional; empty for Run
	Value   T
	Err     error
}

// DefaultConcurrency is used when a caller passes concurrency < 1.
const DefaultConcurrency = 8

func normConcurrency(n int) int {
	if n < 1 {
		return DefaultConcurrency
	}
	return n
}

// Run calls fn for each account, at most concurrency at a time (<1 means DefaultConcurrency).
// Each item fn returns is sent as a Result; if fn returns an error (or
// panics) a single Result with Err is sent for that account (items returned
// alongside the error are still sent first). One account's failure never
// aborts the others. The channel is closed when all work is done or ctx is
// cancelled; callers must drain it or cancel ctx.
func Run[T any](ctx context.Context, accounts []awsx.Account, concurrency int,
	fn func(ctx context.Context, acct awsx.Account) ([]T, error)) <-chan Result[T] {
	concurrency = normConcurrency(concurrency)
	out := make(chan Result[T])
	observe(ctx, Event{Kind: EventPlan, Total: len(accounts)})
	go func() {
		defer close(out)
		var wg sync.WaitGroup
		sem := make(chan struct{}, concurrency)
		send := func(r Result[T]) bool {
			select {
			case out <- r:
				return true
			case <-ctx.Done():
				return false
			}
		}
	loop:
		for i, a := range accounts {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				observe(ctx, Event{Kind: EventCancelled, Total: len(accounts) - i})
				break loop
			}
			wg.Add(1)
			go func(a awsx.Account) {
				defer wg.Done()
				defer func() { <-sem }()
				observe(ctx, Event{Kind: EventStart, Account: a})
				t0 := time.Now()
				items, err := safeCall(ctx, a, fn)
				observe(ctx, Event{Kind: EventDone, Account: a, Rows: len(items), Err: err, Elapsed: time.Since(t0)})
				for _, it := range items {
					if !send(Result[T]{Account: a, Value: it}) {
						return
					}
				}
				if err != nil {
					send(Result[T]{Account: a, Err: err})
				}
			}(a)
		}
		wg.Wait()
	}()
	return out
}

func safeCall[T any](ctx context.Context, a awsx.Account,
	fn func(context.Context, awsx.Account) ([]T, error)) (items []T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(ctx, a)
}
