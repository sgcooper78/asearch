package fanout

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// RunRegional is like Run but fans out over every (account, region) pair.
// Each streamed Result carries Account and Region. Same failure semantics as
// Run: one target failing never aborts the rest; the channel closes when all
// work is done or ctx is cancelled.
func RunRegional[T any](ctx context.Context, accounts []awsx.Account, regions []string, concurrency int,
	fn func(ctx context.Context, acct awsx.Account, region string) ([]T, error)) <-chan Result[T] {
	concurrency = normConcurrency(concurrency)
	out := make(chan Result[T])
	observe(ctx, Event{Kind: EventPlan, Total: len(accounts) * len(regions)})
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
		started := 0
	loop:
		for _, a := range accounts {
			for _, rg := range regions {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					observe(ctx, Event{Kind: EventCancelled, Total: len(accounts)*len(regions) - started})
					break loop
				}
				started++
				wg.Add(1)
				go func(a awsx.Account, rg string) {
					defer wg.Done()
					defer func() { <-sem }()
					observe(ctx, Event{Kind: EventStart, Account: a, Region: rg})
					t0 := time.Now()
					items, err := safeRegional(ctx, a, rg, fn)
					observe(ctx, Event{Kind: EventDone, Account: a, Region: rg, Rows: len(items), Err: err, Elapsed: time.Since(t0)})
					for _, it := range items {
						if !send(Result[T]{Account: a, Region: rg, Value: it}) {
							return
						}
					}
					if err != nil {
						send(Result[T]{Account: a, Region: rg, Err: err})
					}
				}(a, rg)
			}
		}
		wg.Wait()
	}()
	return out
}

func safeRegional[T any](ctx context.Context, a awsx.Account, rg string,
	fn func(context.Context, awsx.Account, string) ([]T, error)) (items []T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn(ctx, a, rg)
}
