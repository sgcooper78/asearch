package fanout

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
)

func TestObserverSeesPlanStartDone(t *testing.T) {
	var mu sync.Mutex
	counts := map[EventKind]int{}
	total := 0
	ctx := WithObserver(context.Background(), func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		counts[e.Kind]++
		if e.Kind == EventPlan {
			total = e.Total
		}
	})
	accts := []awsx.Account{{ID: "1"}, {ID: "2"}}
	for range RunRegional(ctx, accts, []string{"a", "b", "c"}, 4,
		func(ctx context.Context, a awsx.Account, r string) ([]int, error) { return []int{1}, nil }) {
	}
	for range Run(ctx, accts, 2, func(ctx context.Context, a awsx.Account) ([]int, error) { return nil, nil }) {
	}
	mu.Lock()
	defer mu.Unlock()
	if counts[EventPlan] != 2 || total != 2 || counts[EventStart] != 8 || counts[EventDone] != 8 {
		t.Fatalf("counts=%v total=%d", counts, total)
	}
}

func TestObserverPanicRecovered(t *testing.T) {
	ctx := WithObserver(context.Background(), func(Event) { panic("observer bug") })
	n := 0
	for r := range Run(ctx, []awsx.Account{{ID: "1"}, {ID: "2"}}, 2,
		func(ctx context.Context, a awsx.Account) ([]int, error) { return []int{1}, nil }) {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
		n++
	}
	if n != 2 {
		t.Fatalf("n=%d", n)
	}
}

func TestCancelEmitsCancelledBalanced(t *testing.T) {
	var mu sync.Mutex
	counts := map[EventKind]int{}
	cancelledTotal, planTotal := 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	ctx = WithObserver(ctx, func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		counts[e.Kind]++
		switch e.Kind {
		case EventPlan:
			planTotal = e.Total
		case EventCancelled:
			cancelledTotal = e.Total
		}
	})
	ch := RunRegional(ctx, accts(5), []string{"a", "b"}, 2,
		func(ctx context.Context, a awsx.Account, r string) ([]int, error) {
			<-ctx.Done()
			return nil, nil
		})
	time.Sleep(50 * time.Millisecond)
	cancel()
	for range ch {
	}
	mu.Lock()
	defer mu.Unlock()
	if counts[EventStart] != counts[EventDone] || counts[EventCancelled] != 1 ||
		counts[EventDone]+cancelledTotal != planTotal {
		t.Fatalf("counts=%v cancelled=%d plan=%d", counts, cancelledTotal, planTotal)
	}
}

func TestZeroConcurrencyDefaultsTo8(t *testing.T) {
	for _, n := range []int{0, -3} {
		var cur, max int32
		for range Run(context.Background(), accts(20), n, func(ctx context.Context, a awsx.Account) ([]int, error) {
			c := atomic.AddInt32(&cur, 1)
			for {
				m := atomic.LoadInt32(&max)
				if c <= m || atomic.CompareAndSwapInt32(&max, m, c) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&cur, -1)
			return nil, nil
		}) {
		}
		if max != DefaultConcurrency {
			t.Fatalf("n=%d max=%d", n, max)
		}
	}
}
