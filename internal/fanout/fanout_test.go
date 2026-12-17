package fanout

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
)

func accts(n int) []awsx.Account {
	out := make([]awsx.Account, n)
	for i := range out {
		out[i] = awsx.Account{ID: string(rune('a' + i))}
	}
	return out
}

func TestRunBoundedAndErrors(t *testing.T) {
	var cur, max int32
	ch := Run(context.Background(), accts(10), 3, func(ctx context.Context, a awsx.Account) ([]string, error) {
		n := atomic.AddInt32(&cur, 1)
		for {
			m := atomic.LoadInt32(&max)
			if n <= m || atomic.CompareAndSwapInt32(&max, m, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&cur, -1)
		switch a.ID {
		case "b":
			return nil, errors.New("boom")
		case "c":
			panic("oops")
		}
		return []string{a.ID + "1", a.ID + "2"}, nil
	})
	vals, errs := 0, 0
	for r := range ch {
		if r.Err != nil {
			errs++
		} else {
			vals++
		}
	}
	if vals != 16 || errs != 2 {
		t.Fatalf("vals=%d errs=%d", vals, errs)
	}
	if max > 3 {
		t.Fatalf("concurrency %d > 3", max)
	}
}

func TestRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := Run(ctx, accts(20), 2, func(ctx context.Context, a awsx.Account) ([]int, error) {
		<-ctx.Done()
		return []int{1}, nil
	})
	cancel()
	done := make(chan struct{})
	go func() {
		for range ch {
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("channel not closed after cancel")
	}
}
