// Package inventory holds small read-only modules that are unrelated to key
// finding; they exist to prove the Module contract is generic.
package inventory

import (
	"context"
	"fmt"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

const defaultConcurrency = 10

// perAccountFunc produces the rows for one account. Returning an error yields
// a single error row for that account; it never aborts the run.
type perAccountFunc func(ctx context.Context, acct awsx.Account) ([]module.Row, error)

// runAccounts fans fn out over accounts and maps fanout results to rows.
func runAccounts(ctx context.Context, accounts []awsx.Account, concurrency, ncols int, fn perAccountFunc) <-chan module.Row {
	if concurrency < 1 {
		concurrency = defaultConcurrency
	}
	out := make(chan module.Row)
	go func() {
		defer close(out)
		results := fanout.Run(ctx, accounts, concurrency, fn)
		users, errs := 0, 0
		send := func(row module.Row) bool {
			select {
			case out <- row:
				return true
			case <-ctx.Done():
				// fanout closes its channel on cancel; drain so it can exit.
				for range results {
				}
				return false
			}
		}
		for r := range results {
			row := r.Value
			if r.Err != nil {
				row = errorRow(r.Account, ncols, r.Err)
			}
			if row.Err != nil {
				errs++
			} else {
				users++
			}
			if !send(row) {
				return
			}
		}
		txt := fmt.Sprintf("searched %d accounts: %d matches, %d errors", len(accounts), users, errs)
		cells := make([]string, ncols)
		cells[0], cells[1] = "SUMMARY", txt
		send(module.Row{Cells: cells, Detail: txt, Summary: true})
	}()
	return out
}

// errorRow builds a padded error row so tables stay aligned.
func errorRow(a awsx.Account, ncols int, err error) module.Row {
	cells := make([]string, ncols)
	cells[0] = label(a)
	return module.Row{Account: a, Cells: cells, Err: err, Detail: "Error: " + err.Error()}
}

// label is the account display convention shared with the finders: name,
// else profile, else ID.
func label(a awsx.Account) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.Profile != "":
		return a.Profile
	}
	return a.ID
}
