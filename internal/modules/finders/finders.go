// Package finders holds read-only "Search" modules that look for a resource
// across all selected accounts: S3 buckets, IAM principals and security groups.
package finders

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

const category = "Search"

type Row = module.Row

func init() {
	module.Register(newS3())
	module.Register(newIAM())
	module.Register(newSG())
}

// configFor returns the per-account config. A profile without a region gets
// a default so region-scoped services (IAM, S3) do not fail "missing region".
func configFor(ctx context.Context, env awsx.Env, a awsx.Account) (aws.Config, error) {
	if env.Configs == nil {
		return aws.Config{}, errors.New("no config factory")
	}
	cfg, err := env.Configs.ConfigFor(ctx, a)
	if err != nil {
		return cfg, err
	}
	cfg.Region = awsx.DefaultRegionFor(cfg.Region)
	return cfg, nil
}

func label(a awsx.Account) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.Profile != "":
		return a.Profile
	}
	return a.ID
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func contains(s, lowerQuery string) bool {
	return strings.Contains(strings.ToLower(s), lowerQuery)
}

// summary describes what was searched so an empty result is unambiguous.
type summary struct {
	accounts, regions int // regions == 0: not region-scoped
}

func (s summary) text(matches, errs int) string {
	scope := fmt.Sprintf("%d accounts", s.accounts)
	if s.regions > 0 {
		scope += fmt.Sprintf(" x %d regions", s.regions)
	}
	return fmt.Sprintf("searched %s: %d matches, %d errors", scope, matches, errs)
}

// regionWarning turns an awsx.ErrRegionsFallback error into a visible row.
func regionWarning(err error, n, ncols int) Row {
	cause := strings.TrimPrefix(err.Error(), awsx.ErrRegionsFallback.Error()+": ")
	e := fmt.Errorf("could not list enabled regions (%s); searched fallback list of %d regions - results may be incomplete", cause, n)
	cells := make([]string, ncols)
	cells[0] = "WARNING"
	return Row{Cells: cells, Err: e, Detail: "Warning: " + e.Error()}
}

// stream converts fanout results into module rows on a buffered channel.
// ncols is the column count used to pad error rows. pre rows are emitted
// first; a SUMMARY row is always emitted last.
func stream[T any](ctx context.Context, ncols int, sum summary, pre []Row, in <-chan fanout.Result[T], conv func(fanout.Result[T]) Row) <-chan Row {
	out := make(chan Row, 16)
	go func() {
		defer close(out)
		matches, errs := 0, 0
		send := func(r Row) bool {
			select {
			case out <- r:
				return true
			case <-ctx.Done():
				for range in {
				}
				return false
			}
		}
		for _, p := range pre {
			errs++
			if !send(p) {
				return
			}
		}
		for r := range in {
			var row Row
			if r.Err != nil {
				errs++
				cells := make([]string, ncols)
				cells[0] = label(r.Account)
				if r.Region != "" && ncols > 1 {
					cells[1] = r.Region
				}
				row = Row{Account: r.Account, Cells: cells, Err: r.Err, Detail: "Error: " + r.Err.Error()}
			} else {
				matches++
				row = conv(r)
			}
			if !send(row) {
				return
			}
		}
		txt := sum.text(matches, errs)
		cells := make([]string, ncols)
		cells[0] = "SUMMARY"
		if ncols > 1 {
			cells[1] = txt
		}
		send(Row{Cells: cells, Detail: txt, Summary: true})
	}()
	return out
}

// errStream emits one error row and a summary (used for invalid queries).
func errStream(ncols int, err error) <-chan Row {
	out := make(chan Row, 2)
	cells := make([]string, ncols)
	out <- Row{Cells: cells, Err: err, Detail: "Error: " + err.Error()}
	sc := make([]string, ncols)
	sc[0] = "SUMMARY"
	txt := "query not run: " + err.Error()
	if ncols > 1 {
		sc[1] = txt
	}
	out <- Row{Cells: sc, Detail: txt}
	close(out)
	return out
}
