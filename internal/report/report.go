// Package report writes module results to CSV. It is shared by the TUI
// export key and the headless `asearch report` command.
package report

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sgcooper78/asearch/internal/module"
)

var plainNumber = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)

// Sanitize neutralises CSV/formula injection: AWS data (tags, names) is
// attacker-influenced and spreadsheets execute cells starting with = + - @
// (also after leading whitespace/control characters, which some spreadsheets
// skip). Cells starting with a tab/CR/LF or other control character are always
// quoted. Plain numbers such as -5 or -3.14 are left untouched.
func Sanitize(s string) string {
	if s == "" {
		return s
	}
	if r, _ := utf8.DecodeRuneInString(s); unicode.IsControl(r) {
		return "'" + s
	}
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		if trimmed == s && plainNumber.MatchString(s) {
			return s
		}
		return "'" + s
	}
	return s
}

// WriteCSV writes the successful rows: Account ID, Account Name, then the module columns.
func WriteCSV(w io.Writer, mod module.Module, rows []module.Row) error {
	cw := csv.NewWriter(w)
	cols := mod.Columns()
	if err := cw.Write(append([]string{"Account ID", "Account Name"}, cols...)); err != nil {
		return err
	}
	for _, r := range rows {
		if r.Err != nil || r.Summary {
			continue
		}
		rec := []string{Sanitize(r.Account.ID), Sanitize(r.Account.Name)}
		for i := range cols {
			c := ""
			if i < len(r.Cells) {
				c = r.Cells[i]
			}
			rec = append(rec, Sanitize(c))
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteErrorsCSV writes the per-target failures so a report is never silently incomplete.
func WriteErrorsCSV(w io.Writer, rows []module.Row) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Account ID", "Account Name", "Error"}); err != nil {
		return err
	}
	for _, r := range rows {
		if r.Err == nil {
			continue
		}
		if err := cw.Write([]string{Sanitize(r.Account.ID), Sanitize(r.Account.Name), Sanitize(r.Err.Error())}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// Save writes <dir>/<moduleID>-<timestamp>.csv, plus <...>-errors.csv when any
// row failed. The directory is created (0700) if needed; files are created
// exclusively with mode 0600 and never overwritten: on a name collision a -N
// suffix is added. A file whose write fails is removed. It returns the
// absolute paths written.
func Save(dir string, mod module.Module, rows []module.Row, now time.Time) ([]string, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, err
	}
	base := fmt.Sprintf("%s-%s", mod.ID(), now.Format("20060102-150405.000"))
	var paths []string
	// create opens a new exclusive file named stem[-N]suffix.
	create := func(stem, suffix string) (*os.File, string, string, error) {
		for n := 0; n < 1000; n++ {
			s := stem
			if n > 0 {
				s = fmt.Sprintf("%s-%d", stem, n)
			}
			p := filepath.Join(abs, s+suffix)
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err == nil {
				return f, p, s, nil
			}
			if !errors.Is(err, fs.ErrExist) {
				return nil, "", "", err
			}
		}
		return nil, "", "", fmt.Errorf("could not find a free file name for %s%s", stem, suffix)
	}
	write := func(stem, suffix string, fn func(io.Writer) error) (string, error) {
		f, p, used, err := create(stem, suffix)
		if err != nil {
			return "", err
		}
		if err := fn(f); err != nil {
			f.Close()
			os.Remove(p)
			return "", err
		}
		if err := f.Close(); err != nil {
			os.Remove(p)
			return "", err
		}
		paths = append(paths, p)
		return used, nil
	}
	used, err := write(base, ".csv", func(w io.Writer) error { return WriteCSV(w, mod, rows) })
	if err != nil {
		return paths, err
	}
	// Run-summary lines are not data; keep them next to the CSV as plain text.
	var sums []string
	for _, r := range rows {
		if r.Summary && r.Err == nil {
			t := r.Detail
			if t == "" {
				t = strings.Join(r.Cells, " ")
			}
			sums = append(sums, t)
		}
	}
	if len(sums) > 0 {
		if _, err := write(used+"-summary", ".txt", func(w io.Writer) error {
			_, err := io.WriteString(w, strings.Join(sums, "\n\n")+"\n")
			return err
		}); err != nil {
			return paths, err
		}
	}
	for _, r := range rows {
		if r.Err != nil {
			_, err := write(used+"-errors", ".csv", func(w io.Writer) error { return WriteErrorsCSV(w, rows) })
			return paths, err
		}
	}
	return paths, nil
}
