package report

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type fake struct{}

func (fake) ID() string             { return "fake" }
func (fake) Category() string       { return "T" }
func (fake) Name() string           { return "Fake" }
func (fake) Description() string    { return "" }
func (fake) Params() []module.Param { return nil }
func (fake) Columns() []string      { return []string{"A", "B"} }
func (fake) Run(context.Context, awsx.Env, map[string]string) (<-chan module.Row, error) {
	return nil, nil
}

func TestCSVAndInjection(t *testing.T) {
	rows := []module.Row{
		{Account: awsx.Account{ID: "1", Name: "x"}, Cells: []string{"=HYPERLINK(\"http://e\")", "ok, with comma"}},
		{Account: awsx.Account{ID: "2"}, Err: errors.New("denied")},
	}
	var b bytes.Buffer
	if err := WriteCSV(&b, fake{}, rows); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "Account ID,Account Name,A,B\n") || !strings.Contains(out, "'=HYPERLINK") || !strings.Contains(out, `"ok, with comma"`) {
		t.Fatalf("bad csv: %q", out)
	}
	if strings.Contains(out, "denied") {
		t.Fatal("errors must not be in main csv")
	}
}

func TestSaveWritesErrorsFileAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rows := []module.Row{{Account: awsx.Account{ID: "2"}, Err: errors.New("denied")}}
	paths, err := Save(dir, fake{}, rows, now)
	if err != nil || len(paths) != 2 {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	st, _ := os.Stat(paths[0])
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}

func TestSaveSameInstantNoDataLoss(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "sub") // also proves MkdirAll
	now := time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.UTC)
	rows := []module.Row{{Account: awsx.Account{ID: "1"}, Cells: []string{"a", "b"}}}
	p1, err := Save(dir, fake{}, rows, now)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := Save(dir, fake{}, rows, now)
	if err != nil || p1[0] == p2[0] {
		t.Fatalf("p1=%v p2=%v err=%v", p1, p2, err)
	}
	if !strings.Contains(p1[0], "030405.006") || !strings.HasSuffix(p2[0], "-1.csv") {
		t.Fatalf("names: %v %v", p1, p2)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
}

func TestSaveWritesBothFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rows := []module.Row{{Account: awsx.Account{ID: "2"}, Err: errors.New("denied")}}
	paths, err := Save(dir, fake{}, rows, now)
	if err != nil || len(paths) != 2 {
		t.Fatal(paths, err)
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"":         "",
		"plain":    "plain",
		"=1+1":     "'=1+1",
		"+cmd":     "'+cmd",
		"-cmd":     "'-cmd",
		"@SUM(A1)": "'@SUM(A1)",
		" =1+1":    "' =1+1",
		"\n=1+1":   "'\n=1+1",
		"\t=1":     "'\t=1",
		"\x01@x":   "'\x01@x",
		"-5":       "-5",
		"-3.14":    "-3.14",
		"-1e5":     "-1e5",
		"-1+2":     "'-1+2",
		"-inf":     "'-inf",
		"- 5":      "'- 5",
		"a=b":      "a=b",
		"  hello":  "  hello",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q)=%q want %q", in, got, want)
		}
	}
}
