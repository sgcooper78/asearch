package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

func TestSummaryRowsStayOutOfCSV(t *testing.T) {
	rows := []module.Row{
		{Account: awsx.Account{ID: "1", Name: "x"}, Cells: []string{"v1", "v2"}},
		{Summary: true, Cells: []string{"SUMMARY", "searched 1 accounts: 1 matches"}, Detail: "searched 1 accounts: 1 matches"},
	}
	var b bytes.Buffer
	if err := WriteCSV(&b, fake{}, rows); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "SUMMARY") || strings.Count(b.String(), "\n") != 2 {
		t.Fatalf("summary leaked into csv: %q", b.String())
	}
	dir := t.TempDir()
	paths, err := Save(dir, fake{}, rows, time.Now())
	if err != nil || len(paths) != 2 {
		t.Fatalf("paths=%v err=%v", paths, err)
	}
	txt, _ := os.ReadFile(paths[1])
	if !strings.HasSuffix(paths[1], "-summary.txt") || !strings.Contains(string(txt), "1 matches") || filepath.Dir(paths[1]) != dir && !strings.Contains(paths[1], filepath.Base(dir)) {
		t.Fatalf("bad summary file %s: %q", paths[1], txt)
	}
}
