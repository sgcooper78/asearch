package readonly

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exemptSetupDir is the single directory the read-only guard skips.
const exemptSetupDir = "internal/setup"

// cfnWrites are the CloudFormation write operations the Setup feature uses.
// No package outside internal/setup may reference them.
var cfnWrites = []string{
	"CreateStackSet", "UpdateStackSet", "CreateStackInstances", "DeleteStackInstances",
	"DeleteStackSet", "CreateStack", "UpdateStack", "DeleteStack",
}

func repoGoFiles(t *testing.T, includeTests bool) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..")
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() && (info.Name() == "vendor" || info.Name() == ".git") {
			return filepath.SkipDir
		}
		if info.IsDir() || !strings.HasSuffix(p, ".go") || (!includeTests && strings.HasSuffix(p, "_test.go")) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func isWriteIdent(name string) bool {
	for _, w := range cfnWrites {
		if name == w || name == w+"Input" || name == w+"Output" {
			return true
		}
	}
	return false
}

// writeRefs lists CloudFormation write identifiers referenced as selectors or
// declared as interface methods in src.
func writeRefs(src string) []string {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		return []string{"parse error: " + err.Error()}
	}
	var bad []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if isWriteIdent(x.Sel.Name) {
				bad = append(bad, x.Sel.Name)
			}
		case *ast.InterfaceType:
			for _, m := range x.Methods.List {
				for _, nm := range m.Names {
					if isWriteIdent(nm.Name) {
						bad = append(bad, nm.Name)
					}
				}
			}
		}
		return true
	})
	return bad
}

func TestOnlySetupIsExempt(t *testing.T) {
	if exemptSetupDir != "internal/setup" {
		t.Fatalf("exemption must be exactly internal/setup, got %q", exemptSetupDir)
	}
	files := repoGoFiles(t, false)
	if _, ok := files["internal/setup/plan.go"]; !ok {
		t.Fatal("expected internal/setup to exist")
	}
}

func TestNoCloudFormationWritesOutsideSetup(t *testing.T) {
	n := 0
	for name, src := range repoGoFiles(t, false) {
		if strings.HasPrefix(name, exemptSetupDir+"/") {
			continue
		}
		n++
		if bad := writeRefs(src); len(bad) > 0 {
			t.Errorf("%s references CloudFormation write operation(s) %v; only internal/setup may", name, bad)
		}
	}
	if n < 20 {
		t.Fatalf("vacuous: only %d files checked", n)
	}
}

func TestWriteRefsDetector(t *testing.T) {
	for _, src := range []string{
		"package x\nfunc f(c interface{ CreateStackSet() }) { c.CreateStackSet() }",
		"package x\nvar _ = cloudformation.DeleteStackInstancesInput{}",
		"package x\ntype a interface{ UpdateStack() }",
	} {
		if len(writeRefs(src)) == 0 {
			t.Errorf("not detected: %s", src)
		}
	}
	if len(writeRefs("package x\nvar _ = cloudformation.DescribeStacksInput{}")) != 0 {
		t.Error("false positive")
	}
}

// Only cmd/asearch/setup_cmd.go (the `setup` subcommand) may import the
// write-capable package; search modules, tui, scan, fanout, report and main
// cannot reach it. They may use the AWS-free internal/setupapi contract.
func TestSetupWritePathReachable(t *testing.T) {
	const imp = `"github.com/sgcooper78/asearch/internal/setup"`
	allowed := map[string]bool{"cmd/asearch/setup_cmd.go": true, "cmd/asearch/setup_cmd_test.go": true}
	for name, src := range repoGoFiles(t, true) {
		if strings.HasPrefix(name, exemptSetupDir+"/") || strings.HasPrefix(name, "internal/readonly/") || allowed[name] {
			continue
		}
		if strings.Contains(src, imp) {
			t.Errorf("%s imports internal/setup; only cmd/asearch/setup_cmd.go may", name)
		}
	}
}
