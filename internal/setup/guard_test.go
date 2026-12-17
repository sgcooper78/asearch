package setup

// This is the guard for the ONLY package allowed to write to AWS. It is
// narrower than internal/readonly: only a handful of CloudFormation write
// operations are permitted, Organizations is read-only (so
// EnableAWSServiceAccess is refused: the tool prints that command instead), and
// no other AWS service package may be imported.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const sdkPrefix = "github.com/aws/aws-sdk-go-v2/service/"

var cfnWriteAllow = map[string]bool{
	"CreateStackSet": true, "UpdateStackSet": true, "CreateStackInstances": true,
	"DeleteStackInstances": true, "DeleteStackSet": true, "CreateStack": true,
	"UpdateStack": true, "DeleteStack": true, "ValidateTemplate": true,
}

func hasReadPrefix(op string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(op, p) {
			return true
		}
	}
	return false
}

func cfnOK(op string) bool { return cfnWriteAllow[op] || hasReadPrefix(op, "List", "Describe", "Get") }
func orgOK(op string) bool { return hasReadPrefix(op, "List", "Describe") }

// opAllowed decides by service; svc "" (unknown, e.g. a call on a client
// variable) accepts an operation allowed in either permitted service.
func opAllowed(svc, op string) bool {
	switch svc {
	case "cloudformation":
		return cfnOK(op)
	case "organizations":
		return orgOK(op)
	}
	return cfnOK(op) || orgOK(op)
}

var allowedPkgs = map[string]bool{
	"cloudformation": true, "cloudformation/types": true,
	"organizations": true, "organizations/types": true,
}

type gfile struct {
	name string
	ast  *ast.File
}

// aliases maps local import name -> service ("cloudformation"); /types packages
// map to "" and are only checked for the import allow-list.
func aliases(f *ast.File) (svc map[string]string, errs []string) {
	svc = map[string]string{}
	for _, im := range f.Imports {
		p := strings.Trim(im.Path.Value, `"`)
		if !strings.HasPrefix(p, sdkPrefix) {
			continue
		}
		rest := strings.TrimPrefix(p, sdkPrefix)
		if !allowedPkgs[rest] {
			errs = append(errs, fmt.Sprintf("import of %s is not allowed in internal/setup (only cloudformation and organizations)", p))
			continue
		}
		if strings.HasSuffix(rest, "/types") {
			continue
		}
		name := filepath.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		svc[name] = rest
	}
	return
}

func opName(n string) (string, bool) {
	for _, suf := range []string{"Input", "Output"} {
		if strings.HasSuffix(n, suf) && len(n) > len(suf) {
			return strings.TrimSuffix(n, suf), true
		}
	}
	if strings.HasSuffix(n, "Paginator") && len(n) > len("Paginator") {
		return strings.TrimPrefix(strings.TrimSuffix(n, "Paginator"), "New"), true
	}
	return "", false
}

func sdkSel(e ast.Expr, al map[string]string) (*ast.SelectorExpr, string, bool) {
	se, ok := e.(*ast.SelectorExpr)
	if !ok {
		return nil, "", false
	}
	id, ok := se.X.(*ast.Ident)
	if !ok {
		return nil, "", false
	}
	svc, ok := al[id.Name]
	return se, svc, ok
}

// inputService finds the service of the first *alias.XInput inside e.
func inputService(e ast.Expr, al map[string]string) (string, bool) {
	var svc string
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if x, ok := n.(ast.Expr); ok && !found {
			if se, s, ok := sdkSel(x, al); ok && strings.HasSuffix(se.Sel.Name, "Input") {
				svc, found = s, true
			}
		}
		return !found
	})
	return svc, found
}

func checkGuard(files map[string]string) []string {
	fset := token.NewFileSet()
	var errs []string
	var parsed []gfile
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f, err := parser.ParseFile(fset, n, files[n], 0)
		if err != nil {
			errs = append(errs, n+": parse error: "+err.Error())
			continue
		}
		parsed = append(parsed, gfile{n, f})
	}
	// Interfaces declaring SDK-style methods (any file of the package).
	ifaces := map[string]bool{}
	for _, f := range parsed {
		al, _ := aliases(f.ast)
		ast.Inspect(f.ast, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			it, ok := ts.Type.(*ast.InterfaceType)
			if !ok {
				return true
			}
			for _, m := range it.Methods.List {
				if ft, ok := m.Type.(*ast.FuncType); ok && ft.Params != nil {
					for _, p := range ft.Params.List {
						if _, ok := inputService(p.Type, al); ok {
							ifaces[ts.Name.Name] = true
						}
					}
				}
			}
			return true
		})
	}
	for _, f := range parsed {
		al, ierrs := aliases(f.ast)
		for _, e := range ierrs {
			errs = append(errs, f.name+": "+e)
		}
		add := func(pos token.Pos, format string, a ...any) {
			errs = append(errs, fmt.Sprintf("%s:%d: %s", f.name, fset.Position(pos).Line, fmt.Sprintf(format, a...)))
		}
		isClientType := func(e ast.Expr) bool {
			for {
				s, ok := e.(*ast.StarExpr)
				if !ok {
					break
				}
				e = s.X
			}
			switch t := e.(type) {
			case *ast.SelectorExpr:
				if se, _, ok := sdkSel(t, al); ok {
					return se.Sel.Name == "Client" || strings.HasSuffix(se.Sel.Name, "API")
				}
			case *ast.Ident:
				return ifaces[t.Name]
			}
			return false
		}
		clients := map[string]bool{}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Field:
				if isClientType(x.Type) {
					for _, nm := range x.Names {
						clients[nm.Name] = true
					}
				}
			case *ast.ValueSpec:
				if x.Type != nil && isClientType(x.Type) {
					for _, nm := range x.Names {
						clients[nm.Name] = true
					}
				}
			case *ast.AssignStmt:
				for i, r := range x.Rhs {
					call, ok := r.(*ast.CallExpr)
					if !ok || i >= len(x.Lhs) {
						continue
					}
					if se, _, ok := sdkSel(call.Fun, al); ok && (se.Sel.Name == "NewFromConfig" || se.Sel.Name == "New") {
						switch l := x.Lhs[i].(type) {
						case *ast.Ident:
							clients[l.Name] = true
						case *ast.SelectorExpr:
							clients[l.Sel.Name] = true
						}
					}
				}
			}
			return true
		})
		ast.Inspect(f.ast, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if se, svc, ok := sdkSel(x, al); ok {
					if op, ok := opName(se.Sel.Name); ok && !opAllowed(svc, op) {
						add(x.Pos(), "operation %q not allowed for %s", op, svc)
					}
				}
			case *ast.InterfaceType:
				for _, m := range x.Methods.List {
					ft, ok := m.Type.(*ast.FuncType)
					if !ok || len(m.Names) == 0 || ft.Params == nil {
						continue
					}
					for _, p := range ft.Params.List {
						if svc, ok := inputService(p.Type, al); ok && !opAllowed(svc, m.Names[0].Name) {
							add(m.Pos(), "interface declares disallowed method %q for %s", m.Names[0].Name, svc)
						}
					}
				}
			case *ast.CallExpr:
				se, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || !se.Sel.IsExported() {
					return true
				}
				var recv string
				switch r := se.X.(type) {
				case *ast.Ident:
					recv = r.Name
				case *ast.SelectorExpr:
					recv = r.Sel.Name
				}
				if recv != "" && clients[recv] && !opAllowed("", se.Sel.Name) {
					add(x.Pos(), "call to disallowed method %q on SDK client %q", se.Sel.Name, recv)
				}
			}
			return true
		})
	}
	return errs
}

func TestSetupOnlyAllowedAWSCalls(t *testing.T) {
	files := map[string]string{}
	nSDK := 0
	for _, dir := range []string{"."} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			n := e.Name()
			if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				t.Fatal(err)
			}
			files[n] = string(b)
			if strings.Contains(string(b), sdkPrefix) {
				nSDK++
			}
		}
	}
	if nSDK == 0 {
		t.Fatal("guard is vacuous: no file imports the SDK")
	}
	for _, e := range checkGuard(files) {
		t.Error(e)
	}
}

const gHdr = `package x
import (
	"context"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
)
var _ = context.Background
`

func TestGuardAcceptsAllowed(t *testing.T) {
	src := gHdr + `
type api interface {
	CreateStackSet(ctx context.Context, in *cloudformation.CreateStackSetInput, o ...func(*cloudformation.Options)) (*cloudformation.CreateStackSetOutput, error)
	CreateStackInstances(ctx context.Context, in *cloudformation.CreateStackInstancesInput, o ...func(*cloudformation.Options)) (*cloudformation.CreateStackInstancesOutput, error)
	DeleteStackInstances(ctx context.Context, in *cloudformation.DeleteStackInstancesInput, o ...func(*cloudformation.Options)) (*cloudformation.DeleteStackInstancesOutput, error)
	ValidateTemplate(ctx context.Context, in *cloudformation.ValidateTemplateInput, o ...func(*cloudformation.Options)) (*cloudformation.ValidateTemplateOutput, error)
	DescribeStackSet(ctx context.Context, in *cloudformation.DescribeStackSetInput, o ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOutput, error)
}
type org interface {
	ListAccounts(ctx context.Context, in *organizations.ListAccountsInput, o ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error)
}
func f(ctx context.Context, c api, o org) { c.CreateStackSet(ctx, nil); c.DeleteStackInstances(ctx, nil); o.ListAccounts(ctx, nil) }
`
	if errs := checkGuard(map[string]string{"ok.go": src}); len(errs) != 0 {
		t.Fatalf("false positives: %v", errs)
	}
}

func TestGuardFlagsViolations(t *testing.T) {
	bad := map[string]string{
		"organizations enable access (iface)": gHdr + `type o interface {
	EnableAWSServiceAccess(ctx context.Context, in *organizations.EnableAWSServiceAccessInput, o ...func(*organizations.Options)) (*organizations.EnableAWSServiceAccessOutput, error)
}`,
		"organizations enable access (type)": gHdr + `var _ *organizations.EnableAWSServiceAccessInput`,
		"organizations create account":       gHdr + `var _ *organizations.CreateAccountInput`,
		"organizations call on client":       gHdr + `func f(ctx context.Context, c *organizations.Client) { c.EnableAWSServiceAccess(ctx, nil) }`,
		"cfn stop operation":                 gHdr + `var _ *cloudformation.StopStackSetOperationInput`,
		"cfn import stacks":                  gHdr + `var _ *cloudformation.ImportStacksToStackSetInput`,
		"cfn set stack policy":               gHdr + `func f(ctx context.Context, c *cloudformation.Client) { c.SetStackPolicy(ctx, nil) }`,
		"cfn detect drift":                   gHdr + `var _ = cloudformation.NewDetectStackSetDriftPaginator`,
		"cfn execute change set": gHdr + `type a interface {
	ExecuteChangeSet(ctx context.Context, in *cloudformation.ExecuteChangeSetInput, o ...func(*cloudformation.Options)) (*cloudformation.ExecuteChangeSetOutput, error)
}`,
		"call via local iface": gHdr + `type a interface {
	DescribeStacks(ctx context.Context, in *cloudformation.DescribeStacksInput, o ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error)
}
func f(ctx context.Context, c a) { c.TerminateStack(ctx, nil) }`,
		"constructed client": gHdr + `func f(ctx context.Context) { c := cloudformation.NewFromConfig(nil); c.CancelUpdateStack(ctx, nil) }`,
		"iam import":         "package x\nimport \"github.com/aws/aws-sdk-go-v2/service/iam\"\nvar _ *iam.Client",
		"ec2 import":         "package x\nimport _ \"github.com/aws/aws-sdk-go-v2/service/ec2\"",
		"s3 import":          "package x\nimport \"github.com/aws/aws-sdk-go-v2/service/s3\"\nvar _ s3.Options",
		"lambda import":      "package x\nimport _ \"github.com/aws/aws-sdk-go-v2/service/lambda\"",
		"sts import":         "package x\nimport _ \"github.com/aws/aws-sdk-go-v2/service/sts\"",
	}
	for name, src := range bad {
		if len(checkGuard(map[string]string{"bad.go": src})) == 0 {
			t.Errorf("%s: not flagged", name)
		}
	}
}

func TestAllowedWriteSetIsExact(t *testing.T) {
	want := "CreateStack CreateStackInstances CreateStackSet DeleteStack DeleteStackInstances DeleteStackSet UpdateStack UpdateStackSet ValidateTemplate"
	var got []string
	for k := range cfnWriteAllow {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, " ") != want {
		t.Fatalf("write allow-list changed: %v", got)
	}
	if orgOK("EnableAWSServiceAccess") || orgOK("CreateAccount") || !orgOK("ListRoots") {
		t.Fatal("organizations must be read-only")
	}
}
