// Package readonly holds a repo-wide guard: this tool must only READ AWS.
// The test parses every non-test Go file with go/ast and fails the build if
// code references an AWS SDK operation that isn't List/Describe/Get, a
// sensitive Get* read, or an action hook.
package readonly

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const sdkServicePrefix = "github.com/aws/aws-sdk-go-v2/service/"

// Reads that return secrets/credentials or otherwise must never be issued.
var sensitiveExact = map[string]bool{
	"GetSecretValue": true, "GetPasswordData": true, "GetObject": true,
	"GetSessionToken": true, "GetFederationToken": true, "GetRoleCredentials": true,
	"GetAuthorizationToken": true, "GetSigninToken": true, "GetLoginPassword": true,
}
var sensitivePrefix = []string{"GetParameter", "GetCredentials"}

// action hooks must not return.
// (`.Do(` alone is NOT banned: sync.Once.Do is ordinary Go. The removed hook was an
// Actioner interface whose method was Do(ctx, env, row, id), so we ban the type
// names and any declaration of that hook method signature instead.
var banned = regexp.MustCompile(`\b(Actioner|Destructive)\b|\bDo\(ctx context\.Context, env awsx\.Env`)

// Exact operations that are pure reads but do not start with List/Describe/Get.
// Keep this list tiny and exact; never allow a whole prefix such as Batch*
// (BatchWriteItem, BatchDeleteBuilds would pass).
var extraReadOnly = map[string]bool{
	"BatchGetProjects": true, // codebuild: details for up to 100 project names
}

func readOnly(op string) bool {
	if extraReadOnly[op] {
		return true
	}
	if !(strings.HasPrefix(op, "List") || strings.HasPrefix(op, "Describe") || strings.HasPrefix(op, "Get")) {
		return false
	}
	if sensitiveExact[op] {
		return false
	}
	for _, p := range sensitivePrefix {
		if strings.HasPrefix(op, p) {
			return false
		}
	}
	return true
}

// opFromName extracts the operation from SDK identifiers such as
// XInput, XOutput, NewXPaginator, XPaginator. ok=false if it is none of those.
func opFromName(name string) (string, bool) {
	switch {
	case strings.HasSuffix(name, "Input") && len(name) > len("Input"):
		return strings.TrimSuffix(name, "Input"), true
	case strings.HasSuffix(name, "Output") && len(name) > len("Output"):
		return strings.TrimSuffix(name, "Output"), true
	case strings.HasSuffix(name, "Paginator") && len(name) > len("Paginator"):
		n := strings.TrimSuffix(name, "Paginator")
		n = strings.TrimPrefix(n, "New")
		return n, n != ""
	}
	return "", false
}

type srcFile struct {
	name string
	src  string
	ast  *ast.File
}

// sdkAliases returns the local names of imported AWS SDK service packages.
func sdkAliases(f *ast.File) map[string]bool {
	out := map[string]bool{}
	for _, im := range f.Imports {
		p := strings.Trim(im.Path.Value, `"`)
		if !strings.HasPrefix(p, sdkServicePrefix) {
			continue
		}
		name := filepath.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		out[name] = true
	}
	return out
}

func isSDKSel(e ast.Expr, aliases map[string]bool) (*ast.SelectorExpr, bool) {
	se, ok := e.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	id, ok := se.X.(*ast.Ident)
	if !ok || !aliases[id.Name] {
		return nil, false
	}
	return se, true
}

// refsSDKInput reports whether the expression mentions alias.XInput.
func refsSDKInput(e ast.Expr, aliases map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if se, ok := isSDKSel(asExpr(n), aliases); ok && strings.HasSuffix(se.Sel.Name, "Input") {
			found = true
		}
		return !found
	})
	return found
}

func asExpr(n ast.Node) ast.Expr {
	e, _ := n.(ast.Expr)
	return e
}

// sdkInterfaces finds interfaces (in any file of the package) that declare
// SDK-style methods, i.e. a parameter of type *sdk.XInput.
func sdkInterfaces(files []*srcFile) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		al := sdkAliases(f.ast)
		if len(al) == 0 {
			continue
		}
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
						if refsSDKInput(p.Type, al) {
							out[ts.Name.Name] = true
						}
					}
				}
			}
			return true
		})
	}
	return out
}

func checkFile(f *srcFile, ifaces map[string]bool, fset *token.FileSet) []string {
	var errs []string
	add := func(pos token.Pos, format string, a ...any) {
		errs = append(errs, fmt.Sprintf("%s:%d: %s", f.name, fset.Position(pos).Line, fmt.Sprintf(format, a...)))
	}
	if banned.MatchString(f.src) {
		errs = append(errs, f.name+": action/destructive hook found; this tool is search-only")
	}
	al := sdkAliases(f.ast)

	// clientType: is this type expression an SDK client (concrete or interface)?
	var clientType func(e ast.Expr) bool
	clientType = func(e ast.Expr) bool {
		switch t := e.(type) {
		case *ast.StarExpr:
			return clientType(t.X)
		case *ast.SelectorExpr:
			if se, ok := isSDKSel(t, al); ok {
				return se.Sel.Name == "Client" || strings.HasSuffix(se.Sel.Name, "API")
			}
		case *ast.Ident:
			return ifaces[t.Name]
		}
		return false
	}
	clients := map[string]bool{}
	if len(al) > 0 || len(ifaces) > 0 {
		ast.Inspect(f.ast, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Field:
				if clientType(x.Type) {
					for _, nm := range x.Names {
						clients[nm.Name] = true
					}
				}
			case *ast.ValueSpec:
				if x.Type != nil && clientType(x.Type) {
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
					if se, ok := isSDKSel(call.Fun, al); ok && (se.Sel.Name == "NewFromConfig" || se.Sel.Name == "New") {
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
	}

	ast.Inspect(f.ast, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if se, ok := isSDKSel(x, al); ok {
				if op, ok := opFromName(se.Sel.Name); ok && !readOnly(op) {
					add(x.Pos(), "non-read-only AWS operation %q (%s.%s)", op, x.X.(*ast.Ident).Name, se.Sel.Name)
				}
			}
		case *ast.InterfaceType:
			for _, m := range x.Methods.List {
				ft, ok := m.Type.(*ast.FuncType)
				if !ok || len(m.Names) == 0 {
					continue
				}
				sdkish := false
				if ft.Params != nil {
					for _, p := range ft.Params.List {
						if refsSDKInput(p.Type, al) {
							sdkish = true
						}
					}
				}
				if sdkish && !readOnly(m.Names[0].Name) {
					add(m.Pos(), "interface declares non-read-only AWS method %q", m.Names[0].Name)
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
			if recv != "" && clients[recv] && !readOnly(se.Sel.Name) {
				add(x.Pos(), "call to non-read-only method %q on SDK client %q", se.Sel.Name, recv)
			}
		}
		return true
	})
	return errs
}

// checkSources analyses one package worth of files (name -> source).
func checkSources(files map[string]string) []string {
	fset := token.NewFileSet()
	var parsed []*srcFile
	var errs []string
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		af, err := parser.ParseFile(fset, n, files[n], 0)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: parse error: %v", n, err))
			continue
		}
		parsed = append(parsed, &srcFile{name: n, src: files[n], ast: af})
	}
	ifaces := sdkInterfaces(parsed)
	for _, f := range parsed {
		errs = append(errs, checkFile(f, ifaces, fset)...)
	}
	return errs
}

func TestOnlyReadOnlyAWSCalls(t *testing.T) {
	root := filepath.Join("..", "..")
	byDir := map[string]map[string]string{}
	nFiles, nSDK := 0, 0
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() && (info.Name() == "vendor" || info.Name() == ".git") {
			return filepath.SkipDir
		}
		// The ONLY exemption: the write-capable setup package, which has its own,
		// narrower guard (internal/setup/guard_test.go). See exempt_test.go.
		if info.IsDir() && filepath.Clean(p) == filepath.Join(root, exemptSetupDir) {
			return filepath.SkipDir
		}
		if info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		d := filepath.Dir(p)
		if byDir[d] == nil {
			byDir[d] = map[string]string{}
		}
		byDir[d][p] = string(b)
		nFiles++
		if strings.Contains(string(b), sdkServicePrefix) {
			nSDK++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if nFiles == 0 || nSDK == 0 {
		t.Fatalf("guard is vacuous: %d files, %d import the SDK", nFiles, nSDK)
	}
	for _, files := range byDir {
		for _, e := range checkSources(files) {
			t.Error(e)
		}
	}
}

// Non-vacuity: the guard sees real reads and accepts them.
func TestGuardAcceptsReads(t *testing.T) {
	src := `package x
import (
	"context"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)
type api interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, o ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	GetLoginProfile(ctx context.Context, in *iam.GetLoginProfileInput, o ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error)
}
func f(ctx context.Context, c api) {
	c.DescribeInstances(ctx, &ec2.DescribeInstancesInput{})
	_ = ec2.NewDescribeInstancesPaginator(nil, nil)
}
`
	if errs := checkSources(map[string]string{"ok.go": src}); len(errs) != 0 {
		t.Fatalf("false positives: %v", errs)
	}
	if !readOnly("ListUsers") || !readOnly("GetLoginProfile") || !readOnly("DescribeRegions") {
		t.Fatal("readOnly too strict")
	}
	if readOnly("TerminateInstances") || readOnly("DeleteBucket") || readOnly("UpdateAccessKey") {
		t.Fatal("readOnly too permissive")
	}
}

func TestGuardFlagsViolations(t *testing.T) {
	const hdr = "package x\nimport (\n\t\"context\"\n\t\"github.com/aws/aws-sdk-go-v2/service/iam\"\n\t\"github.com/aws/aws-sdk-go-v2/service/s3\"\n\t\"github.com/aws/aws-sdk-go-v2/service/ssm\"\n\t\"github.com/aws/aws-sdk-go-v2/service/secretsmanager\"\n\t\"github.com/aws/aws-sdk-go-v2/service/sts\"\n)\nvar _ = context.Background\n"
	cases := map[string]string{
		"direct call on client var": `func f(ctx context.Context, c *iam.Client) { c.DeleteUser(ctx, nil) }`,
		"call with reqCtx": `func f(reqCtx context.Context, c *iam.Client) {
	c.DeleteUser(reqCtx, &iam.DeleteUserInput{})
}`,
		"input type reference":  `var _ = &iam.CreateAccessKeyInput{}`,
		"output type reference": `var _ *iam.DeleteUserOutput`,
		"multi-line interface decl": `type api interface {
	DeleteUser(
		ctx context.Context,
		in *iam.DeleteUserInput,
		o ...func(*iam.Options),
	) (*iam.DeleteUserOutput, error)
}`,
		"paginator for mutating op": `var _ = s3.NewDeleteObjectsPaginator(nil, nil)`,
		"call via struct field": `type S struct{ client *iam.Client }
func (s *S) f(ctx context.Context) { s.client.UpdateAccessKey(ctx, nil) }`,
		"call via local iface": `type api interface {
	ListUsers(ctx context.Context, in *iam.ListUsersInput, o ...func(*iam.Options)) (*iam.ListUsersOutput, error)
}
func f(ctx context.Context, c api) { c.PutUserPolicy(ctx, nil) }`,
		"constructed client call": `func f(ctx context.Context) { c := iam.NewFromConfig(nil); c.CreateUser(ctx, nil) }`,
		"GetSecretValue":          `var _ *secretsmanager.GetSecretValueInput`,
		"GetParameter":            `var _ *ssm.GetParametersByPathInput`,
		"GetObject":               `var _ *s3.GetObjectInput`,
		"GetSessionToken":         `var _ *sts.GetSessionTokenInput`,
		"GetFederationToken":      `var _ *sts.GetFederationTokenOutput`,
		"GetCredentials prefix":   `var _ *sts.GetCredentialsForIdentityInput`,
		"GetPasswordData":         `var _ *iam.GetPasswordDataInput`,
		"action hook":             `type Actioner interface{ Do() }`,
	}
	for name, body := range cases {
		if errs := checkSources(map[string]string{"bad.go": hdr + body}); len(errs) == 0 {
			t.Errorf("%s: not flagged", name)
		}
	}
	// Interface declared in one file, called in another.
	errs := checkSources(map[string]string{
		"a.go": hdr + "type api interface {\n\tListUsers(ctx context.Context, in *iam.ListUsersInput, o ...func(*iam.Options)) (*iam.ListUsersOutput, error)\n}\n",
		"b.go": "package x\nimport \"context\"\nfunc g(ctx context.Context, c api) { c.DeleteUser(ctx, nil) }\n",
	})
	if len(errs) == 0 {
		t.Error("cross-file interface call not flagged")
	}
}

func TestExtraReadOnlyIsExactNotPrefix(t *testing.T) {
	if !readOnly("BatchGetProjects") {
		t.Fatal("BatchGetProjects should be allowed")
	}
	for _, op := range []string{"BatchDeleteBuilds", "BatchWriteItem", "BatchGetProjectsX", "BatchPutMetrics", "BatchGetItem"} {
		if readOnly(op) {
			t.Errorf("%s must stay blocked", op)
		}
	}
}
