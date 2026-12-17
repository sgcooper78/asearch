package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
)

type fakeMod struct{}

func (fakeMod) ID() string          { return "fake" }
func (fakeMod) Category() string    { return "T" }
func (fakeMod) Name() string        { return "Fake" }
func (fakeMod) Description() string { return "" }
func (fakeMod) Params() []module.Param {
	return []module.Param{{Key: "query"}, {Key: "deep"}}
}
func (fakeMod) Columns() []string { return nil }
func (fakeMod) Run(context.Context, awsx.Env, map[string]string) (<-chan module.Row, error) {
	return nil, nil
}

func TestParseGlobalBeforeReport(t *testing.T) {
	ov, save, rest, err := parseGlobal([]string{"--profile", "x", "--role", "r", "report", "-module", "m"}, io.Discard)
	if err != nil || ov.profile != "x" || ov.role != "r" || save || !reflect.DeepEqual(rest, []string{"report", "-module", "m"}) {
		t.Fatalf("%+v %v %v %v", ov, save, rest, err)
	}
	if _, _, _, err := parseGlobal([]string{"--source", "bogus"}, io.Discard); err == nil {
		t.Fatal("want source error")
	}
	_, save, _, _ = parseGlobal([]string{"--save", "--profile", "p"}, io.Discard)
	if !save {
		t.Fatal("--save not parsed")
	}
}

func TestOverridesNotPersisted(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	st, err := openStore(overrides{profile: "tmp", source: "profiles"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if g := st.Get(); g.Profile != "tmp" || g.Source != "profiles" {
		t.Fatalf("not effective in memory: %+v", g)
	}
	p, _ := settings.DefaultPath()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("overrides were written to disk without --save")
	}
	if _, err := openStore(overrides{profile: "kept"}, true); err != nil {
		t.Fatal(err)
	}
	st2, _ := settings.Open("")
	if st2.Get().Profile != "kept" {
		t.Fatal("--save did not persist")
	}
}

func TestValidateParams(t *testing.T) {
	if err := validateParams(fakeMod{}, map[string]string{"query": "x"}); err != nil {
		t.Fatal(err)
	}
	err := validateParams(fakeMod{}, map[string]string{"qeury": "x"})
	if err == nil || !strings.Contains(err.Error(), "qeury") || !strings.Contains(err.Error(), "query") {
		t.Fatal(err)
	}
}

func TestSelectAccounts(t *testing.T) {
	all := []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b", Profile: "pb"}}
	sel, un := selectAccounts(all, "1, pb ,nope")
	if len(sel) != 2 || !reflect.DeepEqual(un, []string{"nope"}) {
		t.Fatalf("%v %v", sel, un)
	}
	if sel, un := selectAccounts(all, "all"); len(sel) != 2 || un != nil {
		t.Fatal(sel, un)
	}
}

func TestPrepareOutDir(t *testing.T) {
	d := filepath.Join(t.TempDir(), "a", "b")
	if err := prepareOutDir(d); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(d); err != nil || !st.IsDir() {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	if err := prepareOutDir(filepath.Join(f, "sub")); err == nil {
		t.Fatal("want error")
	}
}

func TestIdentityFailure(t *testing.T) {
	m := identityFailure(errors.New("expired"), "dev")
	if !strings.Contains(m, "aws sso login --profile dev") || !strings.Contains(m, "credentials expired or missing") {
		t.Fatal(m)
	}
	if m := identityFailure(context.DeadlineExceeded, ""); !strings.Contains(m, "aws sso login") || strings.Contains(m, "--profile") {
		t.Fatal(m)
	}
}

func TestShorthandFlags(t *testing.T) {
	ov, _, _, err := parseGlobal([]string{"--account"}, io.Discard)
	if err != nil || ov.source != "account" {
		t.Fatal(ov, err)
	}
	ov, _, _, err = parseGlobal([]string{"--org", "report"}, io.Discard)
	if err != nil || ov.source != "org" {
		t.Fatal(ov, err)
	}
	ov, _, _, err = parseGlobal([]string{"--source", "auto"}, io.Discard)
	if err != nil || ov.source != "auto" {
		t.Fatal(ov, err)
	}
	for _, a := range [][]string{{"--account", "--org"}, {"--account", "--source", "org"}} {
		if _, _, _, err := parseGlobal(a, io.Discard); err == nil {
			t.Fatalf("%v: want error", a)
		}
	}
}

func TestResolveScope(t *testing.T) {
	mgmt := awsx.Scope{Kind: awsx.ScopeManagement, CanListAccounts: true}
	member := awsx.Scope{Kind: awsx.ScopeMember}
	solo := awsx.Scope{Kind: awsx.ScopeStandalone}
	for _, tc := range []struct {
		src     string
		sc      awsx.Scope
		org     bool
		wantErr bool
	}{
		{"auto", mgmt, true, false},
		{"auto", awsx.Scope{Kind: awsx.ScopeDelegatedAdmin, CanListAccounts: true}, true, false},
		{"auto", member, false, false},
		{"auto", solo, false, false},
		{"org", mgmt, true, false},
		{"org", member, false, true},
		{"org", solo, false, true},
		{"account", mgmt, false, false},
		{"account", solo, false, false},
	} {
		got, err := resolveScope(tc.src, tc.sc)
		if got != tc.org || (err != nil) != tc.wantErr {
			t.Fatalf("%s/%s: %v %v", tc.src, tc.sc.Kind, got, err)
		}
		if err != nil && !strings.Contains(err.Error(), "--account") {
			t.Fatal(err)
		}
	}
}

func TestModeStrings(t *testing.T) {
	cases := []struct{ got, want string }{
		{orgMode(awsx.Scope{Kind: awsx.ScopeManagement, CallerAccountID: "111", OrgID: "o-abc"}), "management account 111 (org o-abc)"},
		{orgMode(awsx.Scope{Kind: awsx.ScopeDelegatedAdmin, CallerAccountID: "111", OrgID: "o-abc"}), "delegated admin 111 in org o-abc"},
		{singleMode(awsx.Scope{Kind: awsx.ScopeStandalone, CallerAccountID: "111"}, "foo"), "single account 111 (alias foo; not in an AWS Organization)"},
		{singleMode(awsx.Scope{Kind: awsx.ScopeMember, CallerAccountID: "111", Reason: "AccessDenied"}, ""), "single account 111 (no AWS Organizations access: AccessDenied)"},
		{singleMode(awsx.Scope{Kind: awsx.ScopeManagement, CallerAccountID: "111"}, "foo"), "single account 111 (alias foo)"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q want %q", c.got, c.want)
		}
	}
}
