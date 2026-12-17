package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
)

type listSrc []awsx.Account

func (l listSrc) Accounts(context.Context) ([]awsx.Account, error) { return l, nil }

type scopeApp struct {
	m     tea.Model
	calls []settings.Settings
}

func newScopeApp(t *testing.T, sess Session, accts []awsx.Account, mods ...module.Module) *scopeApp {
	t.Helper()
	st, err := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	a := &scopeApp{}
	build := func(_ context.Context, s settings.Settings) (Session, error) {
		a.calls = append(a.calls, s)
		out := sess
		out.Source = listSrc(accts)
		return out, nil
	}
	m := New(awsx.Env{}, nil, WithModules(mods), WithStore(st), WithBuild(build, func() []string { return nil }))
	m, _ = m.Update(tea.WindowSizeMsg{Width: 200, Height: 44})
	a.m = drive(t, m, m.Init()())
	return a
}

func (a *scopeApp) model() *Model { return a.m.(*Model) }

func TestSourceFourValues(t *testing.T) {
	seen := map[string]bool{}
	cur := "auto"
	for i := 0; i < 4; i++ {
		seen[cur] = true
		cur = cycleSource(cur, 1)
	}
	if len(seen) != 4 || cur != "auto" || cycleSource("auto", -1) != "profiles" {
		t.Fatalf("cycle: %v %s", seen, cur)
	}
	for _, s := range sourceChoices {
		if !strings.HasPrefix(sourceExplain(s), s+":") {
			t.Errorf("explain %s: %q", s, sourceExplain(s))
		}
	}
	a := newScopeApp(t, Session{}, nil, &fnMod{id: "x"})
	m := a.model()
	m.open(vSettings)
	m.set.cursor = fSource
	m.set.draft.Source = "auto"
	a.m = drive(t, a.m, key("right"))
	if m.set.draft.Source != "org" {
		t.Fatalf("right: %q", m.set.draft.Source)
	}
	a.m = drive(t, a.m, key("left"), key("left"))
	if m.set.draft.Source != "profiles" {
		t.Fatalf("left wrap: %q", m.set.draft.Source)
	}
	m.set.draft.Source = "account"
	v := a.m.View()
	if !strings.Contains(v, "account: only the account you are signed in to") {
		t.Fatalf("no explanation:\n%s", v)
	}
}

func TestSourceCommands(t *testing.T) {
	a := newScopeApp(t, Session{}, nil, &fnMod{id: "x"})
	for cmd, want := range map[string]string{"account": "account", "org": "org", "source auto": "auto", "source profiles": "profiles", "source account": "account"} {
		a.m = cmdline(t, a.m, cmd)
		if got := a.calls[len(a.calls)-1].Source; got != want {
			t.Fatalf(":%s -> %q", cmd, got)
		}
	}
	n := len(a.calls)
	a.m = cmdline(t, a.m, "source bogus")
	if len(a.calls) != n || !strings.Contains(a.m.View(), "source must be auto, org, account or profiles") {
		t.Fatal("bogus source accepted")
	}
	// :acc still means :accounts
	a.m = cmdline(t, a.m, "acc")
	if a.model().top() != vAccounts {
		t.Fatalf("top=%v", a.model().top())
	}
	a.m = drive(t, a.m, key("esc"))
	a.m = drive(t, a.m, key(":"))
	a.m = typeStr(t, a.m, "sou")
	a.m = drive(t, a.m, key("tab"))
	if got := a.model().pbuf; got != "source " {
		t.Fatalf("completion %q", got)
	}
}

func TestHeaderScope(t *testing.T) {
	two := []awsx.Account{{ID: "111", Name: "a"}, {ID: "222", Name: "b"}}
	a := newScopeApp(t, Session{Mode: "management account 1111…: 70 accounts"}, two, &fnMod{id: "x"})
	if v := a.m.View(); !strings.Contains(v, "Scope") || !strings.Contains(v, "management account 1111") {
		t.Fatalf("scope missing:\n%s", v)
	}
	b := newScopeApp(t, Session{}, two, &fnMod{id: "x"})
	if v := b.m.View(); !strings.Contains(v, "Source") || strings.Contains(v, "Scope") {
		t.Fatalf("fallback source missing:\n%s", v)
	}
}

func TestSingleAccountFlow(t *testing.T) {
	t.Chdir(t.TempDir())
	one := []awsx.Account{{ID: "222", Name: "prod"}}
	ran := 0
	mod := &fnMod{id: "x", cols: []string{"c"}, run: func(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
		ran++
		if len(env.Accounts) != 1 {
			t.Errorf("accounts: %v", env.Accounts)
		}
		ch := make(chan module.Row)
		close(ch)
		return ch, nil
	}}
	a := newScopeApp(t, Session{Mode: "single account 2222… (prod)", SingleAccount: true}, one, mod)
	m := a.model()
	if m.countSelected() != 1 {
		t.Fatalf("not preselected: %d", m.countSelected())
	}
	v := a.m.View()
	if !strings.Contains(v, "Step 1 of 2: pick a search, then type your query") || strings.Contains(v, "Step 1 of 3") {
		t.Fatalf("guide:\n%s", v)
	}
	a.m = drive(t, a.m, key("enter"))
	if ran != 1 || m.top() != vResults {
		t.Fatalf("ran=%d top=%v", ran, m.top())
	}
	// ctrl+a still opens the picker
	a.m = drive(t, a.m, key("esc"), key("ctrl+a"))
	if m.top() != vAccounts {
		t.Fatalf("top=%v", m.top())
	}
}

func TestSingleAccountNeverBlocksEvenWithoutAccounts(t *testing.T) {
	ran := 0
	mod := &fnMod{id: "x", run: func(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
		ran++
		return nil, nil
	}}
	a := newScopeApp(t, Session{SingleAccount: true}, nil, mod)
	a.m = drive(t, a.m, key("enter"))
	if ran != 1 || a.model().top() != vResults {
		t.Fatalf("blocked: ran=%d top=%v toast=%q", ran, a.model().top(), a.model().status)
	}
}

func TestOneAccountPreselectedManyKeepThreeSteps(t *testing.T) {
	one := newScopeApp(t, Session{}, []awsx.Account{{ID: "1", Name: "solo"}}, &fnMod{id: "x"})
	if one.model().countSelected() != 1 || !strings.Contains(one.m.View(), "Step 1 of 2") {
		t.Fatalf("one account: sel=%d", one.model().countSelected())
	}
	many := newScopeApp(t, Session{}, []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}}, &fnMod{id: "x"})
	if many.model().countSelected() != 0 || !strings.Contains(many.m.View(), "Step 1 of 3") {
		t.Fatalf("many accounts: sel=%d", many.model().countSelected())
	}
	// management scope still blocks until accounts are chosen
	many.m = drive(t, many.m, key("enter"))
	if many.model().top() != vAccounts {
		t.Fatalf("top=%v", many.model().top())
	}
}

func TestRunErrorShownProminently(t *testing.T) {
	mod := &fnMod{id: "orgonly", run: func(context.Context, awsx.Env, map[string]string) (<-chan module.Row, error) {
		return nil, errors.New("AWSOrganizationsNotInUseException: your account is not in an organization")
	}}
	a := newScopeApp(t, Session{SingleAccount: true}, []awsx.Account{{ID: "2", Name: "p"}}, mod)
	a.m = drive(t, a.m, key("enter"))
	v := a.m.View()
	if !strings.Contains(v, "The search could not run") {
		t.Fatalf("run error not in results panel:\n%s", v)
	}
}

func TestEmptyStatesExplainScopes(t *testing.T) {
	a := newScopeApp(t, Session{}, nil)
	v := a.m.View()
	for _, w := range []string{"Management account", ":account", ":org", "ctrl+s"} {
		if !strings.Contains(v, w) {
			t.Errorf("home empty state missing %q:\n%s", w, v)
		}
	}
	a.m = drive(t, a.m, key("ctrl+a"))
	if v := a.m.View(); !strings.Contains(v, "Single account") {
		t.Fatalf("accounts empty state:\n%s", v)
	}
}

type catMod struct{ id, cat string }

func (c catMod) ID() string           { return c.id }
func (c catMod) Category() string     { return c.cat }
func (c catMod) Name() string         { return c.id }
func (catMod) Description() string    { return "desc" }
func (catMod) Params() []module.Param { return nil }
func (catMod) Columns() []string      { return []string{"c"} }
func (catMod) Run(context.Context, awsx.Env, map[string]string) (<-chan module.Row, error) {
	return nil, nil
}

func manyMods() []module.Module {
	var mods []module.Module
	for i := 0; i < 60; i++ {
		mods = append(mods, catMod{id: fmt.Sprintf("mod%02d", i), cat: fmt.Sprintf("cat%d", i/15)})
	}
	return mods
}

func TestHomeScrollsWithCursor60Modules(t *testing.T) {
	a := newScopeApp(t, Session{}, []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}}, manyMods()...)
	a.m, _ = a.m.Update(tea.WindowSizeMsg{Width: 140, Height: 30})
	for i := 0; i < 60; i++ {
		if v := a.m.View(); !strings.Contains(v, fmt.Sprintf("mod%02d", i)) {
			t.Fatalf("cursor row %d not visible:\n%s", i, v)
		}
		a.m = drive(t, a.m, key("down"))
	}
	for i := 59; i >= 0; i-- {
		if v := a.m.View(); !strings.Contains(v, fmt.Sprintf("mod%02d", i)) {
			t.Fatalf("cursor row %d not visible going up", i)
		}
		a.m = drive(t, a.m, key("up"))
	}
	if n := len(strings.Split(a.m.View(), "\n")); n != 30 {
		t.Fatalf("view height %d", n)
	}
}

func TestHomeCategoryJumpAndFilter(t *testing.T) {
	a := newScopeApp(t, Session{}, []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}}, manyMods()...)
	m := a.model()
	cur := func() int { return m.tabs[tabHome].cursor }
	a.m = drive(t, a.m, key("]"))
	if cur() != 15 || m.tabs[tabHome].filter != "" {
		t.Fatalf("] -> %d filter=%q", cur(), m.tabs[tabHome].filter)
	}
	a.m = drive(t, a.m, key("down"), key("down"), key("["))
	if cur() != 15 {
		t.Fatalf("[ mid-group -> %d", cur())
	}
	a.m = drive(t, a.m, key("["))
	if cur() != 0 {
		t.Fatalf("[ -> %d", cur())
	}
	for i := 0; i < 10; i++ {
		a.m = drive(t, a.m, key("]"))
	}
	if cur() != 45 {
		t.Fatalf("] at last group -> %d", cur())
	}
	// typing a category name filters by category
	a.m = typeStr(t, a.m, "cat2")
	v := m.tv()
	if len(v.vis) != 15 {
		t.Fatalf("category filter: %d rows", len(v.vis))
	}
}
