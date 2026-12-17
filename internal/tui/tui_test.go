package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
)

type fakeSrc struct{}

func (fakeSrc) Accounts(context.Context) ([]awsx.Account, error) {
	return []awsx.Account{{ID: "111", Name: "alpha"}, {ID: "222", Name: "beta"}, {ID: "333", Name: "gamma"}}, nil
}

// fakeMod uses fanout.Run so the TUI receives real progress events.
type fakeMod struct {
	id     string
	req    bool
	def    string
	gotEn  awsx.Env
	gotP   map[string]string
	called int
}

func (f *fakeMod) ID() string        { return f.id }
func (*fakeMod) Category() string    { return "Cat" }
func (f *fakeMod) Name() string      { return strings.ToUpper(f.id[:1]) + f.id[1:] }
func (*fakeMod) Description() string { return "d" }
func (f *fakeMod) Columns() []string { return []string{"C1"} }
func (f *fakeMod) Params() []module.Param {
	return []module.Param{{Key: "q", Label: "Query", Required: f.req, Default: f.def}, {Key: "o", Label: "Other", Default: "dflt"}}
}
func (f *fakeMod) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	f.gotEn, f.gotP = env, p
	f.called++
	res := fanout.Run(ctx, env.Accounts, 2, func(_ context.Context, a awsx.Account) ([]string, error) {
		if a.ID == "222" {
			return nil, errors.New("operation error: AccessDenied: not authorized")
		}
		return []string{"v" + a.ID}, nil
	})
	out := make(chan module.Row)
	go func() {
		defer close(out)
		for r := range res {
			row := module.Row{Account: r.Account, Err: r.Err}
			if r.Err == nil {
				row.Cells = []string{r.Value}
				row.Detail = "Status: Active\ndetail for " + r.Account.ID
			}
			out <- row
		}
	}()
	return out, nil
}

// drive feeds msgs and executes returned commands synchronously (except Quit).
func drive(t *testing.T, m tea.Model, msgs ...tea.Msg) tea.Model {
	t.Helper()
	var pump func(cmd tea.Cmd)
	pump = func(cmd tea.Cmd) {
		if cmd == nil {
			return
		}
		out := cmd()
		switch o := out.(type) {
		case nil:
		case tea.QuitMsg:
		case tea.BatchMsg:
			for _, c := range o {
				pump(c)
			}
		default:
			var c tea.Cmd
			m, c = m.Update(o)
			pump(c)
		}
	}
	for _, msg := range msgs {
		var c tea.Cmd
		m, c = m.Update(msg)
		pump(c)
	}
	return m
}

func key(s string) tea.Msg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "backspace":
		return tea.KeyMsg{Type: tea.KeyBackspace}
	case "ctrl+a":
		return tea.KeyMsg{Type: tea.KeyCtrlA}
	case "ctrl+s":
		return tea.KeyMsg{Type: tea.KeyCtrlS}
	case "ctrl+r":
		return tea.KeyMsg{Type: tea.KeyCtrlR}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func typeStr(t *testing.T, m tea.Model, s string) tea.Model {
	t.Helper()
	for _, r := range s {
		m = drive(t, m, key(string(r)))
	}
	return m
}

func cmdline(t *testing.T, m tea.Model, line string) tea.Model {
	t.Helper()
	m = drive(t, m, key(":"))
	m = typeStr(t, m, line)
	return drive(t, m, key("enter"))
}

type fakeBuilt struct {
	calls   []settings.Settings
	fail    bool
	refresh int
}

func (f *fakeBuilt) build(_ context.Context, s settings.Settings) (Session, error) {
	f.calls = append(f.calls, s)
	if f.fail {
		return Session{}, errors.New("boom build")
	}
	return Session{Env: awsx.Env{Regions: s.Regions, Concurrency: s.Concurrency}, Source: fakeSrc{},
		Identity: "999 arn:test/" + s.Profile, Refresh: func() { f.refresh++ }}, nil
}

type app struct {
	m     tea.Model
	st    *settings.Store
	fake  *fakeMod
	other *fakeMod
	zeta  *fakeMod
}

func newApp(t *testing.T, fb *fakeBuilt, selectAll bool) *app {
	t.Helper()
	st, err := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	if selectAll {
		_ = st.Update(func(s *settings.Settings) { s.SelectedAccounts = []string{"111", "222", "333"} })
	}
	a := &app{st: st, fake: &fakeMod{id: "fake", req: true, def: "x"}, other: &fakeMod{id: "fakeb", req: true}, zeta: &fakeMod{id: "zeta", req: true}}
	m := New(awsx.Env{}, nil, WithModules([]module.Module{a.fake, a.other, a.zeta}), WithStore(st),
		WithBuild(fb.build, func() []string { return []string{"dev", "prod"} }))
	m, _ = m.Update(tea.WindowSizeMsg{Width: 200, Height: 44})
	a.m = drive(t, m, m.Init()())
	return a
}

func (a *app) model() *Model { return a.m.(*Model) }

func TestStartupWelcome(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, false)
	v := a.m.View()
	for _, w := range []string{"Profile", "OrganizationAccountAccessRole", "0/3 selected", "999 arn:test/", "Step 1 of 3", "Fake", "Home"} {
		if !strings.Contains(v, w) {
			t.Fatalf("missing %q in\n%s", w, v)
		}
	}
	if n := len(strings.Split(v, "\n")); n != 44 {
		t.Fatalf("view should fill the terminal: %d lines", n)
	}
}

func TestDirectRunBindsFirstParamAndShowsProgress(t *testing.T) {
	t.Chdir(t.TempDir())
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "fake foo")
	if a.fake.gotP["q"] != "foo" || a.fake.gotP["o"] != "dflt" || len(a.fake.gotEn.Accounts) != 3 {
		t.Fatalf("params: %v %v", a.fake.gotP, a.fake.gotEn.Accounts)
	}
	m := a.model()
	if len(m.rows) != 2 || len(m.errRows) != 1 || m.running {
		t.Fatalf("rows=%d errs=%d running=%v", len(m.rows), len(m.errRows), m.running)
	}
	st := m.st
	if st.total != 3 || st.done != 3 || st.found != 2 || st.errs != 1 || len(st.inflight) != 0 {
		t.Fatalf("progress counters from fanout events: %+v", st)
	}
	v := a.m.View()
	for _, w := range []string{"3/3 targets", "Done in", "2 matches, 1 errors", "fake(foo)[2]", "errs:1", "✓", "✗", "AccessDenied", "Home > Cat > fake"} {
		if !strings.Contains(v, w) {
			t.Fatalf("missing %q in\n%s", w, v)
		}
	}
	if g := a.st.Get(); g.LastParams["fake"]["q"] != "foo" || g.Recent[0] != "fake" {
		t.Fatalf("memory: %+v", g)
	}
}

func TestAliasesAndAmbiguity(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "fak x")
	if a.fake.called+a.other.called != 0 || !strings.Contains(a.m.View(), "ambiguous") {
		t.Fatalf("ambiguous prefix should toast:\n%s", a.m.View())
	}
	a.m = cmdline(t, a.m, "ze bar")
	if a.zeta.gotP["q"] != "bar" {
		t.Fatalf("unique prefix: %v", a.zeta.gotP)
	}
	a.m = cmdline(t, a.m, "nope")
	if !strings.Contains(a.m.View(), "unknown command") {
		t.Fatal("unknown command toast")
	}
	// exact id wins over the longer sibling
	a.m = cmdline(t, a.m, "fake y")
	if a.fake.gotP["q"] != "y" {
		t.Fatalf("exact: %v", a.fake.gotP)
	}
}

func TestFormOnlyWhenRequiredMissing(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "fakeb")
	if a.model().top() != vForm || a.other.called != 0 || !strings.Contains(a.m.View(), "Step 3 of 3") {
		t.Fatalf("expected form:\n%s", a.m.View())
	}
	a.m = drive(t, a.m, key("enter"))
	if !strings.Contains(a.m.View(), "required") {
		t.Fatal("required hint")
	}
	a.m = typeStr(t, a.m, "zz")
	a.m = drive(t, a.m, key("enter"))
	if a.other.gotP["q"] != "zz" || a.model().top() != vResults {
		t.Fatalf("form run: %v", a.other.gotP)
	}
	// default satisfies required: no form
	a.m = cmdline(t, a.m, "fake")
	if a.fake.gotP["q"] != "x" {
		t.Fatalf("defaults: %v", a.fake.gotP)
	}
}

func TestProfileCommandTriggersBuild(t *testing.T) {
	fb := &fakeBuilt{}
	a := newApp(t, fb, false)
	a.m = cmdline(t, a.m, "profile x")
	if n := len(fb.calls); n != 2 || fb.calls[1].Profile != "x" {
		t.Fatalf("build calls: %+v", fb.calls)
	}
	if a.st.Get().Profile != "x" || !strings.Contains(a.m.View(), "arn:test/x") {
		t.Fatal("profile not applied/persisted")
	}
	a.m = cmdline(t, a.m, "region us-east-1,eu-west-1")
	if got := a.st.Get().Regions; len(got) != 2 || got[1] != "eu-west-1" {
		t.Fatalf("regions: %v", got)
	}
	a.m = cmdline(t, a.m, "role Admin")
	if a.st.Get().Role != "Admin" {
		t.Fatal("role")
	}
	// picker with no arg
	a.m = cmdline(t, a.m, "ctx")
	if a.model().top() != vPicker {
		t.Fatal("picker expected")
	}
	a.m = typeStr(t, a.m, "pro")
	a.m = drive(t, a.m, key("enter"))
	if a.st.Get().Profile != "prod" || a.model().top() != vHome {
		t.Fatalf("picker choose: %v", a.st.Get().Profile)
	}
}

func TestFilterAndInverse(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "fake foo")
	a.m = typeStr(t, a.m, "/")
	a.m = typeStr(t, a.m, "V111")
	v := a.m.View()
	if !strings.Contains(v, "v111") || strings.Contains(v, "v333") || !strings.Contains(v, "[1/2]") {
		t.Fatalf("filter:\n%s", v)
	}
	a.m = drive(t, a.m, key("esc"))
	if a.model().tabs[tabResults].filter != "" || a.model().top() != vResults {
		t.Fatal("esc clears filter")
	}
	a.m = typeStr(t, a.m, "/!111")
	a.m = drive(t, a.m, key("enter"))
	v = a.m.View()
	if strings.Contains(v, "v111") || !strings.Contains(v, "v333") {
		t.Fatalf("inverse:\n%s", v)
	}
	// home live filter
	a.m = drive(t, a.m, key("esc"), key("esc"), key("esc"))
	a.m = typeStr(t, a.m, "zet")
	if v := a.m.View(); !strings.Contains(v, "Zeta") || strings.Contains(v, "Fakeb") {
		t.Fatalf("home filter:\n%s", v)
	}
}

func TestEscStackNeverQuits(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "fake foo")
	a.m = drive(t, a.m, key("enter")) // detail
	m := a.model()
	if m.top() != vDetail || !strings.Contains(a.m.View(), "detail for") {
		t.Fatalf("detail:\n%s", a.m.View())
	}
	if !strings.Contains(a.m.View(), "Status: Active") {
		t.Fatal("kv text")
	}
	a.m = drive(t, a.m, key("esc"))
	if m.top() != vResults {
		t.Fatal("esc -> results")
	}
	a.m = drive(t, a.m, key("esc"))
	if m.top() != vForm {
		t.Fatalf("esc from results must return to the param form, got %v", m.top())
	}
	a.m = drive(t, a.m, key("esc"))
	if m.top() != vHome || len(m.stack) != 1 {
		t.Fatal("esc -> home")
	}
	var cmd tea.Cmd
	a.m, cmd = a.m.Update(key("esc"))
	if cmd != nil && cmd() != nil {
		t.Fatal("esc at home must not quit")
	}
	if m.top() != vHome {
		t.Fatal("still home")
	}
	// errors table + detail
	a.m = cmdline(t, a.m, "fake foo")
	a.m = drive(t, a.m, key("e"))
	if v := a.m.View(); !strings.Contains(v, "errors(foo)") || !strings.Contains(v, "AccessDenied") || !strings.Contains(v, "may not read here") {
		t.Fatalf("errors view:\n%s", v)
	}
	a.m = drive(t, a.m, key("enter"))
	if v := a.m.View(); !strings.Contains(v, "How to fix") || !strings.Contains(v, "Raw error") {
		t.Fatalf("error detail:\n%s", v)
	}
}

func TestHelpOverlay(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = drive(t, a.m, key("?"))
	v := a.m.View()
	if !strings.Contains(v, "The 3 steps") || !strings.Contains(v, "ctrl+f") {
		t.Fatalf("help:\n%s", v)
	}
	a.m = drive(t, a.m, key("esc"))
	if strings.Contains(a.m.View(), "The 3 steps") {
		t.Fatal("help should close")
	}
}

func TestExport(t *testing.T) {
	t.Chdir(t.TempDir())
	a := newApp(t, &fakeBuilt{}, true)
	a.m = cmdline(t, a.m, "export")
	if !strings.Contains(a.m.View(), "Nothing to export") {
		t.Fatal("nothing to export toast")
	}
	a.m = cmdline(t, a.m, "fake foo")
	a.m = drive(t, a.m, key("x"))
	if !strings.Contains(a.m.View(), "exported 2 rows to ") {
		t.Fatalf("toast:\n%s", a.m.View())
	}
	files, _ := filepath.Glob("fake-*[0-9].csv")
	errFiles, _ := filepath.Glob("fake-*-errors.csv")
	if len(files) != 1 || len(errFiles) != 1 {
		t.Fatalf("csv files: %v %v", files, errFiles)
	}
	b, _ := os.ReadFile(files[0])
	if !strings.Contains(string(b), "Account ID,Account Name,C1") || !strings.Contains(string(b), "111,alpha,v111") {
		t.Fatalf("csv: %s", b)
	}
	a.m = drive(t, a.m, key("X"))
	if js, _ := filepath.Glob("fake-*.json"); len(js) != 1 {
		t.Fatalf("json: %v", js)
	}
	a.m = cmdline(t, a.m, "export")
	if all, _ := filepath.Glob("fake-*.csv"); len(all) < 2 {
		t.Fatalf(":export should write csv: %v", all)
	}
}

func TestAccountsFlowAndPendingRun(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, false)
	a.m = cmdline(t, a.m, "fake foo")
	if a.model().top() != vAccounts || a.fake.called != 0 || !strings.Contains(a.m.View(), "Choose which accounts") {
		t.Fatalf("expected accounts prompt:\n%s", a.m.View())
	}
	a.m = drive(t, a.m, key("ctrl+a"), key("enter"))
	if got := a.st.Get().SelectedAccounts; len(got) != 3 {
		t.Fatalf("selection: %v", got)
	}
	if a.fake.called != 1 || a.fake.gotP["q"] != "foo" || a.model().top() != vResults {
		t.Fatalf("pending run should start after confirm: called=%d", a.fake.called)
	}
	// filter + tick one
	a.m = drive(t, a.m, key("esc"), key("esc"), key("ctrl+a"), key("ctrl+a"), key("ctrl+a"))
	if got := a.st.Get().SelectedAccounts; len(got) != 3 {
		t.Fatalf("toggle all twice then once: %v", got)
	}
	a.m = drive(t, a.m, key("ctrl+a"))
	a.m = typeStr(t, a.m, "bet")
	a.m = drive(t, a.m, key(" "))
	if got := a.st.Get().SelectedAccounts; len(got) != 1 || got[0] != "222" {
		t.Fatalf("filter+tick: %v", got)
	}
	// restore on a new model
	m2 := New(awsx.Env{}, fakeSrc{}, WithModules([]module.Module{a.fake}), WithStore(a.st))
	m2 = drive(t, m2, m2.Init()())
	if !strings.Contains(m2.View(), "1/3 selected") {
		t.Fatalf("restore:\n%s", m2.View())
	}
}

func TestFavoritesAndHomeOpen(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = typeStr(t, a.m, "zeta")
	a.m = drive(t, a.m, key("enter"))
	if a.model().top() != vForm || a.model().mod.ID() != "zeta" {
		t.Fatal("enter should open the highlighted search")
	}
	a.m = drive(t, a.m, key("esc"))
	a.m = drive(t, a.m, key("esc")) // clear filter
	a.m = typeStr(t, a.m, "zeta")
	a.m = drive(t, a.m, tea.KeyMsg{Type: tea.KeyCtrlF})
	if f := a.st.Get().Favorites; len(f) != 1 || f[0] != "zeta" {
		t.Fatalf("fav: %v", f)
	}
	a.m = drive(t, a.m, key("esc"))
	if !strings.Contains(a.m.View(), "★") {
		t.Fatal("star shown")
	}
}

func TestSettingsApplyAndFailure(t *testing.T) {
	fb := &fakeBuilt{}
	a := newApp(t, fb, false)
	a.m = drive(t, a.m, key("ctrl+s"))
	if !strings.Contains(a.m.View(), "Apply & save as default") {
		t.Fatal("settings view")
	}
	a.m = drive(t, a.m, key("enter"), key("down"), key("down"), key("enter")) // profile picker -> prod
	a.m = drive(t, a.m, key("down"), key("enter"))                            // role
	for i := 0; i < 40; i++ {
		a.m = drive(t, a.m, key("backspace"))
	}
	a.m = typeStr(t, a.m, "Admin")
	a.m = drive(t, a.m, key("enter"), key("a"))
	got := a.st.Get()
	if got.Profile != "prod" || got.Role != "Admin" || len(fb.calls) != 2 {
		t.Fatalf("persisted: %+v calls=%d", got, len(fb.calls))
	}
	fb.fail = true
	a.m = drive(t, a.m, key("a"))
	if !strings.Contains(a.m.View(), "boom build") || a.st.Get().Role != "Admin" {
		t.Fatalf("inline error:\n%s", a.m.View())
	}
	a.m = drive(t, a.m, key("esc"))
	if a.model().top() != vHome {
		t.Fatal("esc leaves settings")
	}
}

func TestRefreshAndInitialBuildFailure(t *testing.T) {
	fb := &fakeBuilt{}
	a := newApp(t, fb, false)
	a.m = drive(t, a.m, key("ctrl+r"))
	if fb.refresh != 1 || !strings.Contains(a.m.View(), "accounts refreshed (3)") {
		t.Fatalf("refresh %d:\n%s", fb.refresh, a.m.View())
	}
	b := newApp(t, &fakeBuilt{fail: true}, false)
	if v := b.m.View(); !strings.Contains(v, "Get connected") || !strings.Contains(v, "boom build") {
		t.Fatalf("initial failure lands on settings:\n%s", v)
	}
}

func TestNarrowTerminalDegrades(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m, _ = a.m.Update(tea.WindowSizeMsg{Width: 50, Height: 14})
	a.m = cmdline(t, a.m, "fake foo")
	for _, l := range strings.Split(a.m.View(), "\n") {
		if w := len([]rune(l)); w > 50 {
			t.Fatalf("line too wide (%d): %q", w, l)
		}
	}
}

func TestFriendlyErr(t *testing.T) {
	cases := map[string]string{
		"ExpiredToken: the security token included in the request is expired": "ExpiredCredentials",
		"sts AssumeRole AccessDenied":                                         "CannotAssumeRole",
		"AccessDenied: nope":                                                  "AccessDenied",
	}
	for in, want := range cases {
		if s, tip := friendlyErr(errors.New(in)); s != want || tip == "" {
			t.Errorf("%q -> %q %q", in, s, tip)
		}
	}
}
