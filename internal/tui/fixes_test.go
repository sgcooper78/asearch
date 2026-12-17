package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
)

// fnMod is a parameterless module whose Run is supplied by the test.
type fnMod struct {
	id   string
	cols []string
	run  func(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error)
}

func (f *fnMod) ID() string           { return f.id }
func (*fnMod) Category() string       { return "Cat" }
func (f *fnMod) Name() string         { return f.id }
func (*fnMod) Description() string    { return "d" }
func (*fnMod) Params() []module.Param { return nil }
func (f *fnMod) Columns() []string    { return f.cols }
func (f *fnMod) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	return f.run(ctx, env, p)
}

func newModel(t *testing.T, fb *fakeBuilt, mods ...module.Module) *Model {
	t.Helper()
	st, err := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Update(func(s *settings.Settings) { s.SelectedAccounts = []string{"111", "222", "333"} })
	m := New(awsx.Env{}, nil, WithModules(mods), WithStore(st),
		WithBuild(fb.build, func() []string { return []string{"dev", "prod"} }))
	m, _ = m.Update(tea.WindowSizeMsg{Width: 200, Height: 44})
	m = drive(t, m, m.Init()())
	return m.(*Model)
}

func batch(t *testing.T, cmd tea.Cmd) []tea.Cmd {
	t.Helper()
	b, ok := cmd().(tea.BatchMsg)
	if !ok {
		t.Fatal("expected a batch")
	}
	return b
}

func TestRegionPickerClampsCursor(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, false)
	m := a.model()
	m.open(vSettings)
	m.set.cursor = fRegions
	a.m = drive(t, a.m, key("enter"), key("n"))
	a.m = typeStr(t, a.m, "us-gov-west-1")
	a.m = drive(t, a.m, key("enter"))
	if m.set.err != "" || len(m.set.draft.Regions) != 1 {
		t.Fatalf("add failed: %q %v", m.set.err, m.set.draft.Regions)
	}
	for i := 0; i < 40; i++ {
		a.m = drive(t, a.m, key("down"))
	}
	if ch := m.regionChoices(); m.set.regCur != len(ch)-1 || ch[m.set.regCur] != "us-gov-west-1" {
		t.Fatalf("cursor not on custom row: %d %v", m.set.regCur, ch)
	}
	a.m = drive(t, a.m, key(" "), key(" "), key(" "), key("down"))
	if m.set.regCur >= len(m.regionChoices()) {
		t.Fatalf("cursor out of range: %d", m.set.regCur)
	}
	_ = a.m.View()
}

func TestSettingsInputValidation(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, false)
	m := a.model()
	m.open(vSettings)
	m.set.cursor = fRegions
	a.m = drive(t, a.m, key("enter"), key("n"))
	a.m = typeStr(t, a.m, "us-east-1 eu-west-2, bogus")
	a.m = drive(t, a.m, key("enter"))
	if m.set.err == "" || m.set.mode != modeRegionAdd || len(m.set.draft.Regions) != 0 {
		t.Fatalf("junk saved: %q %v", m.set.err, m.set.draft.Regions)
	}
	if !strings.Contains(a.m.View(), "invalid region") {
		t.Fatal("inline error not visible")
	}
	for i := 0; i < len("bogus"); i++ {
		a.m = drive(t, a.m, key("backspace"))
	}
	a.m = drive(t, a.m, key("enter"))
	if got := strings.Join(m.set.draft.Regions, ","); got != "eu-west-2,us-east-1" {
		t.Fatalf("regions: %q", got)
	}
	for _, ok := range []string{"us-east-1", "us-gov-west-1", "us-iso-east-1", "us-isob-east-1", "cn-north-1", "ap-southeast-2"} {
		if !validRegion(ok) {
			t.Errorf("%s should be valid", ok)
		}
	}
	for _, bad := range []string{"", "us-east", "useast1", "US-EAST-1", "us-east-12", "x"} {
		if validRegion(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
	// :region validates too and does not build
	fb := &fakeBuilt{}
	b := newApp(t, fb, false)
	n := len(fb.calls)
	b.m = cmdline(t, b.m, "region us-east-1 nonsense")
	if len(fb.calls) != n || !strings.Contains(b.m.View(), "invalid region") {
		t.Fatalf("bad :region applied (%d builds)", len(fb.calls)-n)
	}
	b.m = cmdline(t, b.m, "region us-east-1 eu-west-1")
	if got := fb.calls[len(fb.calls)-1].Regions; len(got) != 2 {
		t.Fatalf("whitespace split: %v", got)
	}
	// concurrency bound and org role
	m.set.mode, m.set.cursor, m.set.buf = modeText, fConcurrency, "65"
	a.m = drive(t, a.m, key("enter"))
	if m.set.err == "" || m.set.draft.Concurrency == 65 {
		t.Fatal("concurrency 65 accepted")
	}
	m.set.mode, m.set.cursor, m.set.buf, m.set.err = modeText, fRole, "", ""
	m.set.draft.Source = "org"
	a.m = drive(t, a.m, key("enter"))
	if m.set.err == "" || m.set.mode != modeText {
		t.Fatal("empty org role accepted")
	}
	m.set.mode = modeNav
	m.set.draft.Role = ""
	if cmd := m.applySettings(); cmd != nil || m.set.err == "" {
		t.Fatal("apply with empty org role")
	}
}

type seqSrc struct {
	accts []awsx.Account
	err   error
}

func (s seqSrc) Accounts(context.Context) ([]awsx.Account, error) { return s.accts, s.err }

func TestAccountsErrorClearsAndStaleDropped(t *testing.T) {
	m := newModel(t, &fakeBuilt{}, &fnMod{id: "x"})
	if len(m.accounts) != 3 {
		t.Fatalf("setup: %d", len(m.accounts))
	}
	m.source = seqSrc{err: errors.New("operation error STS: GetCallerIdentity, api error ExpiredToken: expired")}
	m.Update(m.loadAccounts()())
	if len(m.accounts) != 0 || m.countSelected() != 0 || m.accErr == nil {
		t.Fatalf("stale accounts kept: %d", len(m.accounts))
	}
	if g := m.guide(); !strings.Contains(g, "Could not list accounts") || !strings.Contains(g, "ExpiredCredentials") {
		t.Fatalf("guide: %q", g)
	}
	m.open(vAccounts)
	if v := m.View(); !strings.Contains(v, "Could not list accounts") {
		t.Fatalf("empty state:\n%s", v)
	}

	// two quick switches: results of the older listing are dropped
	m.source = seqSrc{accts: []awsx.Account{{ID: "1", Name: "old"}}}
	old := m.loadAccounts()
	m.source = seqSrc{accts: []awsx.Account{{ID: "2", Name: "new"}}}
	cur := m.loadAccounts()
	m.Update(cur())
	m.Update(old())
	if len(m.accounts) != 1 || m.accounts[0].ID != "2" {
		t.Fatalf("late result applied: %v", m.accounts)
	}
	// ... and a late failure does not wipe the good list either
	m.source = seqSrc{err: errors.New("late")}
	late := m.loadAccounts()
	m.source = seqSrc{accts: []awsx.Account{{ID: "3", Name: "n3"}}}
	cur = m.loadAccounts()
	m.Update(cur())
	m.Update(late())
	if len(m.accounts) != 1 || m.accounts[0].ID != "3" || m.accErr != nil {
		t.Fatalf("late error applied: %v %v", m.accounts, m.accErr)
	}
}

func TestRunIsAsyncAndCancellableBeforeRunReturns(t *testing.T) {
	entered := make(chan struct{})
	var ctxErr atomic.Value
	mod := &fnMod{id: "slow", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		close(entered)
		<-ctx.Done()
		ctxErr.Store(ctx.Err())
		return nil, ctx.Err()
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	cmd := m.openModule(mod) // must return without calling Run
	if !m.running || m.top() != vResults {
		t.Fatal("not running on results")
	}
	cmds := batch(t, cmd)
	res := make(chan tea.Msg, 1)
	go func() { res <- cmds[0]() }()
	<-entered
	m.Update(key("esc")) // cancel while Run is still in flight
	select {
	case msg := <-res:
		if _, ok := msg.(runStartedMsg); !ok {
			t.Fatalf("msg %T", msg)
		}
		m.Update(msg) // stale: ignored
	case <-time.After(2 * time.Second):
		t.Fatal("Run was not cancelled")
	}
	if m.top() != vHome || m.running {
		t.Fatalf("state: top=%v running=%v", m.top(), m.running)
	}
}

func TestRunNilChannelAndErrorPaths(t *testing.T) {
	var gotCtx context.Context
	mod := &fnMod{id: "nilrun", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		gotCtx = ctx
		return nil, nil
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	cmds := batch(t, m.openModule(mod))
	m.Update(cmds[0]())
	if m.running || len(m.rows) != 0 || !strings.Contains(m.status, "Done") {
		t.Fatalf("nil channel: running=%v status=%q", m.running, m.status)
	}
	if gotCtx.Err() == nil {
		t.Fatal("cancel not called after nil,nil")
	}

	boom := &fnMod{id: "boom", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		gotCtx = ctx
		return nil, errors.New("no regions")
	}}
	m = newModel(t, &fakeBuilt{}, boom)
	cmds = batch(t, m.openModule(boom))
	m.Update(cmds[0]())
	if m.running || m.runErr == nil || gotCtx.Err() == nil {
		t.Fatal("error path must stop the run and call cancel")
	}
	if !strings.Contains(m.View(), "Could not start") {
		t.Fatal("run error not shown")
	}
}

func TestLeavingResultsDrainsNonCtxAwareModule(t *testing.T) {
	finished := make(chan struct{})
	mod := &fnMod{id: "leaky", cols: []string{"c"}, run: func(_ context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		ch := make(chan module.Row)
		go func() {
			defer close(finished)
			defer close(ch)
			for i := 0; i < 5; i++ {
				ch <- module.Row{Cells: []string{"x"}} // ignores ctx
			}
		}()
		return ch, nil
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	cmds := batch(t, m.openModule(mod))
	m.Update(cmds[0]())
	m.Update(key("esc"))
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("module goroutine leaked (channel not drained)")
	}
}

func TestRerunKeepsSingleTickChain(t *testing.T) {
	mod := &fnMod{id: "tk", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		return make(chan module.Row), nil
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	m.openModule(mod)
	first := m.tickGen
	m.startRun()
	m.startRun()
	if m.tickGen == first {
		t.Fatal("tick generation not bumped")
	}
	if _, cmd := m.Update(tickMsg{gen: first}); cmd != nil {
		t.Fatal("old tick chain survived")
	}
	if _, cmd := m.Update(tickMsg{gen: m.tickGen}); cmd == nil {
		t.Fatal("current tick chain died")
	}
	m.stopRun()
}

func TestActivityClampsAndAccumulates(t *testing.T) {
	m := newModel(t, &fakeBuilt{}, &fnMod{id: "x", cols: []string{"c"}})
	m.mod = m.modules[0]
	m.st = newRunStats()
	m.st.apply(fanout.Event{Kind: fanout.EventPlan, Total: 2})
	m.st.apply(fanout.Event{Kind: fanout.EventPlan, Total: 3})
	if m.st.total != 5 {
		t.Fatalf("total: %d", m.st.total)
	}
	for i := 0; i < 9; i++ { // more done than planned
		m.st.apply(fanout.Event{Kind: fanout.EventDone})
	}
	m.running = true
	bar, _ := m.progressLines(120)
	if !strings.Contains(bar, "9/9") || strings.Contains(bar, "ETA -") {
		t.Fatalf("bar: %q", bar)
	}
	m.st.total = 0
	m.st.apply(fanout.Event{Kind: fanout.EventPlan, Total: 1})
	m.progressLines(120) // must not panic with done > total
}

func TestEvQueueBounded(t *testing.T) {
	q := newEvQueue()
	q.limit = 100
	q.push(fanout.Event{Kind: fanout.EventPlan, Total: 1000})
	for i := 0; i < 1000; i++ {
		q.push(fanout.Event{Kind: fanout.EventStart})
		q.push(fanout.Event{Kind: fanout.EventDone, Rows: i % 2})
	}
	if len(q.q) > 101 {
		t.Fatalf("queue grew to %d", len(q.q))
	}
	evs, fold := q.drain()
	s := newRunStats()
	s.addFold(fold)
	for _, e := range evs {
		s.apply(e)
	}
	if s.total != 1000 || s.done != 1000 || s.found != 500 || s.empty != 500 {
		t.Fatalf("counters lost: %+v", s)
	}
}

func TestSettingsChangeMidRunStopsExplicitly(t *testing.T) {
	ch := make(chan module.Row, 4)
	mod := &fnMod{id: "mid", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		return ch, nil
	}}
	fb := &fakeBuilt{}
	m := newModel(t, fb, mod)
	cmds := batch(t, m.openModule(mod))
	m.Update(cmds[0]())
	oldID := m.runID
	m.Update(rowMsg{id: oldID, row: module.Row{Cells: []string{"ok"}, Account: awsx.Account{ID: "1"}}, ch: ch})
	m.Update(rowMsg{id: oldID, row: module.Row{Err: fmt.Errorf("x: %w", context.Canceled)}, ch: ch})
	m.Update(rowMsg{id: oldID, row: module.Row{Err: errors.New("AccessDenied: nope")}, ch: ch})
	cfg := m.settings()
	cfg.Profile = "prod"
	m.buildCmd(cfg, false)
	m.Update(sessionMsg{id: m.buildID, cfg: cfg, sess: Session{Env: awsx.Env{}, Source: fakeSrc{}}})
	if m.running || m.runID == oldID || m.stopped == "" {
		t.Fatalf("not stopped: running=%v stopped=%q", m.running, m.stopped)
	}
	if len(m.errRows) != 1 || len(m.rows) != 1 {
		t.Fatalf("errRows=%d rows=%d (cancel rows must be dropped)", len(m.errRows), len(m.rows))
	}
	m.Update(rowMsg{id: oldID, row: module.Row{Cells: []string{"late"}}, ch: ch})
	if len(m.rows) != 1 {
		t.Fatal("late row from old identity accepted")
	}
	if !m.statErr || !strings.Contains(m.status, "STOPPED") {
		t.Fatalf("toast: %q", m.status)
	}
	v := m.View()
	if !strings.Contains(v, "STOPPED: settings changed") || !strings.Contains(m.guide(), "previous identity") {
		t.Fatalf("not marked:\n%s", v)
	}
}

func TestExportNothingAndJSONErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	mod := &fnMod{id: "dup", cols: []string{"Name", "Name", "_account_id", ""}, run: func(ctx context.Context, env awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		ch := make(chan module.Row, 2)
		ch <- module.Row{Account: awsx.Account{ID: "111", Name: "alpha"}, Cells: []string{"a", "b", "c", "d"}}
		ch <- module.Row{Account: awsx.Account{ID: "222", Name: "beta"}, Err: errors.New("api error AccessDenied: no")}
		close(ch)
		return ch, nil
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	for _, c := range batch(t, m.openModule(mod)) {
		_ = c
	}
	cmds := batch(t, m.startRun())
	msg := cmds[0]()
	_, c := m.Update(msg)
	for c != nil {
		out := c()
		if _, ok := out.(doneMsg); ok {
			m.Update(out)
			break
		}
		_, c = m.Update(out)
	}
	m.tabs[tabResults].filter = "zzz-nothing"
	m.exportCSV()
	if !strings.Contains(m.status, "nothing to export") {
		t.Fatalf("csv: %q", m.status)
	}
	m.exportJSONRows()
	if !strings.Contains(m.status, "nothing to export") {
		t.Fatalf("json: %q", m.status)
	}
	if fs, _ := filepath.Glob("*"); len(fs) != 0 {
		t.Fatalf("files written: %v", fs)
	}
	m.tabs[tabResults].filter = ""
	m.exportJSONRows()
	fs, _ := filepath.Glob("dup-*.json")
	if len(fs) != 1 {
		t.Fatalf("json files: %v (%q)", fs, m.status)
	}
	b, _ := os.ReadFile(fs[0])
	var out struct {
		Rows   []map[string]string `json:"rows"`
		Errors []map[string]string `json:"errors"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err, string(b))
	}
	r := out.Rows[0]
	if r["_account_id"] != "111" || r["_account_name"] != "alpha" || r["Name"] != "a" || r["Name_2"] != "b" ||
		r["_account_id_2"] != "c" || r["col"] != "d" {
		t.Fatalf("row keys: %v", r)
	}
	if len(out.Errors) != 1 || out.Errors[0]["_account_id"] != "222" || out.Errors[0]["error"] != "AccessDenied" {
		t.Fatalf("errors: %v", out.Errors)
	}
}

func TestModulePrefixReachesShadowedModule(t *testing.T) {
	var ran int
	mod := &fnMod{id: "accounts", cols: []string{"c"}, run: func(ctx context.Context, _ awsx.Env, _ map[string]string) (<-chan module.Row, error) {
		ran++
		return nil, nil
	}}
	m := newModel(t, &fakeBuilt{}, mod)
	a := tea.Model(m)
	a = cmdline(t, a, "accounts")
	if ran != 0 || m.top() != vAccounts || !strings.Contains(m.status, "module accounts") {
		t.Fatalf("builtin should win with a visible note: ran=%d top=%v status=%q", ran, m.top(), m.status)
	}
	m.resetHome()
	a = cmdline(t, a, "module accounts")
	if ran != 1 {
		t.Fatalf("':module accounts' did not run the module (ran=%d)", ran)
	}
	m.resetHome()
	a = cmdline(t, a, "module:accounts")
	if ran != 2 {
		t.Fatalf("':module:accounts' did not run the module (ran=%d)", ran)
	}
	_ = cmdline(t, a, "module nope")
	if !m.statErr {
		t.Fatal("unknown module id should error")
	}
}

func TestQuotedArgAndCompleteStripsColon(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	t.Chdir(t.TempDir())
	a.m = cmdline(t, a.m, `fake "a b"`)
	if a.fake.gotP["q"] != "a b" {
		t.Fatalf("quoted arg: %q", a.fake.gotP["q"])
	}
	m := a.model()
	m.resetHome()
	m.openPrompt(pCmd, ":prof")
	m.complete()
	if m.pbuf != "profile " {
		t.Fatalf("complete: %q", m.pbuf)
	}
}

func TestFriendlyErrByCode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"operation error STS: GetCallerIdentity, https response error StatusCode: 403, RequestID: r, api error InvalidClientTokenId: The security token included in the request is invalid", "BadCredentials"},
		{"operation error EC2: DescribeInstances, api error AuthFailure: nope", "BadCredentials"},
		{"operation error S3: ListBuckets, api error ExpiredToken: The provided token has expired.", "ExpiredCredentials"},
		{"operation error EC2: X, api error UnauthorizedOperation: You are not authorized", "AccessDenied"},
		{"operation error STS: AssumeRole, api error AccessDenied: not allowed", "CannotAssumeRole"},
		{"x509: certificate has expired or is not yet valid", "TLSError"},
		{"the certificate expired last week for host", "TLSError"},
		{"operation error: Throttling: Rate exceeded", "Throttled"},
	}
	for _, c := range cases {
		if s, _ := friendlyErr(errors.New(c.in)); s != c.want {
			t.Errorf("%q -> %q, want %q", c.in, s, c.want)
		}
	}
	if s, _ := friendlyErr(errors.New("widget expired")); s == "ExpiredCredentials" {
		t.Error("bare 'expired' must not mean SSO expiry")
	}
	long := strings.Repeat("é世", 40)
	if s, _ := friendlyErr(errors.New(long)); !strings.HasSuffix(s, "…") || strings.ContainsRune(s, '�') {
		t.Errorf("truncation not rune safe: %q", s)
	}
}

func TestHomeFilterResetsAndLiteralEscape(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	m := a.model()
	a.m = typeStr(t, a.m, "fake")
	if m.tabs[tabHome].filter != "fake" {
		t.Fatalf("filter %q", m.tabs[tabHome].filter)
	}
	a.m = drive(t, a.m, key("ctrl+a"), key("esc"))
	if m.tabs[tabHome].filter != "" {
		t.Fatalf("home filter kept: %q", m.tabs[tabHome].filter)
	}
	a.m = drive(t, a.m, key("\\"), key(":"))
	if m.tabs[tabHome].filter != ":" || m.prompt != pNone || m.help {
		t.Fatalf("escape: filter=%q prompt=%v help=%v", m.tabs[tabHome].filter, m.prompt, m.help)
	}
	a.m = drive(t, a.m, tea.KeyMsg{Type: tea.KeyCtrlV}, key("?"))
	if m.tabs[tabHome].filter != ":?" || m.help {
		t.Fatalf("ctrl+v: %q", m.tabs[tabHome].filter)
	}
}
