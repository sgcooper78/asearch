// Package tui is a generic Bubble Tea shell that renders any module.Module
// from its contract. It contains no knowledge of specific modules.
//
// The shell is organised around one question: what is happening right now?
// A header shows the connection context; the main panel is always a table;
// searches stream their rows into it while a live activity panel shows the
// progress bar, in-flight (account, region) targets and a scrolling log.
//
// Flow: home (type to find a search) -> accounts -> param form -> results
// (+ activity) -> row detail. esc always goes back one level; it never quits.
//
// Entrypoints:
//
//	tui.Run(store, build, profiles)   // real app
//	tui.New(env, src, opts...)        // thin constructor for tests
//
// Key map (see also the ? overlay):
//
//	everywhere   : command line   ? help   esc back   ctrl+a accounts   ctrl+s settings
//	             ctrl+r refresh accounts   ctrl+c quit
//	home         type to search modules; up/down; enter open; ctrl+f favourite
//	accounts     type to filter; up/down; space tick; ctrl+a tick all; enter confirm
//	form         tab/shift+tab field; enter run
//	results      up/down j/k; h/l column; enter or d detail; / filter; < > sort column;
//	             S reverse; e errors; v activity size; r re-run; x CSV; X JSON; y cell;
//	             c copy text; f favourite; a accounts; s settings; R refresh accounts
//	detail       up/down/pgup/pgdn scroll; y cell; x/X export
//	settings     up/down; enter edit; left/right source; +/- concurrency; a apply
//
// Commands: see commands.go (:ec2 web-01, :profile, :role, :source, :region,
// :accounts, :settings, :refresh, :export, :help, :quit).
package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

// Version is shown in the header; main may set it via ldflags.
var Version = "dev"

// Session is one built AWS session; the TUI replaces it whenever settings change.
type Session struct {
	Env      awsx.Env
	Source   awsx.Source
	Identity string // e.g. "123456789012 arn:aws:sts::..." shown in the header
	Refresh  func() // optional: drop caches (accounts, regions) before re-listing
	// Mode describes the resolved scope shown in the header, e.g.
	// "management account 111111111111: 70 accounts" or "single account 222222222222 (prod)".
	Mode string
	// SingleAccount is true when the scope is just the signed-in account
	// (the TUI preselects it and skips the account-picking step).
	SingleAccount bool
}

// BuildFunc builds a Session from settings. The TUI never builds AWS configs itself.
type BuildFunc func(ctx context.Context, s settings.Settings) (Session, error)

type viewKind int

const (
	vHome viewKind = iota
	vAccounts
	vForm
	vResults
	vDetail
	vSettings
	vPicker
	vConnect
)

type tabID int

const (
	tabHome tabID = iota
	tabAccounts
	tabResults
	tabErrors
	tabPicker
	nTabs
)

const maxRecent = 10

// Option customises New.
type Option func(*Model)

// WithModules overrides the module list (default: module.All()).
func WithModules(mods []module.Module) Option {
	return func(m *Model) { m.modules = mods }
}

// WithStore attaches a settings store (memory: selection, params, recents, favorites).
func WithStore(s *settings.Store) Option { return func(m *Model) { m.store = s } }

// WithBuild enables session (re)building and the settings screen.
func WithBuild(b BuildFunc, profiles func() []string) Option {
	return func(m *Model) { m.build, m.profiles = b, profiles }
}

// Model is the root Bubble Tea model.
type Model struct {
	env       awsx.Env
	source    awsx.Source
	sess      Session
	store     *settings.Store
	local     settings.Settings // used when store == nil
	build     BuildFunc
	profiles  func() []string
	buildID   int
	buildErr  error
	nextOnly  bool  // the next build is "use for this session only"
	connected bool  // a session has been built successfully at least once
	savedCore *core // saved defaults while session-only overrides are active
	connCur   int

	modules []module.Module
	stack   []viewKind
	w, h    int
	status  string
	statErr bool
	help    bool
	litNext bool // next typed key goes into a type-filter literally
	helpOff int
	spin    int

	// command / filter prompt
	prompt  promptMode
	pbuf    string
	history []string
	histIdx int

	// accounts
	accounts   []awsx.Account
	accLoading bool
	accGen     int // generation of the newest accounts listing; older results are dropped
	accErr     error
	refreshing bool
	selected   map[string]bool
	pendingRun bool // run the chosen module once accounts are confirmed

	tabs [nTabs]table

	// module / form
	mod     module.Module
	params  []module.Param
	values  []string
	formIdx int
	formErr string
	lastRun map[string]time.Time

	// run
	cancel    context.CancelFunc
	runCh     <-chan module.Row
	runID     int
	tickGen   int    // generation of the live tick chain; older chains die
	stopped   string // non-empty when the run was stopped because settings changed
	rows      []module.Row
	errRows   []module.Row
	running   bool
	runErr    error
	showErrs  bool
	paramVals map[string]string
	actSize   int // 0 summary line, 1 normal, 2 large
	st        runStats
	evq       *evQueue
	seen      map[string]bool

	// detail
	detailRow   module.Row
	detailIsErr bool
	detailPlain bool
	detailOff   int

	// picker
	pickKind  string
	pickItems []string

	set settingsUI
}

// New builds the TUI model for tests and simple embedding. Modules default to
// module.All(). env.Accounts is overwritten with the selection when a module runs.
func New(env awsx.Env, accountSource awsx.Source, opts ...Option) tea.Model {
	m := &Model{
		env: env, source: accountSource,
		sess:    Session{Env: env, Source: accountSource},
		modules: module.All(),
		local: settings.Settings{Regions: env.Regions, Concurrency: env.Concurrency,
			LastParams: map[string]map[string]string{}},
		selected:   map[string]bool{},
		accLoading: true,
		stack:      []viewKind{vHome},
		lastRun:    map[string]time.Time{},
		actSize:    1,
		w:          100, h: 30,
	}
	for i := range m.tabs {
		m.tabs[i] = newTable()
	}
	for _, o := range opts {
		o(m)
	}
	for _, k := range m.settings().SelectedAccounts {
		m.selected[k] = true
	}
	return m
}

// Run starts the TUI on the alternate screen and blocks until it exits.
// build is called at startup and whenever settings are applied.
func Run(store *settings.Store, build BuildFunc, profiles func() []string) error {
	p := tea.NewProgram(New(awsx.Env{}, nil, WithStore(store), WithBuild(build, profiles)), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

// ---- settings access / persistence ----

func (m *Model) settings() settings.Settings {
	if m.store != nil {
		return m.store.Get()
	}
	return m.local
}

func (m *Model) persist(fn func(*settings.Settings)) {
	if m.store != nil {
		var err error
		if m.savedCore != nil {
			// keep session-only overrides out of the file: write the saved
			// defaults, then restore the overrides in memory.
			cur, saved := coreOf(m.store.Get()), *m.savedCore
			err = m.store.Update(func(s *settings.Settings) { saved.apply(s); fn(s) })
			m.store.Override(func(s *settings.Settings) { cur.apply(s) })
		} else {
			err = m.store.Update(fn)
		}
		if err != nil {
			m.toast("could not save settings: "+err.Error(), true)
		}
		return
	}
	fn(&m.local)
}

func (m *Model) toast(s string, isErr bool) { m.status, m.statErr = s, isErr }

func accKey(a awsx.Account) string {
	switch {
	case a.ID != "":
		return a.ID
	case a.Profile != "":
		return a.Profile
	}
	return a.Name
}

func accName(a awsx.Account) string {
	switch {
	case a.Name != "" && a.ID != "":
		return a.Name + " (" + a.ID + ")"
	case a.Name != "":
		return a.Name
	case a.ID != "":
		return a.ID
	}
	return a.Profile
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ---- messages ----

type accountsMsg struct {
	gen   int
	accts []awsx.Account
	err   error
}
type runStartedMsg struct {
	id  int
	ch  <-chan module.Row
	err error
}
type sessionMsg struct {
	id      int
	cfg     settings.Settings
	sess    Session
	err     error
	initial bool
	only    bool
}
type rowMsg struct {
	id  int
	row module.Row
	ch  <-chan module.Row
}
type doneMsg struct {
	id  int
	err error
}
type evMsg struct {
	id   int
	evs  []fanout.Event
	fold evFold
}
type tickMsg struct{ gen int }

func tickCmd(gen int) tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{gen} })
}

func (m *Model) Init() tea.Cmd {
	if m.build != nil {
		return m.buildCmd(m.settings(), true)
	}
	return m.loadAccounts()
}

func (m *Model) loadAccounts() tea.Cmd {
	src := m.source
	m.accLoading = true
	m.accGen++
	gen := m.accGen
	return func() tea.Msg {
		if src == nil {
			return accountsMsg{gen: gen}
		}
		a, err := src.Accounts(context.Background())
		return accountsMsg{gen: gen, accts: a, err: err}
	}
}

func (m *Model) buildCmd(cfg settings.Settings, initial bool) tea.Cmd {
	m.buildID++
	id, build := m.buildID, m.build
	only := m.nextOnly
	m.nextOnly = false
	return func() tea.Msg {
		s, err := build(context.Background(), cfg)
		return sessionMsg{id: id, cfg: cfg, sess: s, err: err, initial: initial, only: only}
	}
}

func (m *Model) refreshCmd() tea.Cmd {
	m.toast("refreshing accounts...", false)
	m.refreshing = true
	f := m.sess.Refresh
	m.accLoading = true
	m.accGen++
	gen := m.accGen
	src := m.source
	return func() tea.Msg {
		if f != nil {
			f()
		}
		if src == nil {
			return accountsMsg{gen: gen}
		}
		a, err := src.Accounts(context.Background())
		return accountsMsg{gen: gen, accts: a, err: err}
	}
}

func waitRow(id int, ch <-chan module.Row) tea.Cmd {
	return func() tea.Msg {
		r, ok := <-ch
		if !ok {
			return doneMsg{id: id}
		}
		return rowMsg{id: id, row: r, ch: ch}
	}
}

// evQueue hands fan-out events from worker goroutines to Update without ever
// blocking the workers or dropping events.
// evFold holds the counters of events dropped from an overflowing queue.
type evFold struct{ total, done, found, empty, errs int }

const maxQueuedEvents = 50000

type evQueue struct {
	mu      sync.Mutex
	q       []fanout.Event
	fold    evFold
	limit   int
	notify  chan struct{}
	stop    chan struct{}
	closing atomic.Bool
}

func newEvQueue() *evQueue {
	return &evQueue{notify: make(chan struct{}, 1), stop: make(chan struct{}), limit: maxQueuedEvents}
}

func (q *evQueue) push(e fanout.Event) {
	q.mu.Lock()
	q.q = append(q.q, e)
	if q.limit > 0 && len(q.q) > q.limit {
		q.compact()
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// compact drops the oldest half of the queue, keeping their counters (plan and
// done events) but losing their log lines and in-flight markers. Caller holds mu.
func (q *evQueue) compact() {
	n := len(q.q) / 2
	for _, e := range q.q[:n] {
		switch e.Kind {
		case fanout.EventPlan:
			q.fold.total += e.Total
		case fanout.EventDone:
			q.fold.done++
			switch {
			case e.Err != nil:
				q.fold.errs++
			case e.Rows > 0:
				q.fold.found++
			default:
				q.fold.empty++
			}
		}
	}
	q.q = append([]fanout.Event(nil), q.q[n:]...)
}

func (q *evQueue) drain() ([]fanout.Event, evFold) {
	q.mu.Lock()
	defer q.mu.Unlock()
	out, f := q.q, q.fold
	q.q, q.fold = nil, evFold{}
	return out, f
}

func (q *evQueue) close() {
	if q.closing.CompareAndSwap(false, true) {
		close(q.stop)
	}
}

func (q *evQueue) closed() bool {
	select {
	case <-q.stop:
		return true
	default:
		return false
	}
}

func waitEvents(id int, q *evQueue) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-q.notify:
		case <-q.stop:
		}
		evs, f := q.drain()
		return evMsg{id: id, evs: evs, fold: f}
	}
}

// ---- update ----

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case accountsMsg:
		if msg.gen != m.accGen {
			return m, nil // a newer listing (or session) superseded this one
		}
		m.accLoading = false
		m.accErr = msg.err
		// Never keep a previous session's accounts after a failed listing.
		m.accounts = msg.accts
		sort.SliceStable(m.accounts, func(i, j int) bool { return m.accounts[i].Name < m.accounts[j].Name })
		if msg.err != nil {
			short, _ := friendlyErr(msg.err)
			m.refreshing = false
			m.toast("could not list accounts: "+short, true)
		} else if m.refreshing {
			m.refreshing = false
			m.toast(fmt.Sprintf("accounts refreshed (%d)", len(m.accounts)), false)
		}
		if msg.err == nil {
			m.preselectSingle()
		}
	case runStartedMsg:
		return m.onRunStarted(msg)
	case sessionMsg:
		return m.onSession(msg)
	case rowMsg:
		if msg.id != m.runID {
			return m, nil
		}
		if msg.row.Err != nil {
			m.errRows = append(m.errRows, msg.row)
		} else {
			m.rows = append(m.rows, msg.row)
		}
		m.seen[accKey(msg.row.Account)] = true
		return m, waitRow(msg.id, msg.ch)
	case evMsg:
		if msg.id != m.runID {
			return m, nil
		}
		m.st.addFold(msg.fold)
		for _, e := range msg.evs {
			m.st.apply(e)
		}
		if m.evq != nil && !m.evq.closed() {
			return m, waitEvents(msg.id, m.evq)
		}
	case doneMsg:
		if msg.id == m.runID {
			m.finishRun()
		}
	case tickMsg:
		if m.running && msg.gen == m.tickGen {
			m.spin++
			return m, tickCmd(m.tickGen)
		}
	case tea.KeyMsg:
		return m.onKey(msg)
	}
	return m, nil
}

// matchCount counts real result rows; run-summary rows are not matches.
func (m *Model) matchCount() int {
	n := 0
	for _, r := range m.rows {
		if !r.Summary {
			n++
		}
	}
	return n
}

func (m *Model) finishRun() {
	if !m.running {
		return
	}
	m.running = false
	m.runCh = nil
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.evq != nil {
		evs, f := m.evq.drain()
		m.st.addFold(f)
		for _, e := range evs {
			m.st.apply(e)
		}
		m.evq.close()
	}
	m.st.end = time.Now()
	m.st.inflight = map[string]flight{}
	m.toast(fmt.Sprintf("Done in %s: %d matches, %d errors", fmtDur(m.st.end.Sub(m.st.start)), m.matchCount(), len(m.errRows)), len(m.errRows) > 0 && m.matchCount() == 0)
}

func (m *Model) onSession(msg sessionMsg) (tea.Model, tea.Cmd) {
	if msg.id != m.buildID {
		return m, nil
	}
	m.set.applying = false
	if msg.err != nil {
		m.buildErr = msg.err
		short, tip := friendlyErr(msg.err)
		text := msg.err.Error()
		if tip != "" {
			text = short + ": " + tip + " (" + clean(msg.err.Error()) + ")"
		}
		m.set.err = text
		m.toast("could not apply: "+short, true)
		if msg.initial {
			m.accLoading = false
			if m.top() != vConnect {
				m.push(vConnect)
			}
			m.set.err = text
		}
		return m, nil // keep the old session
	}
	m.buildErr, m.set.err = nil, ""
	m.connected = true
	m.sess = msg.sess
	if m.top() == vConnect && !credsProblem(msg.sess.Identity) {
		m.pop()
	}
	m.env, m.source = msg.sess.Env, msg.sess.Source
	if credsProblem(msg.sess.Identity) && m.top() != vConnect {
		m.push(vConnect)
		m.set.err = "Not signed in: " + clean(msg.sess.Identity)
	}
	if !msg.initial {
		if setupapi.Session.Unlocked() {
			setupapi.Session.Relock() // a different profile/role/source is a different target: never carry a write unlock over
			m.toast("setup writes relocked because the session changed", false)
		}
		c := coreOf(msg.cfg)
		if msg.only && m.store != nil {
			if m.savedCore == nil {
				sc := coreOf(m.store.Get())
				m.savedCore = &sc
			}
			m.store.Override(func(s *settings.Settings) { c.apply(s) })
		} else {
			m.savedCore = nil
			m.persist(func(s *settings.Settings) { c.apply(s) })
		}
		if m.running {
			m.stopForSettings()
		} else {
			m.stopRun()
			m.toast("settings applied", false)
		}
		m.accounts, m.accErr = nil, nil
	} else if m.store == nil {
		m.local = msg.cfg
	}
	return m, m.loadAccounts()
}

func (m *Model) stopRun() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.evq != nil {
		m.evq.close()
	}
	m.running = false
	m.drainRun()
}

// drainRun empties the current row channel in the background so modules that
// ignore ctx cancellation never block on a send forever.
func (m *Model) drainRun() {
	if ch := m.runCh; ch != nil {
		m.runCh = nil
		drain(ch)
	}
}

func drain(ch <-chan module.Row) {
	go func() {
		for range ch {
		}
	}()
}

const stoppedMsg = "STOPPED: settings changed (rows are from the previous identity)"

// stopForSettings makes the effect of applying settings on an in-flight run
// explicit instead of letting it silently end with cancellation errors.
func (m *Model) stopForSettings() {
	m.stopRun()
	m.runID++ // late rows/events from the old identity are ignored
	m.stopped = stoppedMsg
	m.st.end = time.Now()
	m.st.inflight = map[string]flight{}
	kept := m.errRows[:0:0]
	for _, r := range m.errRows {
		if r.Err != nil && (errors.Is(r.Err, context.Canceled) || strings.Contains(r.Err.Error(), "context canceled")) {
			continue
		}
		kept = append(kept, r)
	}
	m.errRows = kept
	m.toast(stoppedMsg, true)
}

func (m *Model) onRunStarted(msg runStartedMsg) (tea.Model, tea.Cmd) {
	if msg.id != m.runID || !m.running {
		if msg.ch != nil {
			drain(msg.ch) // superseded run: don't leak a module that ignores ctx
		}
		return m, nil
	}
	switch {
	case msg.err != nil:
		m.stopRun() // cancels ctx, closes the event queue
		m.runErr = msg.err
		m.st.end = time.Now()
	case msg.ch == nil:
		m.finishRun() // nothing to stream: finished with 0 rows
	default:
		m.runCh = msg.ch
		return m, waitRow(msg.id, msg.ch)
	}
	return m, nil
}

// ---- view stack ----

func (m *Model) top() viewKind { return m.stack[len(m.stack)-1] }

func (m *Model) push(v viewKind) {
	m.stack = append(m.stack, v)
	switch v {
	case vSettings:
		m.openSettings()
	case vAccounts:
		m.tabs[tabAccounts] = newTable()
	}
}

func (m *Model) leave(v viewKind) {
	switch v {
	case vResults:
		m.stopRun()
		m.runID++ // ignore stragglers
	case vSettings:
		m.set.err = ""
	case vAccounts:
		m.pendingRun = false
	}
}

func (m *Model) pop() {
	if len(m.stack) > 1 {
		v := m.top()
		m.stack = m.stack[:len(m.stack)-1]
		m.leave(v)
		if m.top() == vHome {
			m.tabs[tabHome].filter, m.tabs[tabHome].cursor = "", 0
		}
	}
}

func (m *Model) resetHome() {
	for len(m.stack) > 1 {
		m.pop()
	}
}

// open pushes v unless it is already the top view.
func (m *Model) open(v viewKind) {
	if m.top() != v {
		m.push(v)
	}
}

// ---- accounts ----

func (m *Model) persistSelection() {
	var keys []string
	live := map[string]bool{}
	for _, a := range m.accounts {
		live[accKey(a)] = true
	}
	for k, v := range m.selected {
		if v && (len(m.accounts) == 0 || live[k]) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	m.persist(func(s *settings.Settings) { s.SelectedAccounts = keys })
}

func (m *Model) countSelected() int {
	n := 0
	for _, a := range m.accounts {
		if m.selected[accKey(a)] {
			n++
		}
	}
	return n
}

func (m *Model) selectedAccounts() []awsx.Account {
	var out []awsx.Account
	for _, a := range m.accounts {
		if m.selected[accKey(a)] {
			out = append(out, a)
		}
	}
	return out
}

// ---- modules / form / run ----

func (m *Model) modByID(id string) module.Module {
	for _, md := range m.modules {
		if md.ID() == id {
			return md
		}
	}
	return nil
}

// sortedMods: favourites first, then category, then name.
func (m *Model) sortedMods() []module.Module {
	fav := m.settings().Favorites
	mods := append([]module.Module(nil), m.modules...)
	sort.SliceStable(mods, func(i, j int) bool {
		fi, fj := contains(fav, mods[i].ID()), contains(fav, mods[j].ID())
		if fi != fj {
			return fi
		}
		if mods[i].Category() != mods[j].Category() {
			return mods[i].Category() < mods[j].Category()
		}
		return mods[i].Name() < mods[j].Name()
	})
	return mods
}

// prepare loads a module's params, prefilled from the last run.
func (m *Model) prepare(md module.Module) {
	m.mod = md
	m.params = md.Params()
	m.values = make([]string, len(m.params))
	last := m.settings().LastParams[md.ID()]
	if md.Category() == "Setup" {
		last = nil // never prefill write actions or a typed confirmation
	}
	for i, p := range m.params {
		m.values[i] = p.Default
		if v, ok := last[p.Key]; ok {
			m.values[i] = v
		}
	}
	m.formIdx, m.formErr = 0, ""
}

// openModule shows the param form (or runs straight away if there are no params).
func (m *Model) openModule(md module.Module) tea.Cmd {
	m.prepare(md)
	m.resetHome()
	if len(m.params) == 0 {
		return m.startRun()
	}
	m.push(vForm)
	return nil
}

func (m *Model) updForm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.pop()
	case "tab", "down":
		m.formIdx = (m.formIdx + 1) % len(m.params)
	case "shift+tab", "up":
		m.formIdx = (m.formIdx + len(m.params) - 1) % len(m.params)
	case "backspace":
		m.values[m.formIdx] = dropLast(m.values[m.formIdx])
	case "ctrl+u":
		m.values[m.formIdx] = ""
	case "ctrl+r":
		for i, p := range m.params {
			m.values[i] = p.Default
		}
		m.formErr = ""
		m.toast("fields reset to their defaults", false)
	case "enter":
		for i, p := range m.params {
			if p.Required && strings.TrimSpace(m.values[i]) == "" {
				m.formIdx = i
				m.formErr = p.Label + " is required - type what to search for"
				return m, nil
			}
		}
		return m, m.startRun()
	default:
		if t, ok := typed(msg); ok {
			m.values[m.formIdx] += t
		}
	}
	return m, nil
}

func (m *Model) startRun() tea.Cmd {
	m.stopRun()
	if m.countSelected() == 0 {
		m.preselectSingle()
	}
	if m.countSelected() == 0 && !m.sess.SingleAccount {
		m.toast("Choose which accounts to search first", true)
		m.pendingRun = true
		m.open(vAccounts)
		return nil
	}
	m.pendingRun = false
	// Unwind to the param form (or home) so esc from the results returns to the
	// questions, not the main menu. A re-run (r) pops the old results first.
	for len(m.stack) > 1 && m.top() != vForm {
		m.pop()
	}
	m.paramVals = map[string]string{}
	for i, p := range m.params {
		m.paramVals[p.Key] = m.values[i]
	}
	id := m.mod.ID()
	vals := map[string]string{}
	for k, v := range m.paramVals {
		vals[k] = v
	}
	setupRun := m.mod.Category() == "Setup"
	if setupRun { // a typed confirmation is single-use: r (re-run) must not replay it
		for i, p := range m.params {
			if p.Key == "confirm" {
				m.values[i] = ""
			}
		}
	}
	m.persist(func(s *settings.Settings) {
		if s.LastParams == nil {
			s.LastParams = map[string]map[string]string{}
		}
		if !setupRun {
			s.LastParams[id] = vals
		}
		rec := []string{id}
		for _, r := range s.Recent {
			if r != id {
				rec = append(rec, r)
			}
		}
		if len(rec) > maxRecent {
			rec = rec[:maxRecent]
		}
		s.Recent = rec
	})
	m.lastRun[id] = time.Now()
	m.rows, m.errRows, m.runErr, m.stopped = nil, nil, nil, ""
	m.showErrs, m.seen = false, map[string]bool{}
	m.tabs[tabResults], m.tabs[tabErrors] = newTable(), newTable()
	m.st = newRunStats()
	m.runID++
	m.push(vResults)
	env := m.env
	env.Accounts = m.selectedAccounts()
	q := newEvQueue()
	m.evq = q
	ctx, cancel := context.WithCancel(context.Background())
	ctx = fanout.WithObserver(ctx, q.push)
	m.cancel = cancel
	m.running = true
	m.tickGen++
	rid, mod, params := m.runID, m.mod, map[string]string{}
	for k, v := range m.paramVals {
		params[k] = v
	}
	// Module.Run may do network work (e.g. region discovery), so it runs off the
	// UI goroutine; esc/ctrl+c cancel ctx immediately, even before Run returns.
	start := func() tea.Msg {
		ch, err := mod.Run(ctx, env, params)
		return runStartedMsg{id: rid, ch: ch, err: err}
	}
	return tea.Batch(start, waitEvents(rid, q), tickCmd(m.tickGen))
}
