package tui

import (
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

type promptMode int

const (
	pNone promptMode = iota
	pCmd
	pFilter
)

func (m *Model) openPrompt(p promptMode, text string) {
	m.prompt, m.pbuf, m.histIdx = p, text, len(m.history)
}

func (m *Model) updPrompt(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	s := msg.String()
	if m.prompt == pFilter {
		v := m.tv()
		if v == nil {
			m.prompt = pNone
			return m, nil
		}
		switch s {
		case "esc":
			v.t.filter, v.t.cursor = "", 0
			m.prompt = pNone
		case "enter":
			m.prompt = pNone
		case "backspace":
			m.pbuf = dropLast(m.pbuf)
		default:
			if t, ok := typed(msg); ok {
				m.pbuf += t
			}
		}
		if m.prompt == pFilter {
			v.t.filter, v.t.cursor = m.pbuf, 0
		}
		return m, nil
	}
	switch s {
	case "esc":
		m.prompt = pNone
	case "enter":
		line := m.pbuf
		m.prompt = pNone
		return m, m.execCommand(line)
	case "backspace":
		if m.pbuf == "" {
			m.prompt = pNone
		}
		m.pbuf = dropLast(m.pbuf)
	case "ctrl+u":
		m.pbuf = ""
	case "tab":
		m.complete()
	case "up":
		if m.histIdx > 0 {
			m.histIdx--
			m.pbuf = m.history[m.histIdx]
		}
	case "down":
		if m.histIdx < len(m.history)-1 {
			m.histIdx++
			m.pbuf = m.history[m.histIdx]
		} else {
			m.histIdx, m.pbuf = len(m.history), ""
		}
	default:
		if t, ok := typed(msg); ok {
			m.pbuf += t
		}
	}
	return m, nil
}

// ---- command resolution ----

type target struct {
	builtin string
	mod     module.Module
}

func (t target) label() string {
	if t.mod != nil {
		return t.mod.ID()
	}
	return t.builtin
}

type candidate struct {
	word string
	t    target
}

var builtinWords = map[string]string{
	"ctx": "profile", "profile": "profile", "role": "role", "source": "source",
	"account": "account", "org": "org", "save": "save",
	"region": "region", "acct": "accounts", "accounts": "accounts", "settings": "settings",
	"refresh": "refresh", "export": "export", "help": "help", "home": "home",
	"q": "quit", "quit": "quit",
	"unlock-setup": "unlock-setup", "lock-setup": "lock-setup",
}

func (m *Model) candidates() []candidate {
	var out []candidate
	for w, b := range builtinWords {
		out = append(out, candidate{w, target{builtin: b}})
	}
	for _, md := range m.modules {
		t := target{mod: md}
		out = append(out, candidate{strings.ToLower(md.ID()), t})
		nm := strings.ToLower(md.Name())
		out = append(out, candidate{strings.ReplaceAll(nm, " ", ""), t})
		out = append(out, candidate{strings.ReplaceAll(nm, " ", "-"), t})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].word < out[j].word })
	return out
}

// resolve finds the command or module for name: exact match first, then a
// unique prefix. On failure errMsg explains why.
func (m *Model) resolve(name string) (target, string) {
	name = strings.ToLower(name)
	cands := m.candidates()
	for _, c := range cands { // builtins sort alongside modules; prefer builtin on exact ties
		if c.word == name && c.t.mod == nil {
			return c.t, ""
		}
	}
	for _, c := range cands {
		if c.word == name {
			return c.t, ""
		}
	}
	seen := map[string]target{}
	for _, c := range cands {
		if strings.HasPrefix(c.word, name) && c.word != "unlock-setup" { // a write unlock is never reached by prefix
			seen[c.t.label()] = c.t
		}
	}
	if len(seen) > 1 { // :acc keeps meaning :accounts; the source shorthands need the full word
		delete(seen, "account")
		if _, ok := seen["org"]; ok && len(seen) > 1 {
			delete(seen, "org")
		}
	}
	switch len(seen) {
	case 0:
		return target{}, "unknown command: " + name + " (press ? for help)"
	case 1:
		for _, t := range seen {
			return t, ""
		}
	}
	var l []string
	for k := range seen {
		l = append(l, k)
	}
	sort.Strings(l)
	return target{}, "ambiguous command '" + name + "': " + strings.Join(l, ", ")
}

func (m *Model) complete() {
	m.pbuf = strings.TrimPrefix(m.pbuf, ":")
	if i := strings.IndexByte(m.pbuf, ' '); i >= 0 {
		if first, rest := strings.ToLower(m.pbuf[:i]), m.pbuf[i+1:]; m.profiles != nil {
			if t, err := m.resolve(first); err == "" && t.builtin == "profile" {
				var hits []string
				for _, p := range m.profiles() {
					if strings.HasPrefix(p, rest) {
						hits = append(hits, p)
					}
				}
				if len(hits) == 1 {
					m.pbuf = m.pbuf[:i+1] + hits[0]
				} else if len(hits) > 1 {
					m.toast(strings.Join(hits, "  "), false)
				}
			}
		}
		return
	}
	prefix := strings.ToLower(m.pbuf)
	set := map[string]bool{}
	for _, c := range m.candidates() {
		if strings.HasPrefix(c.word, prefix) {
			set[c.word] = true
		}
	}
	var hits []string
	for w := range set {
		hits = append(hits, w)
	}
	sort.Strings(hits)
	switch len(hits) {
	case 0:
	case 1:
		m.pbuf = hits[0] + " "
	default:
		lcp := hits[0]
		for _, h := range hits[1:] {
			for !strings.HasPrefix(h, lcp) {
				lcp = lcp[:len(lcp)-1]
			}
		}
		m.pbuf = lcp
		m.toast(strings.Join(hits, "  "), false)
	}
}

func (m *Model) execCommand(line string) tea.Cmd {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), ":"))
	if line == "" {
		return nil
	}
	m.history = append(m.history, line)
	name, arg := line, ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		name, arg = line[:i], strings.TrimSpace(line[i+1:])
	}
	arg = unquoteArg(arg)
	// Explicit module addressing: ":module:<id> [text]" or ":module <id> [text]"
	// always reaches the module, even when a builtin has the same word.
	ln := strings.ToLower(name)
	var wantID string
	explicit := false
	switch {
	case strings.HasPrefix(ln, "module:"), strings.HasPrefix(ln, "mod:"):
		explicit = true
		wantID = name[strings.IndexByte(name, ':')+1:]
	case ln == "module" || ln == "mod":
		explicit = true
		wantID, arg = arg, ""
		if i := strings.IndexAny(wantID, " \t"); i >= 0 {
			wantID, arg = wantID[:i], unquoteArg(strings.TrimSpace(wantID[i+1:]))
		}
	}
	if explicit {
		for _, md := range m.modules {
			if strings.EqualFold(md.ID(), wantID) {
				return m.runModuleCmd(md, arg)
			}
		}
		m.toast("no module with id '"+wantID+"' (press ? for help)", true)
		return nil
	}
	t, errMsg := m.resolve(name)
	if errMsg != "" {
		m.toast(errMsg, true)
		return nil
	}
	if t.mod != nil {
		return m.runModuleCmd(t.mod, arg)
	}
	cmd := m.runBuiltin(builtinWords[t.builtin], arg)
	if md := m.modByID(strings.ToLower(name)); md != nil && cmd == nil && m.status == "" {
		m.toast("':"+strings.ToLower(name)+"' ran the built-in command; use ':module "+md.ID()+"' for the search of that name", false)
	}
	return cmd
}

// unquoteArg strips one pair of surrounding double quotes ("a b" -> a b).
func unquoteArg(a string) string {
	if len(a) >= 2 && a[0] == '"' && a[len(a)-1] == '"' {
		return strings.ReplaceAll(a[1:len(a)-1], `\"`, `"`)
	}
	return a
}

// runModuleCmd runs md with arg bound to its first required parameter
// (other params from the last run or defaults). The form only appears if a
// required parameter is still empty.
func (m *Model) runModuleCmd(md module.Module, arg string) tea.Cmd {
	m.prepare(md)
	if arg != "" && len(m.params) > 0 {
		idx := 0
		for i, p := range m.params {
			if p.Required {
				idx = i
				break
			}
		}
		m.values[idx] = arg
	}
	m.resetHome()
	for i, p := range m.params {
		if p.Required && strings.TrimSpace(m.values[i]) == "" {
			m.formIdx = i
			m.push(vForm)
			return nil
		}
	}
	if len(m.params) > 0 {
		m.push(vForm) // so esc from the results returns to the questions
		if md.Category() == "Setup" {
			return nil // Setup always shows its form: never run (or write) straight from a command
		}
	}
	return m.startRun()
}

func (m *Model) runBuiltin(name, arg string) tea.Cmd {
	switch name {
	case "quit":
		m.stopRun()
		return tea.Quit
	case "help":
		m.help, m.helpOff = true, 0
	case "home":
		m.resetHome()
	case "settings":
		m.open(vSettings)
	case "accounts":
		m.open(vAccounts)
	case "refresh":
		return m.refreshCmd()
	case "export":
		m.exportCSV()
	case "profile":
		if arg == "" {
			items := []string{"(default chain)"}
			if m.profiles != nil {
				items = append(items, m.profiles()...)
			}
			m.openPicker("profile", items)
			return nil
		}
		return m.pickChosen("profile", arg)
	case "role":
		if arg == "" {
			m.toast("role: "+m.settings().Role+"   (change with :role <name>)", false)
			return nil
		}
		return m.applyCfg(func(s *settings.Settings) { s.Role = arg }, "role "+arg)
	case "unlock-setup":
		// In-memory only for this process; never written to settings.
		setupapi.Session.Unlock()
		m.toast("WRITE UNLOCKED for this session: Setup apply/remove can now change AWS (still needs preview + typed confirmation). :lock-setup to relock.", true)
	case "lock-setup":
		setupapi.Session.Relock()
		m.toast("setup writes locked", false)
	case "save":
		m.saveCurrent()
	case "account":
		return m.pickChosen("source", "account")
	case "org":
		return m.pickChosen("source", "org")
	case "source":
		if arg == "" {
			m.openPicker("source", sourceChoices)
			return nil
		}
		return m.pickChosen("source", arg)
	case "region":
		if arg == "" {
			r := "all enabled"
			if g := m.settings().Regions; len(g) > 0 {
				r = strings.Join(g, ",")
			}
			m.toast("regions: "+r+"   (change with :region us-east-1,eu-west-1 or :region all)", false)
			return nil
		}
		var regs []string
		if !strings.EqualFold(arg, "all") {
			var err error
			if regs, err = parseRegions(arg); err != nil {
				m.toast(err.Error(), true)
				return nil
			}
		}
		return m.applyCfg(func(s *settings.Settings) { s.Regions = regs }, "regions")
	}
	return nil
}

func (m *Model) openPicker(kind string, items []string) {
	m.pickKind, m.pickItems = kind, items
	m.tabs[tabPicker] = newTable()
	m.push(vPicker)
}

func (m *Model) pickChosen(kind, item string) tea.Cmd {
	switch kind {
	case "profile":
		p := item
		if p == "(default chain)" || p == "-" || strings.EqualFold(p, "default") {
			p = ""
		}
		return m.applyCfg(func(s *settings.Settings) { s.Profile = p }, "profile "+item)
	case "source":
		item = strings.ToLower(strings.TrimSpace(item))
		if !validSource(item) {
			m.toast("source must be auto, org, account or profiles", true)
			return nil
		}
		return m.applyCfg(func(s *settings.Settings) { s.Source = item }, "source "+item)
	}
	return nil
}

// applyCfg rebuilds the session with a modified copy of the settings.
func (m *Model) applyCfg(fn func(*settings.Settings), what string) tea.Cmd {
	cfg := m.settings()
	cfg.Regions = append([]string(nil), cfg.Regions...)
	fn(&cfg)
	if cfg.Source == "org" && strings.TrimSpace(cfg.Role) == "" {
		m.toast("a role is required when the account source is org (:role <name>)", true)
		return nil
	}
	if m.build == nil {
		m.persist(func(s *settings.Settings) {
			s.Profile, s.Role, s.Source, s.Regions = cfg.Profile, cfg.Role, cfg.Source, cfg.Regions
		})
		m.toast("saved "+what+" (no session builder configured)", false)
		return nil
	}
	m.toast("switching "+what+"...", false)
	return m.buildCmd(cfg, false)
}
