package tui

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/sgcooper78/asearch/internal/setupapi"
)

func (m *Model) View() string {
	w, h := max(m.w, 20), max(m.h, 8)
	hdr := m.renderHeader(w, h)
	lines := append([]string{}, hdr...)
	lines = append(lines, m.promptLine(w))
	panelH := max(h-len(lines)-2, 4)
	lines = append(lines, m.renderBody(w, panelH)...)
	lines = append(lines, m.crumbLine(w), m.footerLine(w))
	for i, l := range lines {
		lines[i] = padTo(l, w)
	}
	return strings.Join(lines, "\n")
}

// ---- header ----

func kv(label, value string, w int, vs lipgloss.Style) string {
	l := labelSt.Render(padTo(label+":", 10))
	return l + vs.Render(ansi.Truncate(clean(value), max(w-10, 1), "…"))
}

func (m *Model) renderHeader(w, h int) []string {
	s := m.settings()
	prof := s.Profile
	if prof == "" {
		prof = "(default)"
	}
	regions := "all enabled"
	if len(s.Regions) > 0 {
		regions = strings.Join(s.Regions, ",")
	}
	if m.overridden("profile") {
		prof += " [session]"
	}
	id := m.sess.Identity
	if id == "" {
		id = "-"
	}
	badge := ""
	if setupapi.Session.Unlocked() {
		badge = " " + errSt.Bold(true).Reverse(true).Render(" WRITE UNLOCKED ")
	}
	if h < 16 {
		return []string{padTo(titleSt.Render("asearch ")+badge+" "+dimSt.Render(fmt.Sprintf("%s | %s | %d/%d accounts", prof, s.Role, m.countSelected(), len(m.accounts))), w)}
	}
	acc := fmt.Sprintf("%d/%d selected", m.countSelected(), len(m.accounts))
	if m.accLoading {
		acc += " (loading...)"
	}
	errs := dimSt.Render("errs:0")
	if len(m.errRows) > 0 {
		errs = errSt.Bold(true).Render(fmt.Sprintf("errs:%d", len(m.errRows)))
	}
	status := okSt.Render("idle")
	if m.running {
		status = warnSt.Render(m.spinner(0) + " searching")
	}
	showLogo := w >= 100
	logoW := 0
	if showLogo {
		logoW = 22
	}
	avail := w - logoW
	var out []string
	if avail >= 90 {
		c1 := avail * 55 / 100
		c2 := avail - c1
		sl, sv := m.scopeKV()
		l1 := []string{kv("Profile", prof, c1, valSt), kv("Acct role", s.Role, c1, valSt), kv("Identity", id, c1, valSt), kv("Version", "asearch "+Version, c1, dimSt) + badge}
		l2 := []string{kv(sl, sv, c2, valSt), kv("Regions", regions, c2, valSt), kv("Accounts", acc, c2, valSt), labelSt.Render(padTo("Status:", 10)) + status + "  " + errs}
		for i := range l1 {
			out = append(out, padTo(l1[i], c1)+padTo(l2[i], c2))
		}
	} else {
		out = []string{kv("Profile", prof+" / "+s.Role, avail, valSt) + badge, kv("Identity", id, avail, valSt), kv("Regions", regions+" | "+m.scopeLine(), avail, valSt),
			labelSt.Render(padTo("Accounts:", 10)) + valSt.Render(acc) + "  " + errs + " " + status}
	}
	for i := range out {
		out[i] = padTo(out[i], avail)
		if showLogo {
			out[i] += " " + titleSt.Render(logo[i])
		}
	}
	return out
}

// ---- prompt / guide line ----

func (m *Model) promptLine(w int) string {
	switch m.prompt {
	case pCmd:
		return warnSt.Render(" : ") + m.pbuf + warnSt.Render("▏") + dimSt.Render("  tab completes, up/down recalls, enter runs, esc cancels")
	case pFilter:
		return warnSt.Render(" / ") + m.pbuf + warnSt.Render("▏") + dimSt.Render("  filters live (!text hides matches), enter keeps, esc clears")
	}
	if m.accErr != nil && (m.top() == vHome || m.top() == vAccounts) {
		return " " + errSt.Render(m.guide())
	}
	if m.stopped != "" && m.top() == vResults {
		return " " + warnSt.Render(m.guide())
	}
	return " " + dimSt.Render(m.guide())
}

func (m *Model) accountsErrorLine() string {
	short, tip := friendlyErr(m.accErr)
	s := "Could not list accounts: " + short + "."
	if tip != "" {
		s += " " + tip
	}
	return s + " Press ctrl+r to retry."
}

func (m *Model) guide() string {
	n := m.countSelected()
	if m.accErr != nil && (m.top() == vHome || m.top() == vAccounts) {
		return m.accountsErrorLine()
	}
	switch m.top() {
	case vHome:
		switch {
		case m.oneAccountScope() && m.tabs[tabHome].filter == "":
			return "Step 1 of 2: pick a search, then type your query (type to filter, enter to open). Shortcut: :ec2 web-01"
		case n == 0:
			return "Step 1 of 3: press ctrl+a and tick the accounts you want to search."
		case m.tabs[tabHome].filter != "":
			return "Showing searches that match your text. Press enter to open the highlighted one."
		}
		return fmt.Sprintf("Step 2 of 3: pick a search (type to filter, enter to open). %d accounts will be searched. Shortcut: :ec2 web-01", n)
	case vAccounts:
		return fmt.Sprintf("Choose the accounts to search: space ticks one, ctrl+a ticks all shown, enter confirms. %d selected.", n)
	case vForm:
		if m.oneAccountScope() {
			return "Step 2 of 2: type what to look for, then press enter to search."
		}
		return fmt.Sprintf("Step 3 of 3: type what to look for, then press enter to search %d accounts.", n)
	case vResults:
		if m.stopped != "" {
			return m.stopped + ". Press r to run again with the new settings."
		}
		if m.runErr != nil {
			short, tip := friendlyErr(m.runErr)
			return "The search could not start: " + short + ". " + tip
		}
		if m.running {
			return fmt.Sprintf("Searching %d accounts - results appear below as they are found. esc stops and goes back.", n)
		}
		if m.showErrs {
			if v := m.tv(); v != nil {
				if i, ok := v.src(); ok {
					if _, tip := friendlyErr(m.errRows[i].Err); tip != "" {
						return tip
					}
				}
			}
			return "These targets failed; the rest of the search was unaffected. enter shows the raw error, e returns to results."
		}
		if len(m.rows) == 0 && len(m.errRows) > 0 {
			_, tip := friendlyErr(m.errRows[0].Err)
			return fmt.Sprintf("No results and %d errors. Press e to see them. %s", len(m.errRows), tip)
		}
		if len(m.rows) == 0 {
			return "No matches. Try different text (esc goes back, r runs again)."
		}
		return "Done. enter opens a row, / filters, x exports CSV, r runs again, esc goes back."
	case vDetail:
		return "Details for one row. up/down scrolls, y shows a value, esc goes back."
	case vConnect:
		return "Not signed in: pick a profile, sign in with the command shown, then press r to retry."
	case vSettings:
		return "How the tool connects to AWS. Change a field, then choose Apply (a) to rebuild the session."
	case vPicker:
		return "Choose with up/down and enter (type to filter, esc cancels)."
	}
	return ""
}

// ---- body ----

func (m *Model) renderBody(w, h int) []string {
	if m.help {
		lines := m.helpLines()
		m.helpOff = max(0, min(m.helpOff, len(lines)-(h-2)))
		if m.helpOff < len(lines) {
			lines = lines[m.helpOff:]
		}
		return panel(" "+titleSt.Render("help")+" "+dimSt.Render("(up/down scrolls, esc closes)")+" ", lines, w, h)
	}
	iw, ih := w-2, h-2
	switch m.top() {
	case vForm:
		return panel(m.title(), m.formLines(), w, h)
	case vConnect:
		return panel(m.title(), m.connectLines(), w, h)
	case vSettings:
		var b strings.Builder
		m.viewSettings(&b)
		return panel(m.title(), strings.Split(b.String(), "\n"), w, h)
	case vDetail:
		return panel(m.title(), m.detailLines(iw, ih), w, h)
	case vResults:
		return m.resultsBody(w, h)
	}
	v := m.tv()
	var lines []string
	th := ih
	if m.top() == vHome {
		lines = m.homeBanner()
		th = ih - len(lines)
	}
	empty := "nothing to show"
	switch m.top() {
	case vHome:
		empty = "no search matches that text - clear it with esc"
		if len(m.modules) == 0 {
			empty = "no modules are registered"
		}
	case vAccounts:
		empty = "no accounts match"
		if len(m.accounts) == 0 {
			empty = "no accounts found"
		}
		if m.accLoading {
			empty = "loading accounts..."
		} else if m.accErr != nil {
			empty = m.accountsErrorLine()
		}
	}
	lines = append(lines, renderTable(v.t, v.cols, v.rows, v.vis, iw, th, m.rowStyle(v.id), empty)...)
	if (m.top() == vHome && len(m.modules) == 0) || (m.top() == vAccounts && len(m.accounts) == 0 && !m.accLoading && m.accErr == nil) {
		lines = append(lines, "")
		for _, p := range scopeEmptyLines() {
			for _, l := range strings.Split(ansi.Wrap(p, max(iw-2, 10), ""), "\n") {
				lines = append(lines, " "+dimSt.Render(l))
			}
		}
	}
	return panel(m.title(), lines, w, h)
}

func (m *Model) rowStyle(id tabID) func(int) *lipgloss.Style {
	switch id {
	case tabErrors:
		return func(int) *lipgloss.Style { return &errSt }
	case tabAccounts:
		return func(i int) *lipgloss.Style {
			if m.selected[accKey(m.accounts[i])] {
				return &okSt
			}
			return nil
		}
	}
	return nil
}

func (m *Model) homeBanner() []string {
	n := m.countSelected()
	if m.oneAccountScope() {
		f := m.tabs[tabHome].filter
		return []string{
			" " + step2(1, "Pick a search") + dimSt.Render("  >  ") + step2(2, "Type your query") + dimSt.Render("   (ctrl+a shows the account)"),
			" " + labelSt.Render("Find: ") + valSt.Render(f) + warnSt.Render("▏") + dimSt.Render(" type to filter the list below"),
			"",
		}
	}
	step := func(i int, done bool, txt string) string {
		mark := dimSt.Render(fmt.Sprintf("%d ", i))
		switch {
		case done:
			mark = okSt.Render("✓ ")
			txt = okSt.Render(txt)
		case (i == 1 && n == 0) || (i == 2 && n > 0):
			mark = warnSt.Render(fmt.Sprintf("%d ", i))
			txt = warnSt.Render(txt)
		default:
			txt = dimSt.Render(txt)
		}
		return mark + txt
	}
	acc := "Choose accounts (ctrl+a)"
	if n > 0 {
		acc = fmt.Sprintf("%d of %d accounts chosen (ctrl+a to change)", n, len(m.accounts))
	}
	f := m.tabs[tabHome].filter
	return []string{
		" " + step(1, n > 0, acc) + dimSt.Render("  >  ") + step(2, false, "Pick a search") + dimSt.Render("  >  ") + step(3, false, "Type your query"),
		" " + labelSt.Render("Find: ") + valSt.Render(f) + warnSt.Render("▏") + dimSt.Render(" type to filter the list below"),
		"",
	}
}

func step2(i int, txt string) string {
	if i == 1 {
		return warnSt.Render("1 " + txt)
	}
	return dimSt.Render("2 " + txt)
}

func (m *Model) title() string {
	t := func(name, ctx string, cnt string) string {
		s := " " + valSt.Render(name)
		if ctx != "" {
			s += labelSt.Render("(" + clean(ctx) + ")")
		}
		if cnt != "" {
			s += warnSt.Render("[" + cnt + "]")
		}
		return s + " "
	}
	count := func(v *tview) string {
		if v.t.filter != "" {
			return fmt.Sprintf("%d/%d", len(v.vis), len(v.rows))
		}
		return fmt.Sprint(len(v.rows))
	}
	v := m.tv()
	switch m.top() {
	case vHome:
		ctx := "all searches"
		if v.t.filter != "" {
			ctx = v.t.filter
		}
		return t("modules", ctx, count(v))
	case vAccounts:
		return t("accounts", fmt.Sprintf("%d selected", m.countSelected()), count(v))
	case vPicker:
		return t(m.pickKind+"s", "", count(v))
	case vForm:
		return t(m.mod.ID(), "search form", "")
	case vSettings:
		return t("settings", "", "")
	case vConnect:
		return t("get connected", "", "")
	case vDetail:
		return t("detail", accName(m.detailRow.Account), "")
	case vResults:
		ctx := ""
		if len(m.params) > 0 {
			ctx = m.paramVals[m.params[0].Key]
		}
		if v.t.filter != "" {
			ctx += " /" + v.t.filter
		}
		name := m.mod.ID()
		if m.showErrs {
			name = "errors"
		}
		s := t(name, ctx, count(v))
		if m.running {
			s = strings.TrimRight(s, " ") + " " + warnSt.Render(m.spinner(0)) + " "
		}
		if m.stopped != "" {
			s = strings.TrimRight(s, " ") + " " + warnSt.Render("STOPPED: settings changed") + " "
		}
		return s
	}
	return ""
}

func (m *Model) resultsBody(w, h int) []string {
	iw := w - 2
	ah := 1
	switch m.actSize {
	case 1:
		ah = min(10, h/2)
	case 2:
		ah = h * 2 / 3
	}
	if ah < 5 {
		ah = 1
	}
	th := h - ah
	if th < 5 {
		th, ah = h, 0
	}
	v := m.tv()
	empty := "no results yet"
	if !m.running {
		empty = "no results"
	}
	if v.t.filter != "" {
		empty = "nothing matches the filter - esc clears it"
	}
	if m.showErrs {
		empty = "no errors"
	}
	tl := renderTable(v.t, v.cols, v.rows, v.vis, iw, th-2, m.rowStyle(v.id), empty)
	if m.runErr != nil {
		short, tip := friendlyErr(m.runErr)
		tl = []string{"", " " + errSt.Bold(true).Render(ansi.Truncate("The search could not run: "+short, max(iw-2, 1), "…"))}
		if tip != "" {
			tl = append(tl, " "+ansi.Truncate(tip, max(iw-2, 1), "…"))
		}
		tl = append(tl, " "+dimSt.Render(ansi.Truncate(clean(m.runErr.Error()), max(iw-2, 1), "…")))
	}
	out := panel(m.title(), tl, w, th)
	switch {
	case ah >= 5:
		out = append(out, panel(m.activityTitle(), m.activityLines(iw, ah-2), w, ah)...)
	case ah == 1:
		bar, cnt := m.progressLines(iw)
		out = append(out, padTo(" "+m.summaryLine()+"  "+bar+"  "+cnt, w))
	}
	return out
}

// ---- form / detail ----

func (m *Model) formLines() []string {
	lines := []string{"", " " + titleSt.Render(m.mod.Name()) + "  " + dimSt.Render(clean(m.mod.Description())), ""}
	for i, p := range m.params {
		label := p.Label
		if p.Required {
			label += " *"
		}
		v := m.values[i]
		lbl := labelSt.Render(label + ": ")
		if i == m.formIdx {
			v += "▏"
			lbl = curSt.Render(label + ":")
			lbl += " "
		}
		lines = append(lines, " "+lbl+valSt.Render(v))
		if p.Help != "" {
			lines = append(lines, "   "+dimSt.Render(clean(p.Help)))
		}
	}
	lines = append(lines, "", " "+dimSt.Render("ctrl+u clears this field; ctrl+r resets every field to its default"))
	if m.formErr != "" {
		lines = append(lines, "", " "+errSt.Render(m.formErr))
	}
	return lines
}

var kvRe = regexp.MustCompile(`^(\s*)([A-Za-z0-9_ ./()-]{1,40}):(\s.*)?$`)

func colorValue(v string) string {
	l := strings.ToLower(strings.TrimSpace(v))
	switch {
	case l == "false" || strings.Contains(l, "inactive") || strings.Contains(l, "disabled") || strings.Contains(l, "denied") || strings.Contains(l, "error"):
		return errSt.Render(v)
	case l == "true" || l == "active" || strings.Contains(l, "enabled") || l == "ok":
		return okSt.Render(v)
	}
	return valSt.Render(v)
}

func (m *Model) detailText() string {
	r := m.detailRow
	if m.detailIsErr {
		short, tip := friendlyErr(r.Err)
		s := fmt.Sprintf("Account: %s\nAccount ID: %s\nWhat happened: %s\n", r.Account.Name, r.Account.ID, short)
		if tip != "" {
			s += "How to fix: " + tip + "\n"
		}
		return s + "\nRaw error:\n  " + r.Err.Error()
	}
	if r.Detail != "" && !m.detailPlain {
		return r.Detail
	}
	cols := m.mod.Columns()
	l := []string{"Account: " + accName(r.Account)}
	for i, c := range r.Cells {
		name := ""
		if i < len(cols) {
			name = cols[i]
		}
		if m.detailPlain {
			l = append(l, name+"\t"+c)
		} else {
			l = append(l, name+": "+c)
		}
	}
	if m.detailPlain {
		l[0] = "Account\t" + accName(r.Account)
	}
	return strings.Join(l, "\n")
}

func (m *Model) detailLines(w, h int) []string {
	all := strings.Split(m.detailText(), "\n")
	m.detailOff = max(0, min(m.detailOff, len(all)-h))
	end := min(len(all), m.detailOff+h)
	var out []string
	for _, l := range all[m.detailOff:end] {
		l = strings.ReplaceAll(clean(l), "\t", "  ")
		if m.detailPlain {
			out = append(out, " "+l)
			continue
		}
		if mm := kvRe.FindStringSubmatch(l); mm != nil {
			if strings.TrimSpace(mm[3]) == "" {
				out = append(out, " "+mm[1]+warnSt.Render(mm[2]+":"))
			} else {
				out = append(out, " "+mm[1]+labelSt.Render(mm[2]+":")+colorValue(mm[3]))
			}
			continue
		}
		out = append(out, " "+l)
	}
	return out
}

// ---- footer ----

type hint struct{ key, desc string }

func (m *Model) hints() []hint {
	if m.prompt != pNone {
		return []hint{{"enter", "run/keep"}, {"esc", "cancel"}, {"tab", "complete"}}
	}
	switch m.top() {
	case vHome:
		return []hint{{"type", "find a search"}, {"↑↓", "move"}, {"enter", "open"}, {"ctrl+a", "accounts"}, {"ctrl+f", "favourite"}, {"ctrl+s", "settings"}, {":", "command"}, {"?", "help"}}
	case vAccounts:
		return []hint{{"type", "filter"}, {"space", "tick"}, {"ctrl+a", "tick all"}, {"enter", "confirm"}, {"ctrl+r", "refresh"}, {"esc", "back"}, {"?", "help"}}
	case vForm:
		return []hint{{"enter", "search"}, {"tab", "next field"}, {"ctrl+u", "clear"}, {"ctrl+r", "reset to defaults"}, {"esc", "back"}}
	case vResults:
		return []hint{{"enter", "detail"}, {"/", "filter"}, {"e", "errors"}, {"v", "activity size"}, {"r", "re-run"}, {"x", "csv"}, {"<>", "sort"}, {"esc", "back"}, {"?", "help"}}
	case vDetail:
		return []hint{{"↑↓", "scroll"}, {"y", "cell"}, {"x", "csv"}, {"X", "json"}, {"esc", "back"}}
	case vSettings:
		return []hint{{"↑↓", "move"}, {"enter", "edit"}, {"a", "apply+save"}, {"u", "this session only"}, {"esc", "back"}}
	case vConnect:
		return []hint{{"↑↓", "profile"}, {"enter", "use it"}, {"r", "retry"}, {"ctrl+s", "settings"}, {"esc", "back"}}
	case vPicker:
		return []hint{{"type", "filter"}, {"enter", "choose"}, {"esc", "cancel"}}
	}
	return nil
}

func (m *Model) footerLine(w int) string {
	if m.status != "" {
		st := okSt
		if m.statErr {
			st = errSt
		}
		return " " + st.Render(ansi.Truncate(clean(m.status), w-2, "…"))
	}
	var parts []string
	for _, h := range m.hints() {
		parts = append(parts, keySt.Render("<"+h.key+">")+dimSt.Render(" "+h.desc))
	}
	return " " + ansi.Truncate(strings.Join(parts, "  "), w-2, "…")
}

func (m *Model) crumbs() []string {
	c := []string{"Home"}
	for _, v := range m.stack[1:] {
		switch v {
		case vAccounts:
			c = append(c, "Accounts")
		case vForm:
			c = append(c, m.mod.Category(), m.mod.ID())
		case vResults:
			c = append(c, m.mod.Category(), m.mod.ID())
		case vDetail:
			c = append(c, "Detail")
		case vSettings:
			c = append(c, "Settings")
		case vConnect:
			c = append(c, "Get connected")
		case vPicker:
			c = append(c, m.pickKind)
		}
	}
	// de-duplicate consecutive repeats (form + results of the same module)
	var out []string
	for _, x := range c {
		if len(out) == 0 || out[len(out)-1] != x {
			out = append(out, x)
		}
	}
	return out
}

func (m *Model) crumbLine(w int) string {
	c := m.crumbs()
	var parts []string
	for i, x := range c {
		st := crumbSt
		if i == len(c)-1 {
			st = crumbHi
		}
		parts = append(parts, st.Render(" "+x+" "))
	}
	return strings.Join(parts, dimSt.Render(">"))
}

// ---- help ----

func (m *Model) helpLines() []string {
	sec := func(name string) string { return " " + hdrSt.Render(name) }
	row := func(k, d string) string { return "   " + keySt.Render(padTo(k, 16)) + dimSt.Render(d) }
	return []string{
		sec("The 3 steps (2 when only one account is in scope)"),
		row("scope", "management account = many member accounts; single account = just the one you are signed in to"),
		row("1. accounts", "ctrl+a opens the account table: tick the accounts to search, enter confirms (ctrl+a there ticks all)"),
		row("2. a search", "on Home just start typing to filter the list, then enter opens it"),
		row("3. your query", "type what to look for and press enter; results stream in live"),
		"",
		sec("Everywhere"),
		row(":", "command line (see below)"),
		row("?", "this help"),
		row("esc", "go back one level / clear a filter (never quits)"),
		row("ctrl+a", "accounts"),
		row("ctrl+s", "settings (profile, role, source, regions, concurrency)"),
		row("ctrl+r", "refresh the account list"),
		row("ctrl+c", "quit"),
		"",
		sec("Home (searches)"),
		row("type", "filter searches by name, id, category or description (!text hides matches)"),
		row("\\ or ctrl+v", "type the next key literally in a filter (to filter on ':' or '?')"),
		row("up/down", "move (the list scrolls with the cursor)"),
		row("[ and ]", "jump to the previous / next category"),
		row("enter", "open the search (form, or runs directly if it has no inputs)"),
		row("ctrl+f", "favourite / unfavourite (favourites sort first)"),
		"",
		sec("Accounts / pickers"),
		row("type", "filter"),
		row("space", "tick or untick the account under the cursor"),
		row("ctrl+a", "tick or untick every account shown"),
		row("enter", "confirm (ticks the cursor row if nothing is ticked)"),
		"",
		sec("Form"),
		row("tab/shift+tab", "next / previous field"),
		row("enter", "run the search"),
		row("ctrl+u", "clear the field"),
		"",
		sec("Results (table + live activity)"),
		row("up/down j/k", "move; pgup/pgdn, g/G jump"),
		row("h/l", "choose the column used by y"),
		row("enter or d", "open the row detail; c shows copy-friendly text"),
		row("/", "filter rows (substring, case-insensitive; !text inverts); esc clears"),
		row("< >", "move the sort column; S reverses"),
		row("e", "toggle the errors table (with plain-language fixes)"),
		row("v", "cycle the activity panel: summary / normal / large"),
		row("r", "run the search again"),
		row("x / X", "export CSV / JSON to the current directory"),
		row("y", "show the selected cell in the status line"),
		row("f", "favourite this search; a accounts; s settings; R refresh accounts"),
		"",
		sec("Detail"),
		row("up/down pgup/pgdn", "scroll; g/G top/bottom"),
		row("y x X", "show cell, export CSV, export JSON"),
		"",
		sec("Settings"),
		row("enter", "edit the field; left/right toggles the source; +/- concurrency"),
		row("a", "apply and rebuild the session"),
		"",
		sec("Every option can be changed here (no command-line flags needed)"),
		row("--profile", "settings screen or :profile [name]"),
		row("--role", "settings screen or :role <name>"),
		row("--source/--account/--org", "settings screen, :source [auto|org|account|profiles], :account, :org"),
		row("regions, concurrency", "settings screen or :region [list|all]"),
		row("a / ctrl+s (settings)", "Apply & save as default (written to the settings file)"),
		row("u (settings)", "Use for this session only (not saved; marked [session only])"),
		row(":save", "save the current effective values as your defaults"),
		row("Get connected", "shown when sign-in fails: pick a profile, copy the sign-in command, press r to retry"),
		row("form: ctrl+u / ctrl+r", "clear a field / reset all fields to defaults (last values are prefilled)"),
		"",
		sec("Commands (press : first)"),
		row(":<search> [text]", ":ec2 web-01 runs ec2 search directly; text fills the first required input"),
		row("", "quote text with spaces: :ec2 \"web 01\""),
		row(":module <id> [text]", "run a search by exact id (also :module:<id>), even if a command has that name"),
		row("", "any unique prefix of a search id or name works (:s3, :iam, :sg, :key)"),
		row(":profile [name]", "switch AWS profile (alias :ctx); no name opens a picker"),
		row(":role [name]", "role assumed in member accounts"),
		row(":source [auto|org|account|profiles]", "where accounts come from"),
		row(":account  :org", "shorthand for :source account / :source org"),
		row(":region [r1,r2|all]", "regions to search"),
		row(":accounts", "account table (alias :acct)"),
		row(":settings  :refresh", "settings screen; reload accounts"),
		row(":export", "write CSV of the current results"),
		row(":home  :help  :quit", "back to Home; this help; quit (alias :q)"),
		row("tab / up / down", "complete a name / recall earlier commands (this session)"),
	}
}
