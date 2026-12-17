package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/report"
	"github.com/sgcooper78/asearch/internal/settings"
)

// tview is a snapshot of the table on screen.
type tview struct {
	id   tabID
	t    *table
	cols []string
	rows [][]string
	vis  []int
}

// src returns the source index under the cursor.
func (v *tview) src() (int, bool) {
	if len(v.vis) == 0 {
		return 0, false
	}
	return v.vis[clamp(v.t.cursor, len(v.vis))], true
}

func (m *Model) curTab() (tabID, bool) {
	switch m.top() {
	case vHome:
		return tabHome, true
	case vAccounts:
		return tabAccounts, true
	case vPicker:
		return tabPicker, true
	case vResults:
		if m.showErrs {
			return tabErrors, true
		}
		return tabResults, true
	}
	return 0, false
}

func (m *Model) tv() *tview {
	id, ok := m.curTab()
	if !ok {
		return nil
	}
	v := &tview{id: id, t: &m.tabs[id]}
	switch id {
	case tabHome:
		v.cols = []string{"", "NAME", "ID", "CATEGORY", "DESCRIPTION", "LAST RUN"}
		rec := m.settings().Recent
		fav := m.settings().Favorites
		for _, md := range m.sortedMods() {
			star := ""
			if contains(fav, md.ID()) {
				star = "★"
			}
			last := "-"
			if t, ok := m.lastRun[md.ID()]; ok {
				last = fmtDur(time.Since(t).Truncate(time.Second)) + " ago"
			} else if contains(rec, md.ID()) {
				last = "earlier"
			}
			v.rows = append(v.rows, []string{star, md.Name(), md.ID(), md.Category(), md.Description(), last})
		}
	case tabAccounts:
		v.cols = []string{"", "NAME", "ID", "EMAIL", "PROFILE"}
		for _, a := range m.accounts {
			mark := "[ ]"
			if m.selected[accKey(a)] {
				mark = "[x]"
			}
			v.rows = append(v.rows, []string{mark, a.Name, a.ID, a.Email, a.Profile})
		}
	case tabResults:
		v.cols = []string{"ACCOUNT"}
		for _, c := range m.mod.Columns() {
			v.cols = append(v.cols, strings.ToUpper(c))
		}
		for _, r := range m.rows {
			v.rows = append(v.rows, append([]string{accName(r.Account)}, pad(r.Cells, len(v.cols)-1)...))
		}
	case tabErrors:
		v.cols = []string{"ACCOUNT", "WHAT HAPPENED", "HOW TO FIX"}
		for _, r := range m.errRows {
			s, e := friendlyErr(r.Err)
			v.rows = append(v.rows, []string{accName(r.Account), s, e})
		}
	case tabPicker:
		v.cols = []string{strings.ToUpper(m.pickKind)}
		for _, it := range m.pickItems {
			v.rows = append(v.rows, []string{it})
		}
	}
	v.vis = v.t.visible(v.rows)
	return v
}

func pad(c []string, n int) []string {
	out := make([]string, n)
	copy(out, c)
	return out
}

// typeFilter views treat printable keys as a live search box.
func (m *Model) typeFilter() bool {
	switch m.top() {
	case vHome, vAccounts, vPicker:
		return true
	}
	return false
}

func (m *Model) onKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	s := msg.String()
	if s == "ctrl+c" {
		m.stopRun()
		return m, tea.Quit
	}
	m.status = ""
	if m.help {
		switch s {
		case "up", "k":
			m.helpOff = max(0, m.helpOff-1)
		case "down", "j":
			m.helpOff++
		case "pgup":
			m.helpOff = max(0, m.helpOff-10)
		case "pgdown":
			m.helpOff += 10
		case "esc", "?", "q", "enter":
			m.help = false
		}
		return m, nil
	}
	if m.prompt != pNone {
		return m.updPrompt(msg)
	}
	top := m.top()
	if top == vForm {
		return m.updForm(msg)
	}
	if top == vSettings && m.set.mode != modeNav {
		return m.updSettings(msg)
	}
	if m.typeFilter() {
		if m.litNext {
			// "\" or ctrl+v escaped the next key so ':' and '?' can be filtered on.
			m.litNext = false
			if t, ok := typed(msg); ok {
				if v := m.tv(); v != nil {
					v.t.filter += t
					v.t.cursor = 0
				}
				return m, nil
			}
		} else if s == "\\" || s == "ctrl+v" {
			m.litNext = true
			return m, nil
		}
	}
	if top == vConnect && (s == "ctrl+r" || s == "r" || s == "enter" || s == "up" || s == "down" || s == "j" || s == "k") {
		return m.updConnect(msg)
	}
	switch s {
	case ":":
		m.openPrompt(pCmd, "")
		return m, nil
	case "?":
		m.help, m.helpOff = true, 0
		return m, nil
	case "ctrl+r":
		return m, m.refreshCmd()
	case "esc":
		return m.onEsc()
	}
	if top == vSettings {
		return m.updSettings(msg)
	}
	if s == "ctrl+s" {
		m.open(vSettings)
		return m, nil
	}
	if s == "ctrl+a" && top != vAccounts {
		m.open(vAccounts)
		return m, nil
	}
	if m.typeFilter() {
		if cmd, done := m.updTypeFilter(msg); done {
			return m, cmd
		}
	} else if top == vResults || top == vDetail {
		switch s {
		case "a":
			m.open(vAccounts)
			return m, nil
		case "s":
			m.open(vSettings)
			return m, nil
		case "R":
			return m, m.refreshCmd()
		case "x":
			m.exportCSV()
			return m, nil
		case "X":
			m.exportJSONRows()
			return m, nil
		}
	}
	switch top {
	case vResults:
		return m.updResults(msg)
	case vDetail:
		return m.updDetail(msg)
	}
	return m, nil
}

func (m *Model) onEsc() (tea.Model, tea.Cmd) {
	if v := m.tv(); v != nil && v.t.filter != "" {
		v.t.filter, v.t.cursor = "", 0
		return m, nil
	}
	if m.top() == vResults && m.showErrs {
		m.showErrs = false
		return m, nil
	}
	m.pop()
	return m, nil
}

// updTypeFilter handles the search-as-you-type views (home, accounts, picker).
func (m *Model) updTypeFilter(msg tea.KeyMsg) (tea.Cmd, bool) {
	v := m.tv()
	s := msg.String()
	ncol := len(v.cols)
	if v.t.nav(s, len(v.vis), ncol, false) {
		return nil, true
	}
	switch s {
	case "backspace":
		v.t.filter = dropLast(v.t.filter)
		v.t.cursor = 0
		return nil, true
	case "ctrl+u":
		v.t.filter, v.t.cursor = "", 0
		return nil, true
	}
	src, ok := v.src()
	switch m.top() {
	case vHome:
		switch s {
		case "[", "]":
			if !m.litNext {
				m.jumpCategory(v, s == "]")
				return nil, true
			}
		case "enter":
			if ok {
				md := m.sortedMods()[src]
				return m.openModule(md), true
			}
			return nil, true
		case "ctrl+f":
			if ok {
				m.toggleFav(m.sortedMods()[src])
			}
			return nil, true
		}
	case vAccounts:
		switch s {
		case " ":
			if ok {
				k := accKey(m.accounts[src])
				m.selected[k] = !m.selected[k]
				m.persistSelection()
			}
			return nil, true
		case "ctrl+a":
			all := true
			for _, i := range v.vis {
				if !m.selected[accKey(m.accounts[i])] {
					all = false
				}
			}
			for _, i := range v.vis {
				m.selected[accKey(m.accounts[i])] = !all
			}
			m.persistSelection()
			return nil, true
		case "enter":
			if len(m.accounts) == 0 {
				return nil, true
			}
			if m.countSelected() == 0 && ok {
				m.selected[accKey(m.accounts[src])] = true
				m.persistSelection()
			}
			pend := m.pendingRun
			m.pop()
			if pend && m.mod != nil && m.countSelected() > 0 {
				return m.startRun(), true
			}
			return nil, true
		}
	case vPicker:
		if s == "enter" {
			if !ok {
				return nil, true
			}
			item, kind := m.pickItems[src], m.pickKind
			m.pop()
			return m.pickChosen(kind, item), true
		}
	}
	if t, ok := typed(msg); ok {
		v.t.filter += t
		v.t.cursor = 0
		return nil, true
	}
	return nil, false
}

func (m *Model) toggleFav(md module.Module) {
	id := md.ID()
	m.persist(func(s *settings.Settings) {
		if contains(s.Favorites, id) {
			var out []string
			for _, f := range s.Favorites {
				if f != id {
					out = append(out, f)
				}
			}
			s.Favorites = out
		} else {
			s.Favorites = append(s.Favorites, id)
		}
	})
	if contains(m.settings().Favorites, id) {
		m.toast("added "+md.Name()+" to favourites", false)
	} else {
		m.toast("removed "+md.Name()+" from favourites", false)
	}
}

func (m *Model) updResults(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	v := m.tv()
	s := msg.String()
	if v.t.nav(s, len(v.vis), len(v.cols), true) {
		return m, nil
	}
	src, ok := v.src()
	switch s {
	case "/":
		m.openPrompt(pFilter, v.t.filter)
	case "e":
		m.showErrs = !m.showErrs
	case "v":
		m.actSize = (m.actSize + 1) % 3
	case "r":
		return m, m.startRun()
	case "f":
		m.toggleFav(m.mod)
	case "y":
		if ok {
			m.toast(v.cols[clamp(v.t.col, len(v.cols))]+": "+clean(cellAt(v.rows[src], v.t.col)), false)
		}
	case "enter", "d", "c":
		if !ok {
			break
		}
		if m.showErrs {
			m.detailRow, m.detailIsErr = m.errRows[src], true
		} else {
			m.detailRow, m.detailIsErr = m.rows[src], false
		}
		m.detailPlain = s == "c"
		m.detailOff = 0
		m.push(vDetail)
	}
	return m, nil
}

func (m *Model) updDetail(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		m.detailOff = max(0, m.detailOff-1)
	case "down", "j":
		m.detailOff++
	case "pgup":
		m.detailOff = max(0, m.detailOff-10)
	case "pgdown":
		m.detailOff += 10
	case "g", "home":
		m.detailOff = 0
	case "G", "end":
		m.detailOff = 1 << 20
	case "y":
		if v := m.tabs[tabResults]; !m.detailIsErr {
			c := clamp(v.col, len(m.mod.Columns())+1)
			m.toast(m.resultCols()[c]+": "+clean(cell(m.detailRow, c)), false)
		}
	}
	return m, nil
}

func (m *Model) resultCols() []string {
	return append([]string{"ACCOUNT"}, m.mod.Columns()...)
}

// cell returns column c of a row: 0 = account, n = module column n-1.
func cell(r module.Row, c int) string {
	if c == 0 {
		return accName(r.Account)
	}
	if c-1 < len(r.Cells) {
		return r.Cells[c-1]
	}
	return ""
}

// ---- export ----

func (m *Model) exportRows() []module.Row {
	t := m.tabs[tabResults]
	var out []module.Row
	for _, r := range m.rows {
		if r.Summary {
			continue
		}
		cells := append([]string{accName(r.Account)}, pad(r.Cells, len(m.mod.Columns()))...)
		if matches(t.filter, cells) {
			out = append(out, r)
		}
	}
	return out
}

func (m *Model) exportCSV() {
	if m.mod == nil || (len(m.rows) == 0 && len(m.errRows) == 0) {
		m.toast("Nothing to export yet - run a search first", true)
		return
	}
	vis := m.exportRows()
	if len(vis) == 0 {
		m.toast(m.nothingToExport(), true)
		return
	}
	all := append(append([]module.Row{}, vis...), m.errRows...)
	paths, err := report.Save(".", m.mod, all, time.Now())
	if err != nil {
		m.toast("export failed: "+err.Error(), true)
		return
	}
	m.toast("exported "+strconv.Itoa(len(vis))+" rows to "+strings.Join(paths, ", "), false)
}

// nothingToExport explains an empty export.
func (m *Model) nothingToExport() string {
	if m.tabs[tabResults].filter != "" {
		return "nothing to export: no rows match the filter (esc clears it)"
	}
	return "nothing to export: no matching rows (errors are in the e table)"
}

func (m *Model) exportJSONRows() {
	if m.mod == nil || (len(m.rows) == 0 && len(m.errRows) == 0) {
		m.toast("Nothing to export yet - run a search first", true)
		return
	}
	vis := m.exportRows()
	if len(vis) == 0 {
		m.toast(m.nothingToExport(), true)
		return
	}
	p, err := m.exportJSON(vis)
	if err != nil {
		m.toast("export failed: "+err.Error(), true)
		return
	}
	m.toast("exported "+strconv.Itoa(len(vis))+" rows to "+p, false)
}

// exportJSON writes rows to the current directory (never overwriting, 0600).
func (m *Model) exportJSON(rows []module.Row) (string, error) {
	cols := m.mod.Columns()
	base := fmt.Sprintf("%s-%s", sanitize(m.mod.ID()), time.Now().Format("20060102-150405"))
	var f *os.File
	var path string
	for i := 0; ; i++ {
		name := base + ".json"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.json", base, i)
		}
		abs, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		f, err = os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			path = abs
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	defer f.Close()
	keys := uniqueKeys(cols)
	out := make([]map[string]string, 0, len(rows))
	for _, r := range rows {
		o := map[string]string{"_account_id": r.Account.ID, "_account_name": r.Account.Name}
		for i, k := range keys {
			if i < len(r.Cells) {
				o[k] = r.Cells[i]
			} else {
				o[k] = ""
			}
		}
		out = append(out, o)
	}
	errs := make([]map[string]string, 0, len(m.errRows))
	for _, r := range m.errRows {
		short, tip := friendlyErr(r.Err)
		e := map[string]string{"_account_id": r.Account.ID, "_account_name": r.Account.Name, "error": short, "hint": tip}
		if r.Err != nil {
			e["detail"] = r.Err.Error()
		}
		errs = append(errs, e)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"rows": out, "errors": errs}); err != nil {
		return "", err
	}
	return path, nil
}

// uniqueKeys returns one JSON key per column: reserved _account_* names and
// duplicate or empty column names get a numeric suffix so no value is lost.
func uniqueKeys(cols []string) []string {
	used := map[string]bool{"_account_id": true, "_account_name": true, "error": true, "hint": true, "detail": true}
	out := make([]string, len(cols))
	for i, c := range cols {
		if c == "" {
			c = "col"
		}
		k := c
		for n := 2; used[k]; n++ {
			k = fmt.Sprintf("%s_%d", c, n)
		}
		used[k] = true
		out[i] = k
	}
	return out
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s)
}

var _ = lipgloss.NewStyle

// jumpCategory moves the home cursor to the start of the next (or previous)
// run of rows sharing a category. Going back from mid-group first goes to the
// start of the current group.
func (m *Model) jumpCategory(v *tview, next bool) {
	n := len(v.vis)
	if n == 0 {
		return
	}
	cat := func(i int) string { return cellAt(v.rows[v.vis[i]], 3) }
	c := clamp(v.t.cursor, n)
	start := c
	for start > 0 && cat(start-1) == cat(c) {
		start--
	}
	if next {
		j := c
		for j < n && cat(j) == cat(c) {
			j++
		}
		if j < n {
			v.t.cursor = j
		}
		return
	}
	if start < c {
		v.t.cursor = start
		return
	}
	if start == 0 {
		return
	}
	p := start - 1
	for p > 0 && cat(p-1) == cat(start-1) {
		p--
	}
	v.t.cursor = p
}
