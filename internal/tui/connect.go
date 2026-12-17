package tui

import (
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/settings"
)

// core is the set of connection settings that flags used to control.
type core struct {
	Profile, Role, Source string
	Regions               []string
	Concurrency           int
}

func coreOf(s settings.Settings) core {
	return core{s.Profile, s.Role, s.Source, slices.Clone(s.Regions), s.Concurrency}
}

func (c core) apply(s *settings.Settings) {
	s.Profile, s.Role, s.Source = c.Profile, c.Role, c.Source
	s.Regions, s.Concurrency = slices.Clone(c.Regions), c.Concurrency
}

// overridden reports whether a field currently differs from its saved default
// because of a session-only change.
func (m *Model) overridden(field string) bool {
	if m.savedCore == nil {
		return false
	}
	c, sv := coreOf(m.settings()), *m.savedCore
	switch field {
	case "profile":
		return c.Profile != sv.Profile
	case "role":
		return c.Role != sv.Role
	case "source":
		return c.Source != sv.Source
	case "regions":
		return !slices.Equal(c.Regions, sv.Regions)
	case "concurrency":
		return c.Concurrency != sv.Concurrency
	}
	return false
}

func (m *Model) ovrMark(field string) string {
	if m.overridden(field) {
		return "  [session only]"
	}
	return ""
}

// saveCurrent persists the effective settings as the saved defaults.
func (m *Model) saveCurrent() {
	c := coreOf(m.settings())
	m.savedCore = nil
	m.persist(func(s *settings.Settings) { c.apply(s) })
	m.toast("saved current settings as defaults", false)
}

// credsProblem reports whether a session identity means "not signed in".
func credsProblem(id string) bool {
	l := strings.ToLower(id)
	for _, w := range []string{"expired", "no credentials", "not signed in", "missing credentials", "unauthenticated"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func (m *Model) connectProfiles() []string {
	items := []string{"(default chain)"}
	if m.profiles != nil {
		items = append(items, m.profiles()...)
	}
	return items
}

func signInCommand(profile string) string {
	if profile == "" || profile == "(default chain)" {
		return "aws sso login"
	}
	return "aws sso login --profile " + profile
}

func (m *Model) connectLines() []string {
	items := m.connectProfiles()
	m.connCur = clamp(m.connCur, len(items))
	lines := []string{"", " " + titleSt.Render("Get connected"),
		" " + dimSt.Render("The tool could not sign in to AWS, so there is nothing to search yet."), ""}
	if m.set.err != "" {
		lines = append(lines, " "+errSt.Render(m.trunc("What happened: "+m.set.err)), "")
	}
	lines = append(lines, " "+labelSt.Render("1. Choose a profile (up/down, enter uses it):"))
	for i, p := range items {
		l := "   " + p
		if i == m.connCur {
			l = curSt.Render(l)
		}
		lines = append(lines, l)
	}
	sel := items[m.connCur]
	lines = append(lines, "", " "+labelSt.Render("2. Sign in from another terminal (copy this command):"),
		"   "+valSt.Render("┃ "+signInCommand(sel)+" "),
		"", " "+labelSt.Render("3. Then press r here to retry."),
		" "+dimSt.Render("The tool never runs commands for you. ctrl+s opens full settings; esc leaves this screen."))
	return lines
}

func (m *Model) updConnect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	items := m.connectProfiles()
	switch msg.String() {
	case "up", "k":
		m.connCur = clamp(m.connCur-1, len(items))
	case "down", "j":
		m.connCur = clamp(m.connCur+1, len(items))
	case "enter":
		return m, m.pickChosen("profile", items[clamp(m.connCur, len(items))])
	case "r", "ctrl+r":
		return m, m.retryBuild()
	}
	return m, nil
}

func (m *Model) retryBuild() tea.Cmd {
	if m.build == nil {
		return nil
	}
	m.toast("retrying sign-in...", false)
	return m.buildCmd(m.settings(), !m.connected)
}
