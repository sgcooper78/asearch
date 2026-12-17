package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// Palette: cyan chrome, orange emphasis, dim help text, red errors, green ok.
var (
	cCyan   = lipgloss.Color("45")
	cBlue   = lipgloss.Color("39")
	cOrange = lipgloss.Color("208")
	cDim    = lipgloss.Color("244")
	cRed    = lipgloss.Color("196")
	cGreen  = lipgloss.Color("42")
	cYellow = lipgloss.Color("220")

	titleSt = lipgloss.NewStyle().Bold(true).Foreground(cCyan)
	hdrSt   = lipgloss.NewStyle().Bold(true).Foreground(cOrange)
	curSt   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("231")).Background(lipgloss.Color("24"))
	errSt   = lipgloss.NewStyle().Foreground(cRed)
	okSt    = lipgloss.NewStyle().Foreground(cGreen)
	dimSt   = lipgloss.NewStyle().Foreground(cDim)
	warnSt  = lipgloss.NewStyle().Bold(true).Foreground(cOrange)
	labelSt = lipgloss.NewStyle().Foreground(cCyan)
	valSt   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	keySt   = lipgloss.NewStyle().Bold(true).Foreground(cOrange)
	starSt  = lipgloss.NewStyle().Foreground(cYellow)
	bdSt    = lipgloss.NewStyle().Foreground(cBlue)
	crumbSt = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(cCyan)
	crumbHi = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(cOrange)
)

var logo = []string{
	`  __ ___      _____ `,
	` / _' \ \ /\ / / __|`,
	`| (_| |\ V  V /\__ \`,
	` \__,_| \_/\_/ |___/`,
}

var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// clean makes AWS-supplied text safe to print: no newlines and no control or
// escape characters (tags and names are attacker-influenced).
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return -1
		}
		return r
	}, s)
}

func padTo(s string, n int) string {
	if n <= 0 {
		return ""
	}
	s = ansi.Truncate(s, n, "")
	if d := n - ansi.StringWidth(s); d > 0 {
		s += strings.Repeat(" ", d)
	}
	return s
}

func (m *Model) trunc(s string) string {
	return ansi.Truncate(clean(s), max(10, m.w-1), "…")
}

// panel draws a rounded border with the title centred in the top edge.
func panel(title string, lines []string, w, h int) []string {
	inner := max(w-2, 1)
	if tw := ansi.StringWidth(title); tw > inner-2 {
		title = ansi.Truncate(title, max(inner-2, 0), "…")
	}
	tw := ansi.StringWidth(title)
	left := (inner - tw) / 2
	out := []string{bdSt.Render("╭"+strings.Repeat("─", left)) + title + bdSt.Render(strings.Repeat("─", inner-tw-left)+"╮")}
	for i := 0; i < h-2; i++ {
		l := ""
		if i < len(lines) {
			l = lines[i]
		}
		out = append(out, bdSt.Render("│")+padTo(l, inner)+bdSt.Render("│"))
	}
	return append(out, bdSt.Render("╰"+strings.Repeat("─", inner)+"╯"))
}

func clamp(v, n int) int {
	if v >= n {
		v = n - 1
	}
	if v < 0 {
		v = 0
	}
	return v
}

func dropLast(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(r[:len(r)-1])
}

// typed returns the text if msg is plain typed input.
func typed(msg tea.KeyMsg) (string, bool) {
	if msg.Type == tea.KeyRunes && !msg.Alt {
		return string(msg.Runes), true
	}
	if msg.Type == tea.KeySpace {
		return " ", true
	}
	return "", false
}

// window returns [start,end) so cursor is visible within height lines.
func window(cursor, n, height int) (int, int) {
	height = max(height, 1)
	if n <= height {
		return 0, n
	}
	s := cursor - height/2
	s = max(0, min(s, n-height))
	return s, s + height
}
