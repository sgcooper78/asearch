package tui

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/settings"
)

type setMode int

const (
	modeNav setMode = iota
	modeText
	modeProfile
	modeRegions
	modeRegionAdd
)

// Settings fields, in display order.
const (
	fProfile = iota
	fRole
	fSource
	fRegions
	fConcurrency
	fRefresh
	fApply
	nFields
)

type settingsUI struct {
	draft    settings.Settings
	cursor   int
	mode     setMode
	buf      string
	err      string
	applying bool

	profs   []string // picker entries; index 0 = default chain
	pickCur int
	regCur  int
}

const maxConcurrency = 64

var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)

// validRegion accepts commercial, gov, iso and cn region names.
func validRegion(r string) bool { return regionRe.MatchString(r) }

// parseRegions splits on commas and whitespace, lower-cases, de-duplicates and
// validates every entry.
func parseRegions(in string) ([]string, error) {
	var out []string
	for _, r := range strings.FieldsFunc(strings.ToLower(in), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if !validRegion(r) {
			return nil, fmt.Errorf("invalid region %q (expected e.g. us-east-1, us-gov-west-1, cn-north-1)", r)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// knownRegions are offered in the multi-select; other regions can be typed in.
var knownRegions = []string{
	"us-east-1", "us-east-2", "us-west-1", "us-west-2",
	"ca-central-1", "sa-east-1",
	"eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1", "eu-south-1",
	"ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
	"me-south-1", "af-south-1",
}

func (m *Model) openSettings() {
	m.set = settingsUI{draft: m.settings(), err: m.set.err}
	m.set.draft.Regions = slices.Clone(m.set.draft.Regions)
}

func (m *Model) dirty() bool {
	c, d := m.settings(), m.set.draft
	return c.Profile != d.Profile || c.Role != d.Role || c.Source != d.Source ||
		c.Concurrency != d.Concurrency || !slices.Equal(c.Regions, d.Regions)
}

// regionChoices: index 0 is the "all enabled" pseudo-entry (empty string).
func (m *Model) regionChoices() []string {
	out := []string{""}
	out = append(out, knownRegions...)
	for _, r := range m.set.draft.Regions {
		if !slices.Contains(knownRegions, r) {
			out = append(out, r)
		}
	}
	return out
}

func (m *Model) updSettings(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	st := &m.set
	switch st.mode {
	case modeText:
		switch msg.String() {
		case "esc":
			st.mode = modeNav
		case "enter":
			v := strings.TrimSpace(st.buf)
			if st.cursor == fConcurrency {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > maxConcurrency {
					st.err = fmt.Sprintf("concurrency must be a whole number from 1 to %d", maxConcurrency)
					return m, nil
				}
				st.draft.Concurrency = n
			} else {
				if v == "" && st.draft.Source == "org" {
					st.err = "role is required when the account source is org"
					return m, nil
				}
				st.draft.Role = v
			}
			st.err, st.mode = "", modeNav
		case "backspace":
			st.buf = dropLast(st.buf)
		default:
			if t, ok := typed(msg); ok {
				st.buf += t
			}
		}
		return m, nil
	case modeProfile:
		switch msg.String() {
		case "esc":
			st.mode = modeNav
		case "up", "k":
			st.pickCur = clamp(st.pickCur-1, len(st.profs))
		case "down", "j":
			st.pickCur = clamp(st.pickCur+1, len(st.profs))
		case "enter":
			if st.pickCur == 0 {
				st.draft.Profile = ""
			} else {
				st.draft.Profile = st.profs[st.pickCur]
			}
			st.mode = modeNav
		}
		return m, nil
	case modeRegions:
		st.regCur = clamp(st.regCur, len(m.regionChoices()))
		ch := m.regionChoices()
		defer func() { st.regCur = clamp(st.regCur, len(m.regionChoices())) }()
		switch msg.String() {
		case "esc", "enter":
			st.mode = modeNav
		case "up", "k":
			st.regCur = clamp(st.regCur-1, len(ch))
		case "down", "j":
			st.regCur = clamp(st.regCur+1, len(ch))
		case "n", "+":
			st.mode, st.buf = modeRegionAdd, ""
		case " ":
			if st.regCur == 0 {
				st.draft.Regions = nil
			} else if r := ch[st.regCur]; slices.Contains(st.draft.Regions, r) {
				st.draft.Regions = slices.DeleteFunc(st.draft.Regions, func(x string) bool { return x == r })
			} else {
				st.draft.Regions = append(st.draft.Regions, r)
				slices.Sort(st.draft.Regions)
			}
		}
		return m, nil
	case modeRegionAdd:
		switch msg.String() {
		case "esc":
			st.mode, st.err = modeRegions, ""
		case "enter":
			regs, err := parseRegions(st.buf)
			if err != nil {
				st.err = err.Error()
				return m, nil
			}
			for _, r := range regs {
				if !slices.Contains(st.draft.Regions, r) {
					st.draft.Regions = append(st.draft.Regions, r)
				}
			}
			slices.Sort(st.draft.Regions)
			st.mode, st.err = modeRegions, ""
			st.regCur = clamp(st.regCur, len(m.regionChoices()))
		case "backspace":
			st.buf = dropLast(st.buf)
		default:
			if t, ok := typed(msg); ok {
				st.buf += t
			}
		}
		return m, nil
	}

	switch msg.String() {
	case "up", "k":
		st.cursor = clamp(st.cursor-1, nFields)
	case "down", "j":
		st.cursor = clamp(st.cursor+1, nFields)
	case "a", "ctrl+s":
		return m, m.applySettings()
	case "u":
		m.nextOnly = true
		cmd := m.applySettings()
		if cmd == nil {
			m.nextOnly = false
		}
		return m, cmd
	case "left", "right", "h", "l":
		if st.cursor == fSource {
			if msg.String() == "left" || msg.String() == "h" {
				m.cycleSourceDraft(-1)
			} else {
				m.cycleSourceDraft(1)
			}
		}
	case "+", "=":
		if st.cursor == fConcurrency && st.draft.Concurrency < maxConcurrency {
			st.draft.Concurrency++
		}
	case "-":
		if st.cursor == fConcurrency && st.draft.Concurrency > 1 {
			st.draft.Concurrency--
		}
	case "enter":
		switch st.cursor {
		case fProfile:
			st.profs = []string{"(default chain)"}
			if m.profiles != nil {
				st.profs = append(st.profs, m.profiles()...)
			}
			st.pickCur = 0
			for i, p := range st.profs {
				if i > 0 && p == st.draft.Profile {
					st.pickCur = i
				}
			}
			st.mode = modeProfile
		case fRole:
			st.mode, st.buf, st.err = modeText, st.draft.Role, ""
		case fSource:
			m.toggleSource()
		case fRegions:
			st.mode, st.regCur = modeRegions, 0
		case fConcurrency:
			st.mode, st.buf = modeText, strconv.Itoa(st.draft.Concurrency)
		case fRefresh:
			return m, m.refreshCmd()
		case fApply:
			return m, m.applySettings()
		}
	}
	return m, nil
}

func (m *Model) toggleSource() { m.cycleSourceDraft(1) }

func (m *Model) cycleSourceDraft(dir int) {
	m.set.draft.Source = cycleSource(m.set.draft.Source, dir)
}

func (m *Model) applySettings() tea.Cmd {
	if m.build == nil {
		m.set.err = "no session builder configured"
		return nil
	}
	if c := m.set.draft.Concurrency; c < 1 || c > maxConcurrency {
		m.set.err = fmt.Sprintf("concurrency must be from 1 to %d", maxConcurrency)
		return nil
	}
	if m.set.draft.Source == "org" && strings.TrimSpace(m.set.draft.Role) == "" {
		m.set.err = "role is required when the account source is org"
		return nil
	}
	m.set.err, m.set.applying = "", true
	m.toast("applying settings...", false)
	return m.buildCmd(m.set.draft, false)
}

func (m *Model) viewSettings(b *strings.Builder) string {
	st := m.set
	title := titleSt.Render("Settings")
	if m.dirty() {
		title += warnSt.Render("  (unapplied changes)")
	}
	b.WriteString(title + "\n")
	if st.err != "" {
		b.WriteString(errSt.Render(m.trunc("error: "+st.err)) + "\n")
	}
	b.WriteString("\n")
	switch st.mode {
	case modeProfile:
		b.WriteString("Choose profile\n")
		s, e := window(st.pickCur, len(st.profs), m.h-12)
		for i := s; i < e; i++ {
			l := "  " + st.profs[i]
			if i == st.pickCur {
				l = curSt.Render(l)
			}
			b.WriteString(m.trunc(l) + "\n")
		}
		return "up/down move  enter choose  esc cancel"
	case modeRegions, modeRegionAdd:
		b.WriteString("Regions (none selected = all enabled)\n")
		ch := m.regionChoices()
		s, e := window(st.regCur, len(ch), m.h-13)
		for i := s; i < e; i++ {
			mark, name := "[ ]", ch[i]
			if i == 0 {
				name = "all enabled regions"
				if len(st.draft.Regions) == 0 {
					mark = "[x]"
				}
			} else if slices.Contains(st.draft.Regions, ch[i]) {
				mark = "[x]"
			}
			l := mark + " " + name
			if i == st.regCur {
				l = curSt.Render(l)
			}
			b.WriteString("  " + l + "\n")
		}
		if st.mode == modeRegionAdd {
			b.WriteString("\nadd region: " + st.buf + "_\n")
			return "type region name  enter add  esc cancel"
		}
		return "up/down move  space toggle  n add free-form region  enter/esc done"
	}
	prof := st.draft.Profile
	if prof == "" {
		prof = "(default chain)"
	}
	regions := "all enabled"
	if len(st.draft.Regions) > 0 {
		regions = strings.Join(st.draft.Regions, ", ")
	}
	role, conc := st.draft.Role, strconv.Itoa(st.draft.Concurrency)
	if st.mode == modeText {
		if st.cursor == fRole {
			role = st.buf + "_"
		} else {
			conc = st.buf + "_"
		}
	}
	lines := []string{
		"Profile:      " + prof + m.ovrMark("profile"),
		"Member role:  " + role + m.ovrMark("role"),
		"Account src:  " + st.draft.Source + "  (auto | org | account | profiles)" + m.ovrMark("source"),
		"Regions:      " + regions + m.ovrMark("regions"),
		"Concurrency:  " + conc + m.ovrMark("concurrency"),
		"Refresh accounts",
		fmt.Sprintf("Apply & save as default (a)  |  use for this session only (u)%s", map[bool]string{true: " ...", false: ""}[st.applying]),
	}
	for i, l := range lines {
		l = m.trunc("  " + l)
		if i == st.cursor {
			l = curSt.Render(l)
		}
		b.WriteString(l + "\n")
		if i == fRole {
			b.WriteString(dimSt.Render(m.trunc("                role assumed INSIDE each member account (default OrganizationAccountAccessRole); NOT your login/SSO role")) + "\n")
		}
		if i == fSource {
			b.WriteString(dimSt.Render(m.trunc("                "+sourceExplain(st.draft.Source))) + "\n")
		}
	}
	if st.mode == modeText {
		return "type value  enter ok  esc cancel"
	}
	return "up/down move  enter edit  left/right source  +/- concurrency  a apply+save  u this session only  esc back"
}
