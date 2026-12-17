package tui

import (
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// table is the cursor/sort/filter state of one table view. Row data is
// supplied fresh on every render so tables stay live while results stream in.
type table struct {
	cursor, off int
	col         int // column cursor (for y)
	sortCol     int // -1 = source order
	desc        bool
	filter      string
}

func newTable() table { return table{sortCol: -1} }

// matches implements the filter: case-insensitive substring over all cells;
// a leading "!" inverts it.
func matches(filter string, cells []string) bool {
	if filter == "" {
		return true
	}
	inv := false
	if strings.HasPrefix(filter, "!") {
		inv, filter = true, filter[1:]
		if filter == "" {
			return true
		}
	}
	f := strings.ToLower(filter)
	hit := false
	for _, c := range cells {
		if strings.Contains(strings.ToLower(c), f) {
			hit = true
			break
		}
	}
	return hit != inv
}

func cellAt(r []string, c int) string {
	if c >= 0 && c < len(r) {
		return r[c]
	}
	return ""
}

// visible returns indexes into rows after filtering and sorting.
func (t *table) visible(rows [][]string) []int {
	idx := make([]int, 0, len(rows))
	for i, r := range rows {
		if matches(t.filter, r) {
			idx = append(idx, i)
		}
	}
	if t.sortCol >= 0 {
		sort.SliceStable(idx, func(i, j int) bool {
			a, b := cellAt(rows[idx[i]], t.sortCol), cellAt(rows[idx[j]], t.sortCol)
			fa, ea := strconv.ParseFloat(a, 64)
			fb, eb := strconv.ParseFloat(b, 64)
			var less bool
			if ea == nil && eb == nil {
				if fa == fb {
					return false
				}
				less = fa < fb
			} else {
				la, lb := strings.ToLower(a), strings.ToLower(b)
				if la == lb {
					return false
				}
				less = la < lb
			}
			return less != t.desc
		})
	}
	return idx
}

// nav handles movement and sort keys; vim enables j/k/g/G/h/l.
func (t *table) nav(s string, n, ncol int, vim bool) bool {
	switch s {
	case "up":
		t.cursor = clamp(t.cursor-1, n)
	case "down":
		t.cursor = clamp(t.cursor+1, n)
	case "pgup", "ctrl+u":
		t.cursor = clamp(t.cursor-10, n)
	case "pgdown", "ctrl+d":
		t.cursor = clamp(t.cursor+10, n)
	case "home":
		t.cursor = 0
	case "end":
		t.cursor = clamp(n-1, n)
	case "left":
		t.col = clamp(t.col-1, ncol)
	case "right":
		t.col = clamp(t.col+1, ncol)
	default:
		if !vim {
			return false
		}
		switch s {
		case "k":
			t.cursor = clamp(t.cursor-1, n)
		case "j":
			t.cursor = clamp(t.cursor+1, n)
		case "g":
			t.cursor = 0
		case "G":
			t.cursor = clamp(n-1, n)
		case "h":
			t.col = clamp(t.col-1, ncol)
		case "l":
			t.col = clamp(t.col+1, ncol)
		case ">":
			t.sortCol++
			if t.sortCol >= ncol {
				t.sortCol = -1
			}
			t.desc = false
		case "<":
			t.sortCol--
			if t.sortCol < -1 {
				t.sortCol = ncol - 1
			}
			t.desc = false
		case "S":
			if t.sortCol < 0 {
				t.sortCol = 0
			}
			t.desc = !t.desc
		default:
			return false
		}
	}
	return true
}

// render draws the header and as many rows as fit in h lines (including the header).
func renderTable(t *table, cols []string, rows [][]string, vis []int, w, h int, rowStyle func(src int) *lipgloss.Style, empty string) []string {
	if h < 1 {
		return nil
	}
	t.cursor = clamp(t.cursor, len(vis))
	n := len(cols)
	hdr := make([]string, n)
	widths := make([]int, n)
	for i, c := range cols {
		hdr[i] = c
		if i == t.sortCol {
			if t.desc {
				hdr[i] += " ▼"
			} else {
				hdr[i] += " ▲"
			}
		}
		widths[i] = ansi.StringWidth(hdr[i])
	}
	for _, src := range vis {
		for i := 0; i < n; i++ {
			widths[i] = max(widths[i], min(ansi.StringWidth(clean(cellAt(rows[src], i))), 60))
		}
	}
	total := func() int {
		s := 2 * max(n-1, 0)
		for _, x := range widths {
			s += x
		}
		return s
	}
	for total() > w {
		wi := 0
		for i := range widths {
			if widths[i] > widths[wi] {
				wi = i
			}
		}
		if widths[wi] <= 4 {
			break
		}
		widths[wi]--
	}
	var out []string
	parts := make([]string, n)
	for i := range hdr {
		st := hdrSt
		if i == t.col {
			st = st.Underline(true)
		}
		parts[i] = st.Render(padTo(hdr[i], widths[i]))
	}
	out = append(out, padTo(strings.Join(parts, "  "), w))
	body := h - 1
	if len(vis) == 0 {
		if body > 0 {
			out = append(out, dimSt.Render(padTo(" "+empty, w)))
		}
		return out
	}
	if t.cursor < t.off {
		t.off = t.cursor
	}
	if t.cursor >= t.off+body {
		t.off = t.cursor - body + 1
	}
	t.off = max(0, min(t.off, len(vis)-body))
	for k := t.off; k < len(vis) && k < t.off+body; k++ {
		src := vis[k]
		for i := 0; i < n; i++ {
			c := ansi.Truncate(clean(cellAt(rows[src], i)), widths[i], "…")
			parts[i] = padTo(c, widths[i])
		}
		line := padTo(strings.Join(parts, "  "), w)
		switch {
		case k == t.cursor:
			line = curSt.Render(line)
		case rowStyle != nil:
			if st := rowStyle(src); st != nil {
				line = st.Render(line)
			}
		}
		out = append(out, line)
	}
	return out
}
