package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sgcooper78/asearch/internal/fanout"
)

type flight struct {
	label string
	since time.Time
}

type logEntry struct {
	kind byte // 'o' found, '.' empty, 'x' error
	text string
}

// runStats is the live picture of a run, built from fan-out events.
type runStats struct {
	start, end                      time.Time
	total, done, found, empty, errs int
	inflight                        map[string]flight
	log                             []logEntry
	events                          bool
}

func newRunStats() runStats {
	return runStats{start: time.Now(), inflight: map[string]flight{}}
}

func targetLabel(e fanout.Event) string {
	n := e.Account.Name
	if n == "" {
		n = e.Account.ID
	}
	if n == "" {
		n = e.Account.Profile
	}
	if e.Region != "" {
		n += " " + e.Region
	}
	return n
}

func targetKey(e fanout.Event) string { return accKey(e.Account) + "|" + e.Region }

// addFold merges counters folded out of an overflowing event queue.
func (s *runStats) addFold(f evFold) {
	if f == (evFold{}) {
		return
	}
	s.events = true
	s.total += f.total
	s.done += f.done
	s.found += f.found
	s.empty += f.empty
	s.errs += f.errs
}

func (s *runStats) apply(e fanout.Event) {
	s.events = true
	switch e.Kind {
	case fanout.EventPlan:
		s.total += e.Total // a module may plan several fan-outs
	case fanout.EventStart:
		s.inflight[targetKey(e)] = flight{targetLabel(e), e.At}
	case fanout.EventDone:
		delete(s.inflight, targetKey(e))
		s.done++
		lbl := targetLabel(e)
		switch {
		case e.Err != nil:
			s.errs++
			short, _ := friendlyErr(e.Err)
			s.log = append(s.log, logEntry{'x', fmt.Sprintf("✗ %s %s", lbl, short)})
		case e.Rows > 0:
			s.found++
			s.log = append(s.log, logEntry{'o', fmt.Sprintf("✓ %s %d found %s", lbl, e.Rows, fmtDur(e.Elapsed))})
		default:
			s.empty++
			s.log = append(s.log, logEntry{'.', fmt.Sprintf("· %s 0", lbl)})
		}
		if len(s.log) > 1000 {
			s.log = s.log[len(s.log)-1000:]
		}
	}
}

func fmtDur(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

func (m *Model) elapsed() time.Duration {
	if m.st.end.IsZero() {
		return time.Since(m.st.start)
	}
	return m.st.end.Sub(m.st.start)
}

func (m *Model) spinner(off int) string { return spinFrames[(m.spin+off)%len(spinFrames)] }

// progressLines returns the bar line and the counters line.
func (m *Model) progressLines(w int) (string, string) {
	s := &m.st
	el := m.elapsed()
	var bar, counters string
	switch {
	case s.total > 0:
		bw := max(10, min(40, w-50))
		total := max(s.total, s.done) // done can briefly exceed a plan
		frac := min(1, max(0, float64(s.done)/float64(total)))
		fill := min(bw, max(0, int(frac*float64(bw))))
		bar = okSt.Render(strings.Repeat("█", fill)) + dimSt.Render(strings.Repeat("░", bw-fill)) +
			fmt.Sprintf(" %d/%d targets %3.0f%%", s.done, total, frac*100)
		if m.running && s.done > 0 && s.done < total && el > 0 {
			rate := float64(s.done) / el.Seconds()
			eta := time.Duration(float64(total-s.done) / rate * float64(time.Second))
			bar += dimSt.Render(fmt.Sprintf("  %.1f/s  ETA %s", rate, fmtDur(eta)))
		}
	case m.running:
		bar = m.spinner(0) + " scanning " + fmt.Sprintf("%d accounts", m.countSelected()) +
			dimSt.Render(fmt.Sprintf("  (%d reported so far)", len(m.seen)))
	default:
		bar = dimSt.Render(fmt.Sprintf("scanned %d accounts", m.countSelected()))
	}
	bar += "  " + dimSt.Render("elapsed "+fmtDur(el))
	if s.events {
		counters = okSt.Render(fmt.Sprintf("found %d", s.found)) + "  " + dimSt.Render(fmt.Sprintf("empty %d", s.empty)) + "  "
		if s.errs > 0 {
			counters += errSt.Render(fmt.Sprintf("errors %d", s.errs))
		} else {
			counters += dimSt.Render("errors 0")
		}
	} else {
		counters = okSt.Render(fmt.Sprintf("matches %d", m.matchCount())) + "  "
		if len(m.errRows) > 0 {
			counters += errSt.Render(fmt.Sprintf("errors %d", len(m.errRows)))
		} else {
			counters += dimSt.Render("errors 0")
		}
	}
	return bar, counters
}

func (m *Model) summaryLine() string {
	switch {
	case m.stopped != "":
		return warnSt.Render(m.stopped)
	case m.runErr != nil:
		short, _ := friendlyErr(m.runErr)
		return errSt.Render("Could not start: " + short)
	case m.running:
		return warnSt.Render(m.spinner(0) + " Searching...")
	}
	st := okSt
	if len(m.errRows) > 0 && m.matchCount() == 0 {
		st = errSt
	}
	return st.Render(fmt.Sprintf("Done in %s: %d matches, %d errors", fmtDur(m.elapsed()), m.matchCount(), len(m.errRows)))
}

func (m *Model) activityTitle() string {
	if m.running {
		return " " + titleSt.Render("activity") + " " + warnSt.Render(m.spinner(0)+" running") + " "
	}
	return " " + titleSt.Render("activity") + " " + dimSt.Render("finished") + " "
}

// activityLines builds the inner content of the activity panel (w x h).
func (m *Model) activityLines(w, h int) []string {
	bar, counters := m.progressLines(w)
	lines := []string{" " + m.summaryLine(), " " + bar, " " + counters}
	if h <= len(lines) {
		return lines[:max(h, 0)]
	}
	body := h - len(lines) - 1
	lines = append(lines, "")
	if body < 1 {
		return lines
	}
	logLines := func(n int) []string {
		l := m.st.log
		if len(l) > n {
			l = l[len(l)-n:]
		}
		out := make([]string, 0, len(l))
		for _, e := range l {
			st := dimSt
			switch e.kind {
			case 'o':
				st = okSt
			case 'x':
				st = errSt
			}
			out = append(out, st.Render(clean(e.text)))
		}
		return out
	}
	if !m.st.events {
		return append(lines, dimSt.Render(" (this search reports no per-target progress; rows appear above as they arrive)"))
	}
	if w < 90 || !m.running {
		hdr := " " + labelSt.Render("Activity log")
		lines = append(lines, hdr)
		for _, l := range logLines(body - 1) {
			lines = append(lines, " "+l)
		}
		return lines
	}
	// two columns: in flight | log
	lw := w / 2
	fl := make([]flight, 0, len(m.st.inflight))
	for _, f := range m.st.inflight {
		fl = append(fl, f)
	}
	sort.Slice(fl, func(i, j int) bool {
		if fl[i].since.Equal(fl[j].since) {
			return fl[i].label < fl[j].label
		}
		return fl[i].since.Before(fl[j].since)
	})
	left := []string{labelSt.Render(fmt.Sprintf("Now scanning (%d)", len(fl)))}
	for i, f := range fl {
		if len(left) >= body {
			break
		}
		left = append(left, fmt.Sprintf("%s %s %s", warnSt.Render(m.spinner(i)), clean(f.label), dimSt.Render(fmtDur(time.Since(f.since)))))
	}
	right := append([]string{labelSt.Render("Activity log")}, logLines(body-1)...)
	for i := 0; i < body; i++ {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		lines = append(lines, " "+padTo(l, lw-2)+" "+r)
	}
	return lines
}
