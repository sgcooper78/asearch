package tui

import (
	"strings"
)

// sourceChoices are the valid values of the 'source' setting, in cycle order.
var sourceChoices = []string{"auto", "org", "account", "profiles"}

// sourceHelp is the one-line plain explanation of each source value.
var sourceHelp = map[string]string{
	"auto":     "auto: management account -> all accounts, otherwise just this account",
	"org":      "org: list every account in the AWS Organization (needs a management account)",
	"account":  "account: only the account you are signed in to (no role switching)",
	"profiles": "profiles: one account per profile in your ~/.aws/config",
}

func validSource(s string) bool { return contains(sourceChoices, s) }

func sourceExplain(s string) string {
	if h, ok := sourceHelp[s]; ok {
		return h
	}
	return "unknown source (use auto, org, account or profiles)"
}

// cycleSource returns the source after (dir>0) or before (dir<0) cur.
func cycleSource(cur string, dir int) string {
	i := 0
	for j, c := range sourceChoices {
		if c == cur {
			i = j
		}
	}
	if cur == "" {
		i = 0
	}
	n := len(sourceChoices)
	return sourceChoices[((i+dir)%n+n)%n]
}

// scopeLine is the header text describing what the session covers.
func (m *Model) scopeKV() (label, value string) {
	if m.sess.Mode != "" {
		return "Scope", m.sess.Mode
	}
	src := m.settings().Source
	if src == "" {
		src = "auto"
	}
	return "Source", src
}

func (m *Model) scopeLine() string {
	l, v := m.scopeKV()
	return l + ": " + v
}

// oneAccountScope is true when there is nothing to choose: the session is a
// single account, or the listing returned exactly one account.
func (m *Model) oneAccountScope() bool {
	return m.sess.SingleAccount || (!m.accLoading && m.accErr == nil && len(m.accounts) == 1)
}

// preselectSingle ticks the only account when the scope has just one.
func (m *Model) preselectSingle() {
	if len(m.accounts) == 0 || !m.oneAccountScope() {
		return
	}
	if m.sess.SingleAccount {
		m.selected = map[string]bool{accKey(m.accounts[0]): true}
	} else {
		m.selected[accKey(m.accounts[0])] = true
	}
	m.persistSelection()
}

const scopeExplain = "This tool works in two scopes. Management account: it searches many member accounts in your " +
	"AWS Organization. Single account: it searches just the account you are signed in to."

const scopeSwitch = "Switch with :account (just this account), :org (whole organization) or ctrl+s for settings."

func scopeEmptyLines() []string {
	return []string{scopeExplain, scopeSwitch}
}

func joinSentences(s ...string) string { return strings.Join(s, " ") }
