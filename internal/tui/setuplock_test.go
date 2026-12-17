package tui

import (
	"strings"
	"testing"

	"github.com/sgcooper78/asearch/internal/setupapi"
)

func TestUnlockSetupCommandAndBadge(t *testing.T) {
	t.Cleanup(setupapi.Session.Relock)
	setupapi.Session.Relock()
	a := newApp(t, &fakeBuilt{}, false)
	if strings.Contains(a.m.View(), "WRITE UNLOCKED") {
		t.Fatal("badge shown while locked")
	}
	m := cmdline(t, a.m, "unlock-setup")
	if !setupapi.Session.Unlocked() {
		t.Fatal(":unlock-setup did not unlock")
	}
	if !strings.Contains(m.View(), "WRITE UNLOCKED") {
		t.Fatal("badge missing while unlocked")
	}
	m = cmdline(t, m, "lock-setup")
	if setupapi.Session.Unlocked() || strings.Contains(m.View(), "WRITE UNLOCKED") {
		t.Fatal("lock-setup did not relock")
	}
}
