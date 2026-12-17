package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/settings"
)

func newFileApp(t *testing.T, fb *fakeBuilt) (*app, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.json")
	st, err := settings.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *settings.Settings) { s.Role = "Base" }); err != nil {
		t.Fatal(err)
	}
	a := &app{st: st, fake: &fakeMod{id: "fake", req: true, def: "x"}}
	m := New(awsx.Env{}, nil, WithModules([]module.Module{a.fake}), WithStore(st),
		WithBuild(fb.build, func() []string { return []string{"dev", "prod"} }))
	m, _ = m.Update(tea.WindowSizeMsg{Width: 200, Height: 44})
	a.m = drive(t, m, m.Init()())
	return a, path
}

func TestFlagParityViaCommands(t *testing.T) {
	fb := &fakeBuilt{}
	a, _ := newFileApp(t, fb)
	last := func() settings.Settings { return fb.calls[len(fb.calls)-1] }
	a.m = cmdline(t, a.m, "profile prod")
	if last().Profile != "prod" {
		t.Fatalf("profile %q", last().Profile)
	}
	a.m = cmdline(t, a.m, "role MyRole")
	if last().Role != "MyRole" {
		t.Fatalf("role %q", last().Role)
	}
	a.m = cmdline(t, a.m, "region us-east-1,eu-west-1")
	if len(last().Regions) != 2 {
		t.Fatalf("regions %v", last().Regions)
	}
	a.m = cmdline(t, a.m, "org")
	if last().Source != "org" {
		t.Fatalf("source %q", last().Source)
	}
	a.m = cmdline(t, a.m, "account")
	if last().Source != "account" {
		t.Fatalf("source %q", last().Source)
	}
	if got := a.st.Get(); got.Profile != "prod" || got.Role != "MyRole" || got.Source != "account" {
		t.Fatalf("not persisted: %+v", got)
	}
}

func TestFlagParityViaSettingsScreen(t *testing.T) {
	fb := &fakeBuilt{}
	a, _ := newFileApp(t, fb)
	m := a.model()
	m.open(vSettings)
	m.set.cursor = fProfile
	a.m = drive(t, a.m, key("enter"), key("down"), key("down"), key("enter"))
	m.set.cursor = fRole
	a.m = drive(t, a.m, key("enter"))
	a.m = typeStr(t, a.m, "X")
	a.m = drive(t, a.m, key("enter"))
	m.set.cursor = fSource
	a.m = drive(t, a.m, key("right"), key("right"))
	m.set.cursor = fConcurrency
	m.set.mode, m.set.buf = modeText, "5"
	a.m = drive(t, a.m, key("enter"))
	m.set.cursor = fRegions
	a.m = drive(t, a.m, key("enter"), key("down"), key(" "), key("esc"))
	a.m = drive(t, a.m, key("a"))
	got := a.st.Get()
	if got.Profile != "prod" || got.Role != "BaseX" || got.Source != "account" || got.Concurrency != 5 || len(got.Regions) != 1 {
		t.Fatalf("settings screen result: %+v", got)
	}
}

func TestSessionOnlyVersusSaved(t *testing.T) {
	fb := &fakeBuilt{}
	a, path := newFileApp(t, fb)
	before, _ := os.ReadFile(path)
	m := a.model()
	m.open(vSettings)
	m.set.draft.Profile = "dev"
	a.m = drive(t, a.m, key("u"))
	if m.settings().Profile != "dev" {
		t.Fatalf("effective profile %q", m.settings().Profile)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatalf("file changed after u:\n%s", after)
	}
	if v := a.m.View(); !strings.Contains(v, "[session only]") {
		t.Fatalf("no marker:\n%s", v)
	}
	// an unrelated persist (favourite, recent...) must not leak the override
	m.persist(func(s *settings.Settings) { s.Recent = []string{"fake"} })
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), `"dev"`) {
		t.Fatalf("override leaked to disk:\n%s", raw)
	}
	if m.settings().Profile != "dev" {
		t.Fatal("override lost")
	}
	// a = apply and save
	m.open(vSettings)
	m.set.draft.Profile = "dev"
	m.set.cursor = fProfile
	a.m = drive(t, a.m, key("a"))
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `"dev"`) {
		t.Fatalf("a did not save:\n%s", raw)
	}
	if m.overridden("profile") {
		t.Fatal("still marked as override")
	}
	// :save persists the effective values after another session-only change
	m.open(vSettings)
	m.set.draft.Role = "Temp"
	a.m = drive(t, a.m, key("u"))
	a.m = cmdline(t, a.m, "save")
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `"Temp"`) {
		t.Fatalf(":save did not save:\n%s", raw)
	}
}

func TestGetConnectedOnBuildFailureAndRecovery(t *testing.T) {
	fb := &fakeBuilt{fail: true}
	a, _ := newFileApp(t, fb)
	m := a.model()
	if m.top() != vConnect {
		t.Fatalf("top=%v", m.top())
	}
	v := a.m.View()
	for _, w := range []string{"Get connected", "boom build", "aws sso login", "dev", "prod"} {
		if !strings.Contains(v, w) {
			t.Fatalf("missing %q:\n%s", w, v)
		}
	}
	a.m = drive(t, a.m, key("down"))
	if v := a.m.View(); !strings.Contains(v, "aws sso login --profile dev") {
		t.Fatalf("command not for the chosen profile:\n%s", v)
	}
	// still failing: retry stays on the screen
	a.m = drive(t, a.m, key("r"))
	if m.top() != vConnect {
		t.Fatalf("top=%v", m.top())
	}
	fb.fail = false
	a.m = drive(t, a.m, key("r"))
	if m.top() != vHome || len(m.accounts) != 3 {
		t.Fatalf("did not recover: top=%v accounts=%d", m.top(), len(m.accounts))
	}
}

func TestGetConnectedProfilePickRebuilds(t *testing.T) {
	fb := &fakeBuilt{fail: true}
	a, _ := newFileApp(t, fb)
	fb.fail = false
	a.m = drive(t, a.m, key("down"), key("down"), key("enter"))
	m := a.model()
	if m.top() != vHome || m.settings().Profile != "prod" {
		t.Fatalf("top=%v profile=%q", m.top(), m.settings().Profile)
	}
}

type identBuilt struct{ id string }

func TestExpiredIdentityOpensConnect(t *testing.T) {
	st, _ := settings.Open(filepath.Join(t.TempDir(), "s.json"))
	build := func(context.Context, settings.Settings) (Session, error) {
		return Session{Source: listSrc(nil), Identity: "expired credentials"}, nil
	}
	m := New(awsx.Env{}, nil, WithModules(nil), WithStore(st), WithBuild(build, nil))
	m = drive(t, m, m.Init()())
	if m.(*Model).top() != vConnect {
		t.Fatalf("top=%v", m.(*Model).top())
	}
	_ = errors.New
}

type paramMod struct{ fakeMod }

func TestFormResetToDefaults(t *testing.T) {
	a := newApp(t, &fakeBuilt{}, true)
	a.m = drive(t, a.m, key("enter")) // opens "Fake" with default "x"
	m := a.model()
	if m.top() != vForm {
		t.Fatalf("top=%v", m.top())
	}
	a.m = typeStr(t, a.m, "zzz")
	a.m = drive(t, a.m, key("ctrl+r"))
	for i, p := range m.params {
		if m.values[i] != p.Default {
			t.Fatalf("field %d = %q want %q", i, m.values[i], p.Default)
		}
	}
}
