package settings

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCorruptFileBackedUp(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, []byte("{not json"), 0o600)
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Warning() == "" || !reflect.DeepEqual(st.Get(), Defaults()) {
		t.Fatalf("warn=%q get=%+v", st.Warning(), st.Get())
	}
	if b, err := os.ReadFile(p + ".bad"); err != nil || string(b) != "{not json" {
		t.Fatalf("backup: %v %q", err, b)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("corrupt original should have been moved")
	}
	if err := st.Update(func(s *Settings) { s.Profile = "x" }); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateRoundTripAndNoTempLeft(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "s.json")
	st, _ := Open(p)
	if err := st.Update(func(s *Settings) { s.Profile = "dev"; s.Regions = []string{"a"} }); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(p)
	if err != nil || st2.Get().Profile != "dev" || st2.Warning() != "" {
		t.Fatalf("%v %+v", err, st2.Get())
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestGetDeepCopies(t *testing.T) {
	st, _ := Open(filepath.Join(t.TempDir(), "s.json"))
	st.Update(func(s *Settings) {
		s.Regions = []string{"a"}
		s.LastParams["m"] = map[string]string{"k": "v"}
	})
	g := st.Get()
	g.Regions[0] = "zzz"
	g.LastParams["m"]["k"] = "zzz"
	g.LastParams["n"] = nil
	g2 := st.Get()
	if g2.Regions[0] != "a" || g2.LastParams["m"]["k"] != "v" || len(g2.LastParams) != 1 {
		t.Fatalf("aliasing: %+v", g2)
	}
}

func TestUpdateRollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	// Make the settings path's parent a regular file so MkdirAll fails.
	blocker := filepath.Join(dir, "blocker")
	os.WriteFile(blocker, nil, 0o600)
	st := &Store{path: filepath.Join(blocker, "s.json"), cur: Defaults()}
	err := st.Update(func(s *Settings) {
		s.Profile = "changed"
		s.LastParams["m"] = map[string]string{"k": "v"}
	})
	if err == nil {
		t.Fatal("want error")
	}
	if g := st.Get(); g.Profile != "" || len(g.LastParams) != 0 {
		t.Fatalf("not rolled back: %+v", g)
	}
}

func TestOverrideDoesNotWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	st, _ := Open(p)
	st.Override(func(s *Settings) { s.Profile = "tmp" })
	if st.Get().Profile != "tmp" {
		t.Fatal("override not applied")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("Override must not write to disk")
	}
}

func TestSourceValues(t *testing.T) {
	if Defaults().Source != "auto" {
		t.Fatal("default source must be auto")
	}
	for _, v := range []string{"auto", "org", "account", "profiles"} {
		p := filepath.Join(t.TempDir(), "s.json")
		os.WriteFile(p, []byte(`{"source":"`+v+`"}`), 0o600)
		st, err := Open(p)
		if err != nil || st.Get().Source != v || st.Warning() != "" {
			t.Fatalf("%s: %v %q %q", v, err, st.Get().Source, st.Warning())
		}
	}
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, []byte(`{"source":"bogus"}`), 0o600)
	st, _ := Open(p)
	if st.Get().Source != "auto" || st.Warning() == "" {
		t.Fatalf("%q %q", st.Get().Source, st.Warning())
	}
}
