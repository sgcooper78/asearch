// Package settings persists user preferences between runs
// (~/.config/asearch/settings.json, mode 0600). It never stores credentials.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Settings is everything the TUI remembers.
type Settings struct {
	Profile     string   `json:"profile"`     // base AWS profile ("" = default chain)
	Role        string   `json:"role"`        // role assumed in member accounts
	Source      string   `json:"source"`      // "auto", "org", "account" or "profiles"
	Regions     []string `json:"regions"`     // empty = all enabled regions
	Concurrency int      `json:"concurrency"` // parallel (account,region) targets
	// SelectedAccounts are account IDs (or profile names) preselected on start.
	SelectedAccounts []string `json:"selected_accounts"`
	// LastParams remembers the last-used param values: module ID -> key -> value.
	LastParams map[string]map[string]string `json:"last_params"`
	// Recent module IDs, most recent first (capped by the TUI).
	Recent []string `json:"recent"`
	// Favorites: module IDs pinned to the top of the menu.
	Favorites []string `json:"favorites"`
}

// Defaults returns first-run settings.
func Defaults() Settings {
	return Settings{Role: "OrganizationAccountAccessRole", Source: "auto", Concurrency: 16,
		LastParams: map[string]map[string]string{}}
}

// Store loads and saves Settings; safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	cur  Settings
	warn string
}

// Warning returns a non-fatal message from Open (e.g. a corrupt settings file
// was moved aside and defaults are in use), or "".
func (s *Store) Warning() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.warn
}

// clone deep-copies s (slices and maps).
func (s Settings) clone() Settings {
	c := s
	c.Regions = append([]string(nil), s.Regions...)
	c.SelectedAccounts = append([]string(nil), s.SelectedAccounts...)
	c.Recent = append([]string(nil), s.Recent...)
	c.Favorites = append([]string(nil), s.Favorites...)
	if s.LastParams != nil {
		c.LastParams = make(map[string]map[string]string, len(s.LastParams))
		for k, m := range s.LastParams {
			if m == nil {
				c.LastParams[k] = nil
				continue
			}
			mm := make(map[string]string, len(m))
			for kk, v := range m {
				mm[kk] = v
			}
			c.LastParams[k] = mm
		}
	}
	return c
}

// DefaultPath is ~/.config/asearch/settings.json (respects XDG_CONFIG_HOME).
func DefaultPath() (string, error) {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "asearch", "settings.json"), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "asearch", "settings.json"), nil
}

// Open loads settings from path ("" = DefaultPath). A missing file yields Defaults.
func Open(path string) (*Store, error) {
	if path == "" {
		p, err := DefaultPath()
		if err != nil {
			return nil, err
		}
		path = p
	}
	st := &Store{path: path, cur: Defaults()}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &st.cur); err != nil {
		st.cur = Defaults()
		bad := path + ".bad"
		if rerr := os.Rename(path, bad); rerr != nil {
			st.warn = fmt.Sprintf("settings file %s is corrupt (%v) and could not be backed up (%v); using defaults", path, err, rerr)
		} else {
			st.warn = fmt.Sprintf("settings file %s is corrupt (%v); backed up to %s and using defaults", path, err, bad)
		}
		return st, nil
	}
	d := Defaults()
	if st.cur.Role == "" {
		st.cur.Role = d.Role
	}
	switch st.cur.Source {
	case "auto", "org", "account", "profiles":
	case "":
		st.cur.Source = d.Source
	default:
		st.warn = fmt.Sprintf("unknown account source %q in %s; using auto", st.cur.Source, path)
		st.cur.Source = "auto"
	}
	if st.cur.Concurrency < 1 {
		st.cur.Concurrency = d.Concurrency
	}
	if st.cur.LastParams == nil {
		st.cur.LastParams = d.LastParams
	}
	return st, nil
}

// Get returns a copy of the current settings.
func (s *Store) Get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.clone()
}

// Override applies fn to the in-memory settings only; nothing is written to
// disk (a later Update will persist the overridden values along with its own
// changes). Use it for one-off command-line overrides.
func (s *Store) Override(fn func(*Settings)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.cur)
}

// Update applies fn to the settings and saves them atomically.
func (s *Store) Update(fn func(*Settings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.cur.clone()
	fn(&s.cur)
	if err := s.save(); err != nil {
		s.cur = prev
		return err
	}
	return nil
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.cur, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".settings-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(s.path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
