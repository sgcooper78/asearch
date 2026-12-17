package awsx

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ProfileSource lists accounts from the profiles in an AWS shared config file.
type ProfileSource struct {
	path string
}

// NewProfileSource reads the given config file. If path is empty it uses
// $AWS_CONFIG_FILE or ~/.aws/config.
func NewProfileSource(path string) *ProfileSource {
	if path == "" {
		path = os.Getenv("AWS_CONFIG_FILE")
	}
	if path == "" {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, ".aws", "config")
		}
	}
	return &ProfileSource{path: path}
}

var roleARNAccount = regexp.MustCompile(`^arn:[^:]*:iam::(\d{12}):`)

// Accounts returns accounts derived from profiles (sorted by profile name).
// The account ID is taken from sso_account_id or role_arn. Profiles with no
// account ID (e.g. [default] holding only a region) are skipped when at least
// one profile has an ID; if none do, every profile is returned so a
// profiles-only setup still works. Profiles resolving to the same account ID
// are merged into one Account (first profile kept; names joined with ", ").
// Only profile names and non-secret identifiers are read.
func (s *ProfileSource) Accounts(ctx context.Context) ([]Account, error) {
	all, err := s.allProfiles()
	if err != nil {
		return nil, err
	}
	return usableAccounts(all), nil
}

// allProfiles returns one Account per profile with no filtering.
func (s *ProfileSource) allProfiles() ([]Account, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, fmt.Errorf("open aws config: %w", err)
	}
	defer f.Close()
	return parseProfiles(f)
}

func usableAccounts(all []Account) []Account {
	withID := 0
	for _, a := range all {
		if a.ID != "" {
			withID++
		}
	}
	if withID == 0 {
		return all
	}
	var out []Account
	idx := map[string]int{}
	for _, a := range all {
		if a.ID == "" {
			continue
		}
		if i, ok := idx[a.ID]; ok {
			out[i].Name += ", " + a.Name
			continue
		}
		idx[a.ID] = len(out)
		out = append(out, a)
	}
	return out
}

// stripComment removes an inline # or ; comment from a value.
func stripComment(v string) string {
	if i := strings.IndexAny(v, "#;"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

var accountIDRe = regexp.MustCompile(`^\d{12}$`)

type lineScanner = io.Reader

func parseProfiles(r lineScanner) ([]Account, error) {
	type prof struct{ id string }
	profiles := map[string]*prof{}
	var cur *prof
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			cur = nil
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			name := strings.TrimSpace(line[1:end])
			switch {
			case strings.EqualFold(name, "default"):
				name = "default"
			case len(name) > 8 && strings.EqualFold(name[:8], "profile ") || len(name) > 8 && strings.EqualFold(name[:8], "profile\t"):
				name = strings.TrimSpace(name[8:])
			default:
				continue // sso-session, services, etc.
			}
			cur = profiles[name]
			if cur == nil {
				cur = &prof{}
				profiles[name] = cur
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), stripComment(v)
		switch k {
		case "sso_account_id":
			if accountIDRe.MatchString(v) {
				cur.id = v
			}
		case "role_arn":
			if cur.id == "" {
				if m := roleARNAccount.FindStringSubmatch(v); m != nil {
					cur.id = m[1]
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Account, 0, len(names))
	for _, n := range names {
		out = append(out, Account{ID: profiles[n].id, Name: n, Profile: n})
	}
	return out, nil
}

var _ Source = (*ProfileSource)(nil)
