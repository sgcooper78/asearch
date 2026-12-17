package rolediscover

import "testing"

func TestExpandPrefix(t *testing.T) {
	got := ExpandPrefix("Admin")
	want := map[string]bool{"Admin": true, "AdminRole": true, "Admin-Role": true, "AdminAccess": true,
		"Administrator": true, "AdministratorAccess": true, "AWSAdminRole": true, "admin": true}
	have := map[string]bool{}
	for _, g := range got {
		if have[g] {
			t.Fatalf("duplicate %q", g)
		}
		have[g] = true
	}
	for w := range want {
		if !have[w] {
			t.Errorf("missing variant %q", w)
		}
	}
	if len(ExpandPrefix("  ")) != 0 {
		t.Error("blank prefix must expand to nothing")
	}
}

func TestMergeKeepsPrefixFirstAndDedupes(t *testing.T) {
	m := mergeCandidates([]string{"Admin", "AdminRole"}, []string{"AdminRole", "ReadOnly"})
	if len(m) != 3 || m[0] != "Admin" || m[2] != "ReadOnly" {
		t.Fatalf("got %v", m)
	}
}
