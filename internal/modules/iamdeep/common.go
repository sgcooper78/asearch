// Package iamdeep holds read-only, deep IAM search modules: roles (trust and
// permissions), users (login, MFA, access keys), customer-managed policies and
// per-account posture. All calls are List*/Get* reads.
package iamdeep

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

const (
	category    = "IAM"
	concurrency = 6
)

// iamAPI is the subset of the IAM client used by this package (reads only).
type iamAPI interface {
	GetAccountAuthorizationDetails(ctx context.Context, in *iam.GetAccountAuthorizationDetailsInput, o ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error)
	ListUsers(ctx context.Context, in *iam.ListUsersInput, o ...func(*iam.Options)) (*iam.ListUsersOutput, error)
	GetLoginProfile(ctx context.Context, in *iam.GetLoginProfileInput, o ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error)
	ListMFADevices(ctx context.Context, in *iam.ListMFADevicesInput, o ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error)
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, o ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	GetAccessKeyLastUsed(ctx context.Context, in *iam.GetAccessKeyLastUsedInput, o ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error)
	ListGroupsForUser(ctx context.Context, in *iam.ListGroupsForUserInput, o ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error)
	ListAttachedUserPolicies(ctx context.Context, in *iam.ListAttachedUserPoliciesInput, o ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error)
	ListPolicies(ctx context.Context, in *iam.ListPoliciesInput, o ...func(*iam.Options)) (*iam.ListPoliciesOutput, error)
	GetPolicyVersion(ctx context.Context, in *iam.GetPolicyVersionInput, o ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	ListEntitiesForPolicy(ctx context.Context, in *iam.ListEntitiesForPolicyInput, o ...func(*iam.Options)) (*iam.ListEntitiesForPolicyOutput, error)
	GetAccountSummary(ctx context.Context, in *iam.GetAccountSummaryInput, o ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error)
	GetAccountPasswordPolicy(ctx context.Context, in *iam.GetAccountPasswordPolicyInput, o ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error)
	ListAccountAliases(ctx context.Context, in *iam.ListAccountAliasesInput, o ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error)
	ListOpenIDConnectProviders(ctx context.Context, in *iam.ListOpenIDConnectProvidersInput, o ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error)
	ListSAMLProviders(ctx context.Context, in *iam.ListSAMLProvidersInput, o ...func(*iam.Options)) (*iam.ListSAMLProvidersOutput, error)
}

// factory builds the IAM client for an account's config (injectable for tests).
type factory func(cfg aws.Config) iamAPI

func realFactory(cfg aws.Config) iamAPI { return iam.NewFromConfig(cfg) }

// ---- policy document helpers ----

// decodeDoc URL-decodes an IAM policy document (IAM returns them encoded).
// Already-decoded JSON is returned unchanged.
func decodeDoc(s string) string {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		return s
	}
	d, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return d
}

func prettyDoc(doc string) string {
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		return doc
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return doc
	}
	return string(b)
}

type statement struct {
	Effect      string
	Action      []string
	NotAction   []string
	Resource    []string
	NotResource []string
	Principal   map[string][]string
	Raw         string // compact JSON of the statement
}

// strs reads a JSON string-or-list into a slice.
func strs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var l []string
	if json.Unmarshal(raw, &l) == nil {
		return l
	}
	return nil
}

func parseStatements(doc string) []statement {
	var d struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || len(d.Statement) == 0 {
		return nil
	}
	var raws []json.RawMessage
	if json.Unmarshal(d.Statement, &raws) != nil {
		raws = []json.RawMessage{d.Statement}
	}
	var out []statement
	for _, r := range raws {
		var f struct {
			Effect      string
			Action      json.RawMessage
			NotAction   json.RawMessage
			Resource    json.RawMessage
			NotResource json.RawMessage
			Principal   json.RawMessage
		}
		if json.Unmarshal(r, &f) != nil {
			continue
		}
		st := statement{Effect: f.Effect, Action: strs(f.Action), NotAction: strs(f.NotAction),
			Resource: strs(f.Resource), NotResource: strs(f.NotResource), Raw: compact(r)}
		if len(f.Principal) > 0 {
			st.Principal = map[string][]string{}
			var s string
			var m map[string]json.RawMessage
			switch {
			case json.Unmarshal(f.Principal, &s) == nil:
				st.Principal["AWS"] = []string{s}
			case json.Unmarshal(f.Principal, &m) == nil:
				for k, v := range m {
					st.Principal[k] = strs(v)
				}
			}
		}
		out = append(out, st)
	}
	return out
}

func compact(r json.RawMessage) string {
	var b strings.Builder
	var v any
	if json.Unmarshal(r, &v) == nil {
		if c, err := json.Marshal(v); err == nil {
			b.Write(c)
			return b.String()
		}
	}
	return string(r)
}

func hasStar(l []string) bool {
	for _, s := range l {
		if s == "*" {
			return true
		}
	}
	return false
}

// adminStatement: Allow with Action "*" on Resource "*" (NotAction never counts).
func (s statement) admin() bool {
	return s.Effect == "Allow" && hasStar(s.Action) && hasStar(s.Resource)
}

// wildcard: Allow with Action "*" or Resource "*".
func (s statement) wildcard() bool {
	return s.Effect == "Allow" && (hasStar(s.Action) || hasStar(s.Resource))
}

func anyContains(l []string, q string) bool {
	q = strings.ToLower(q)
	for _, s := range l {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func docAdmin(doc string) bool {
	for _, s := range parseStatements(doc) {
		if s.admin() {
			return true
		}
	}
	return false
}

// docActionExcerpts returns the statements whose Action contains action.
func docActionExcerpts(doc, action string) []string {
	var out []string
	for _, s := range parseStatements(doc) {
		if anyContains(s.Action, action) {
			out = append(out, s.Raw)
		}
	}
	return out
}

func docTextExcerpts(doc, q string) []string {
	var out []string
	for _, s := range parseStatements(doc) {
		if scontains(s.Raw, q) {
			out = append(out, s.Raw)
		}
	}
	return out
}

func scontains(s, q string) bool {
	return q == "" || strings.Contains(strings.ToLower(s), strings.ToLower(q))
}

// ---- misc helpers ----

func isTrue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "y", "1", "on":
		return true
	}
	return false
}

func intParam(params map[string]string, key string) (int, bool, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return 0, false, nil
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 0 {
		return 0, false, fmt.Errorf("%s must be a non-negative integer, got %q", key, v)
	}
	return n, true, nil
}

func date(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return t.UTC().Format("2006-01-02")
}

func dateOrDash(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02")
}

func daysSince(now time.Time, t time.Time) int { return int(now.Sub(t).Hours() / 24) }

// parallelFor runs fn(i) for i in [0,n) with at most limit in flight.
func parallelFor(n, limit int, fn func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

func uniq(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sorted(l []string) []string {
	out := append([]string(nil), l...)
	sort.Strings(out)
	return out
}

func joinOr(l []string, empty string) string {
	if len(l) == 0 {
		return empty
	}
	return strings.Join(l, ", ")
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
