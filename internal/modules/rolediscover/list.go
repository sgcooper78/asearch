package rolediscover

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

var listColumns = []string{"Account", "Role", "ARN", "Trusts", "LastUsed", "Created", "Notes"}

func (d *discoverer) runList(ctx context.Context, env awsx.Env, query string, detail bool, out chan<- module.Row) {
	fail := func(err error) {
		send(ctx, out, module.Row{Cells: make([]string, len(listColumns)), Err: err})
	}
	id, err := d.newSTS(env.Base).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		fail(fmt.Errorf("sts:GetCallerIdentity: %w", err))
		return
	}
	acct := aws.ToString(id.Account)
	client := d.newIAM(env.Base)
	if len(env.Accounts) > 0 {
		cells := make([]string, len(listColumns))
		cells[0], cells[6] = acct, fmt.Sprintf("NOTE: list mode only covers the signed-in account %s, not the %d selected account(s)", acct, len(env.Accounts))
		if !send(ctx, out, module.Row{Cells: cells, Detail: cells[6] + ". Use probe mode to test role names across the selected accounts."}) {
			return
		}
	}
	q := strings.ToLower(query)
	var matched []iamtypes.Role
	var marker *string
	for {
		page, err := client.ListRoles(ctx, &iam.ListRolesInput{Marker: marker})
		if err != nil {
			fail(fmt.Errorf("iam:ListRoles: %w", err))
			return
		}
		for _, r := range page.Roles {
			if q != "" && !strings.Contains(strings.ToLower(aws.ToString(r.RoleName)), q) {
				continue
			}
			matched = append(matched, r)
		}
		if !page.IsTruncated || page.Marker == nil {
			break
		}
		marker = page.Marker
	}

	// ListRoles does not return RoleLastUsed; only GetRole does.
	lastUsed := make([]string, len(matched))
	for i := range lastUsed {
		lastUsed[i] = "n/a (use detail=true)"
	}
	if detail {
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for i := range matched {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				o, err := client.GetRole(ctx, &iam.GetRoleInput{RoleName: matched[i].RoleName})
				switch {
				case err != nil:
					lastUsed[i] = "? (GetRole failed)"
				case o.Role != nil && o.Role.RoleLastUsed != nil && o.Role.RoleLastUsed.LastUsedDate != nil:
					lastUsed[i] = fmtTime(o.Role.RoleLastUsed.LastUsedDate)
				default:
					lastUsed[i] = "never"
				}
			}(i)
		}
		wg.Wait()
	}

	for i, r := range matched {
		name := aws.ToString(r.RoleName)
		doc := aws.ToString(r.AssumeRolePolicyDocument)
		tr := parseTrust(doc, acct)
		var notes []string
		if strings.HasPrefix(name, "AWSReservedSSO_") {
			notes = append(notes, "SSO (Identity Center)")
		}
		if tr.crossAccount {
			notes = append(notes, "cross-account")
		}
		row := module.Row{
			Account: awsx.Account{ID: acct},
			Cells: []string{acct, name, aws.ToString(r.Arn), strings.Join(tr.principals, ", "),
				lastUsed[i], fmtTime(r.CreateDate), strings.Join(notes, "; ")},
			Detail: "Trust policy for " + aws.ToString(r.Arn) + ":\n\n" + prettyPolicy(doc),
		}
		if !send(ctx, out, row) {
			return
		}
	}
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

type trustSummary struct {
	principals   []string
	crossAccount bool
}

var acctRe = regexp.MustCompile(`^\d{12}$`)

// decodePolicy URL-decodes an IAM policy document when needed (the IAM API
// returns AssumeRolePolicyDocument URL-encoded).
func decodePolicy(doc string) string {
	if strings.HasPrefix(strings.TrimSpace(doc), "%7B") || strings.HasPrefix(strings.TrimSpace(doc), "%7b") || strings.Contains(doc, "%22") {
		if s, err := url.QueryUnescape(doc); err == nil {
			return s
		}
	}
	return doc
}

func prettyPolicy(doc string) string {
	dec := decodePolicy(doc)
	var v any
	if err := json.Unmarshal([]byte(dec), &v); err != nil {
		return dec
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// strList decodes a JSON string-or-array value.
func strList(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var r []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				r = append(r, s)
			}
		}
		return r
	}
	return nil
}

// parseTrust summarises the principals of Allow statements in a trust policy.
// base is the account that owns the role; principals from other accounts
// (or "*") mark the role cross-account.
func parseTrust(doc, base string) trustSummary {
	var pol struct {
		Statement json.RawMessage `json:"Statement"`
	}
	var ts trustSummary
	if err := json.Unmarshal([]byte(decodePolicy(doc)), &pol); err != nil {
		ts.principals = []string{"(unparseable trust policy)"}
		return ts
	}
	var stmts []map[string]any
	if json.Unmarshal(pol.Statement, &stmts) != nil {
		var one map[string]any
		if json.Unmarshal(pol.Statement, &one) == nil {
			stmts = []map[string]any{one}
		}
	}
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			ts.principals = append(ts.principals, s)
		}
	}
	for _, st := range stmts {
		if eff, _ := st["Effect"].(string); eff != "Allow" {
			continue
		}
		switch p := st["Principal"].(type) {
		case string:
			if p == "*" {
				add("* (anyone)")
				ts.crossAccount = true
			}
		case map[string]any:
			for kind, val := range p {
				for _, s := range strList(val) {
					switch kind {
					case "AWS":
						acct := principalAccount(s)
						switch {
						case s == "*":
							add("* (anyone)")
							ts.crossAccount = true
						case acct != "":
							add("acct:" + acct)
							if acct != base {
								ts.crossAccount = true
							}
						default:
							add(s)
						}
					case "Service":
						add("svc:" + s)
					case "Federated":
						add(federatedKind(s))
					default:
						add(kind + ":" + s)
					}
				}
			}
		}
	}
	sort.Strings(ts.principals)
	if len(ts.principals) == 0 {
		ts.principals = []string{"-"}
	}
	return ts
}

func principalAccount(s string) string {
	if acctRe.MatchString(s) {
		return s
	}
	if strings.HasPrefix(s, "arn:") {
		parts := strings.SplitN(s, ":", 6)
		if len(parts) >= 5 && acctRe.MatchString(parts[4]) {
			return parts[4]
		}
	}
	return ""
}

func federatedKind(s string) string {
	switch {
	case strings.Contains(s, ":saml-provider/"):
		return "SAML:" + s[strings.Index(s, ":saml-provider/")+len(":saml-provider/"):]
	case strings.Contains(s, ":oidc-provider/"):
		return "OIDC:" + s[strings.Index(s, ":oidc-provider/")+len(":oidc-provider/"):]
	case strings.HasSuffix(s, ".amazon.com") || strings.Contains(s, "cognito-identity"):
		return "web-identity:" + s
	}
	return "federated:" + s
}
