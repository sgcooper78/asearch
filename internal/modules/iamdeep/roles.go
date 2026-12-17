package iamdeep

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type rolesModule struct {
	newIAM factory
	now    func() time.Time
}

func init() { module.Register(&rolesModule{newIAM: realFactory, now: time.Now}) }

func (*rolesModule) ID() string       { return "iam-roles-deep" }
func (*rolesModule) Category() string { return category }
func (*rolesModule) Name() string     { return "IAM roles: deep search (name, trust, permissions)" }
func (*rolesModule) Description() string {
	return "Search IAM roles by name, trust policy, attached/inline policies and actions; find unused or admin-like roles (iam:GetAccountAuthorizationDetails)."
}
func (*rolesModule) Columns() []string {
	return []string{"Account", "Role", "Matched in", "Trusts", "AdminLike", "Policies", "LastUsed", "Created"}
}
func (*rolesModule) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Search text", Help: "case-insensitive substring (optional)"},
		{Key: "scope", Label: "Scope", Help: "name | trust | policy | all (name = role name/path/tags; trust = trust policy text; policy = attached/inline policy names and customer-managed/inline document text)", Default: "all"},
		{Key: "action", Label: "Action", Help: "substring searched in inline and customer-managed policy actions, e.g. s3:* or iam:PassRole (AWS-managed policy documents are not fetched)"},
		{Key: "unused_days", Label: "Unused for N days", Help: "only roles last used more than N days ago, or never used"},
		{Key: "admin", Label: "Admin-like only", Help: "true = AdministratorAccess attached or an Allow of Action * on Resource *", Default: "false"},
		{Key: "service_linked", Label: "Include service-linked", Help: "true = include AWSServiceRoleFor* roles (path /aws-service-role/)", Default: "false"},
	}
}

type roleParams struct {
	query, scope, action string
	unused               int
	hasUnused            bool
	admin, serviceLinked bool
}

func (m *rolesModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	p := roleParams{
		query:         strings.TrimSpace(params["query"]),
		scope:         strings.ToLower(strings.TrimSpace(params["scope"])),
		action:        strings.TrimSpace(params["action"]),
		admin:         isTrue(params["admin"]),
		serviceLinked: isTrue(params["service_linked"]),
	}
	if p.scope == "" {
		p.scope = "all"
	}
	switch p.scope {
	case "name", "trust", "policy", "all":
	default:
		return nil, fmt.Errorf("scope must be name, trust, policy or all, got %q", p.scope)
	}
	var err error
	if p.unused, p.hasUnused, err = intParam(params, "unused_days"); err != nil {
		return nil, err
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.account(ctx, m.newIAM(cfg), a, p)
		})
}

type authDetails struct {
	roles   []iamtypes.RoleDetail
	managed map[string]string // policy ARN -> decoded default version document
}

func fetchAuthDetails(ctx context.Context, api iamAPI) (*authDetails, error) {
	d := &authDetails{managed: map[string]string{}}
	var marker *string
	for {
		out, err := api.GetAccountAuthorizationDetails(ctx, &iam.GetAccountAuthorizationDetailsInput{
			Filter: []iamtypes.EntityType{iamtypes.EntityTypeRole, iamtypes.EntityTypeLocalManagedPolicy},
			Marker: marker,
		})
		if err != nil {
			return nil, fmt.Errorf("GetAccountAuthorizationDetails: %w", err)
		}
		d.roles = append(d.roles, out.RoleDetailList...)
		for _, mp := range out.Policies {
			var doc *string
			for _, v := range mp.PolicyVersionList {
				if v.IsDefaultVersion || (mp.DefaultVersionId != nil && v.VersionId != nil && *v.VersionId == *mp.DefaultVersionId) {
					doc = v.Document
					break
				}
			}
			if doc != nil {
				d.managed[aws.ToString(mp.Arn)] = decodeDoc(*doc)
			}
		}
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	return d, nil
}

func isServiceLinked(r iamtypes.RoleDetail) bool {
	return strings.HasPrefix(aws.ToString(r.RoleName), "AWSServiceRoleFor") ||
		strings.HasPrefix(aws.ToString(r.Path), "/aws-service-role/")
}

func isAdminPolicyARN(arn, name string) bool {
	return name == "AdministratorAccess" || strings.HasSuffix(arn, "/AdministratorAccess")
}

func (m *rolesModule) account(ctx context.Context, api iamAPI, a awsx.Account, p roleParams) ([]module.Row, error) {
	d, err := fetchAuthDetails(ctx, api)
	if err != nil {
		return nil, err
	}
	now := m.now()
	var rows []module.Row
	for _, r := range d.roles {
		if !p.serviceLinked && isServiceLinked(r) {
			continue
		}
		name := aws.ToString(r.RoleName)
		trust := decodeDoc(aws.ToString(r.AssumeRolePolicyDocument))

		// Admin-like and policy-derived facts.
		admin := false
		for _, ap := range r.AttachedManagedPolicies {
			if isAdminPolicyARN(aws.ToString(ap.PolicyArn), aws.ToString(ap.PolicyName)) {
				admin = true
			}
			if doc, ok := d.managed[aws.ToString(ap.PolicyArn)]; ok && docAdmin(doc) {
				admin = true
			}
		}
		for _, ip := range r.RolePolicyList {
			if docAdmin(decodeDoc(aws.ToString(ip.PolicyDocument))) {
				admin = true
			}
		}
		if p.admin && !admin {
			continue
		}

		// Unused filter.
		last := (*time.Time)(nil)
		if r.RoleLastUsed != nil {
			last = r.RoleLastUsed.LastUsedDate
		}
		if p.hasUnused && last != nil && !last.IsZero() && daysSince(now, *last) <= p.unused {
			continue
		}

		var matched, excerpts []string
		add := func(label string, ex []string) {
			matched = append(matched, label)
			for _, e := range ex {
				excerpts = append(excerpts, label+": "+e)
			}
		}
		q := p.query
		if q != "" {
			sc := p.scope
			if sc == "name" || sc == "all" {
				if scan.Contains(name, q) {
					matched = append(matched, "name")
				}
				if scan.Contains(aws.ToString(r.Path), q) {
					matched = append(matched, "path")
				}
				for _, t := range r.Tags {
					if scan.Contains(aws.ToString(t.Key), q) || scan.Contains(aws.ToString(t.Value), q) {
						matched = append(matched, "tag "+aws.ToString(t.Key))
					}
				}
			}
			if (sc == "trust" || sc == "all") && scontains(trust, q) {
				add("trust", docTextExcerpts(trust, q))
			}
			if sc == "policy" || sc == "all" {
				for _, ap := range r.AttachedManagedPolicies {
					pn := aws.ToString(ap.PolicyName)
					if scan.Contains(pn, q) {
						matched = append(matched, "attached policy "+pn)
					}
					if doc, ok := d.managed[aws.ToString(ap.PolicyArn)]; ok && scontains(doc, q) {
						add("managed policy "+pn, docTextExcerpts(doc, q))
					}
				}
				for _, ip := range r.RolePolicyList {
					pn := aws.ToString(ip.PolicyName)
					doc := decodeDoc(aws.ToString(ip.PolicyDocument))
					switch {
					case scontains(doc, q):
						add("inline policy "+pn, docTextExcerpts(doc, q))
					case scan.Contains(pn, q):
						matched = append(matched, "inline policy "+pn)
					}
				}
			}
			if len(matched) == 0 {
				continue
			}
		}
		if p.action != "" {
			found := false
			for _, ap := range r.AttachedManagedPolicies {
				if doc, ok := d.managed[aws.ToString(ap.PolicyArn)]; ok {
					if ex := docActionExcerpts(doc, p.action); len(ex) > 0 {
						found = true
						add("action in managed policy "+aws.ToString(ap.PolicyName), ex)
					}
				}
			}
			for _, ip := range r.RolePolicyList {
				if ex := docActionExcerpts(decodeDoc(aws.ToString(ip.PolicyDocument)), p.action); len(ex) > 0 {
					found = true
					add("action in inline policy "+aws.ToString(ip.PolicyName), ex)
				}
			}
			if !found {
				continue
			}
		}

		matched = uniq(matched)
		rows = append(rows, m.row(a, r, trust, matched, excerpts, admin, last))
	}
	return rows, nil
}

func summarizeTrust(trust string) []string {
	var out []string
	for _, st := range parseStatements(trust) {
		if st.Effect != "Allow" {
			continue
		}
		for kind, vals := range st.Principal {
			for _, v := range vals {
				switch kind {
				case "Service":
					out = append(out, "svc:"+v)
				case "Federated":
					switch {
					case strings.Contains(v, ":saml-provider/"):
						out = append(out, "SAML:"+v[strings.LastIndex(v, "/")+1:])
					case strings.Contains(v, ":oidc-provider/"):
						out = append(out, "OIDC:"+v[strings.Index(v, "oidc-provider/")+len("oidc-provider/"):])
					default:
						out = append(out, "fed:"+v)
					}
				case "AWS":
					out = append(out, awsPrincipal(v))
				default:
					out = append(out, strings.ToLower(kind)+":"+v)
				}
			}
		}
	}
	return sorted(uniq(out))
}

func awsPrincipal(v string) string {
	if v == "*" {
		return "*"
	}
	if strings.HasPrefix(v, "arn:") {
		parts := strings.Split(v, ":")
		if len(parts) > 4 && parts[4] != "" {
			return "acct:" + parts[4]
		}
	}
	if len(v) == 12 && strings.Trim(v, "0123456789") == "" {
		return "acct:" + v
	}
	return "aws:" + v
}

func (m *rolesModule) row(a awsx.Account, r iamtypes.RoleDetail, trust string, matched, excerpts []string, admin bool, last *time.Time) module.Row {
	name := aws.ToString(r.RoleName)
	lastStr := "never"
	if last != nil && !last.IsZero() {
		lastStr = date(last)
		if r.RoleLastUsed.Region != nil && *r.RoleLastUsed.Region != "" {
			lastStr += " (" + *r.RoleLastUsed.Region + ")"
		}
	}
	var att, inl []string
	for _, ap := range r.AttachedManagedPolicies {
		att = append(att, aws.ToString(ap.PolicyName))
	}
	for _, ip := range r.RolePolicyList {
		inl = append(inl, aws.ToString(ip.PolicyName))
	}
	trusts := summarizeTrust(trust)
	var tags []string
	for _, t := range r.Tags {
		tags = append(tags, aws.ToString(t.Key)+"="+aws.ToString(t.Value))
	}
	boundary := "none"
	if r.PermissionsBoundary != nil {
		boundary = aws.ToString(r.PermissionsBoundary.PermissionsBoundaryArn)
	}
	matchedStr := "-"
	if len(matched) > 0 {
		matchedStr = strings.Join(matched, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Role: %s\nARN: %s\nPath: %s\nAdmin-like: %s\nLast used: %s\nCreated: %s\n", name, aws.ToString(r.Arn), aws.ToString(r.Path), yesno(admin), lastStr, date(r.CreateDate))
	fmt.Fprintf(&b, "Permissions boundary: %s\nMax session duration: n/a (not returned by GetAccountAuthorizationDetails; see iam:GetRole)\n", boundary)
	fmt.Fprintf(&b, "Tags: %s\nMatched in: %s\n\nAttached policies: %s\nInline policies: %s\n", joinOr(tags, "none"), matchedStr, joinOr(att, "none"), joinOr(inl, "none"))
	b.WriteString("\nTrust policy:\n" + prettyDoc(trust) + "\n")
	if len(excerpts) > 0 {
		b.WriteString("\nMatching statements:\n")
		for _, e := range excerpts {
			b.WriteString("  " + e + "\n")
		}
	}
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), name, matchedStr, joinOr(trusts, "-"), yesno(admin),
			fmt.Sprintf("%d attached, %d inline", len(att), len(inl)), lastStr, date(r.CreateDate)},
		Detail: b.String(),
	}
}
