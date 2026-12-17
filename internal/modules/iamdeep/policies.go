package iamdeep

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type policiesModule struct{ newIAM factory }

func init() { module.Register(&policiesModule{newIAM: realFactory}) }

func (*policiesModule) ID() string       { return "iam-policies" }
func (*policiesModule) Category() string { return category }
func (*policiesModule) Name() string     { return "IAM policies: search by permission text" }
func (*policiesModule) Description() string {
	return "Search customer-managed IAM policies by name, action, resource or wildcard grants (iam:ListPolicies, iam:GetPolicyVersion)."
}
func (*policiesModule) Columns() []string {
	return []string{"Account", "Policy", "Attached (roles/users/groups)", "Statements", "Wildcard", "Updated", "Created"}
}
func (*policiesModule) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Policy name contains", Help: "case-insensitive substring"},
		{Key: "action", Label: "Action contains", Help: "substring in the decoded document, e.g. s3:DeleteBucket, iam:*, or *"},
		{Key: "resource", Label: "Resource contains", Help: "substring in a statement Resource"},
		{Key: "wildcard", Label: "Wildcard grants only", Help: "true = Allow with Action * or Resource *", Default: "false"},
		{Key: "only_attached", Label: "Only attached policies", Help: "true = skip policies not attached to anything", Default: "false"},
	}
}

type policyParams struct {
	query, action, resource string
	wildcard, onlyAttached  bool
}

func (m *policiesModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	p := policyParams{
		query:        strings.TrimSpace(params["query"]),
		action:       strings.TrimSpace(params["action"]),
		resource:     strings.TrimSpace(params["resource"]),
		wildcard:     isTrue(params["wildcard"]),
		onlyAttached: isTrue(params["only_attached"]),
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.account(ctx, m.newIAM(cfg), a, p)
		})
}

type polEntry struct {
	pol   iamtypes.Policy
	doc   string
	stmts []statement
	wild  bool
	err   error
	ents  string // entity detail
	cnt   string
}

func (m *policiesModule) account(ctx context.Context, api iamAPI, a awsx.Account, p policyParams) ([]module.Row, error) {
	var pols []iamtypes.Policy
	var marker *string
	for {
		out, err := api.ListPolicies(ctx, &iam.ListPoliciesInput{Scope: iamtypes.PolicyScopeTypeLocal, OnlyAttached: p.onlyAttached, Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListPolicies: %w", err)
		}
		for _, pl := range out.Policies {
			if scan.Contains(aws.ToString(pl.PolicyName), p.query) {
				pols = append(pols, pl)
			}
		}
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	es := make([]*polEntry, len(pols))
	parallelFor(len(pols), concurrency, func(i int) {
		e := &polEntry{pol: pols[i]}
		es[i] = e
		out, err := api.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: pols[i].Arn, VersionId: pols[i].DefaultVersionId})
		if err != nil {
			e.err = fmt.Errorf("GetPolicyVersion: %w", err)
			return
		}
		if out.PolicyVersion != nil {
			e.doc = decodeDoc(aws.ToString(out.PolicyVersion.Document))
		}
		e.stmts = parseStatements(e.doc)
		for _, s := range e.stmts {
			e.wild = e.wild || s.wildcard()
		}
	})

	var matches []*polEntry
	var rows []module.Row
	for _, e := range es {
		if e.err != nil {
			if p.action != "" || p.resource != "" || p.wildcard {
				rows = append(rows, m.errRow(a, e))
			}
			continue
		}
		if p.wildcard && !e.wild {
			continue
		}
		if p.action != "" || p.resource != "" {
			// action and resource must hit the same statement when both are given
			hit := false
			for _, s := range e.stmts {
				if (p.action == "" || anyContains(s.Action, p.action)) && (p.resource == "" || anyContains(s.Resource, p.resource)) {
					hit = true
				}
			}
			if !hit {
				continue
			}
		}
		matches = append(matches, e)
	}
	parallelFor(len(matches), concurrency, func(i int) { m.entities(ctx, api, matches[i]) })
	for _, e := range matches {
		rows = append(rows, m.row(a, e))
	}
	return rows, nil
}

func (m *policiesModule) errRow(a awsx.Account, e *polEntry) module.Row {
	return module.Row{Account: a, Err: e.err,
		Cells:  []string{scan.Label(a), aws.ToString(e.pol.PolicyName), "n/a", "n/a", "n/a", dateOrDash(e.pol.UpdateDate), dateOrDash(e.pol.CreateDate)},
		Detail: fmt.Sprintf("Policy: %s\nARN: %s\nCould not read the document: %v", aws.ToString(e.pol.PolicyName), aws.ToString(e.pol.Arn), e.err)}
}

func (m *policiesModule) entities(ctx context.Context, api iamAPI, e *polEntry) {
	var roles, users, groups []string
	var marker *string
	for {
		out, err := api.ListEntitiesForPolicy(ctx, &iam.ListEntitiesForPolicyInput{PolicyArn: e.pol.Arn, Marker: marker})
		if err != nil {
			e.cnt = "n/a"
			e.ents = "ListEntitiesForPolicy unavailable: " + errText(err)
			return
		}
		for _, r := range out.PolicyRoles {
			roles = append(roles, aws.ToString(r.RoleName))
		}
		for _, u := range out.PolicyUsers {
			users = append(users, aws.ToString(u.UserName))
		}
		for _, g := range out.PolicyGroups {
			groups = append(groups, aws.ToString(g.GroupName))
		}
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	e.cnt = fmt.Sprintf("%d/%d/%d", len(roles), len(users), len(groups))
	e.ents = fmt.Sprintf("Attached roles (%d): %s\nAttached users (%d): %s\nAttached groups (%d): %s",
		len(roles), joinOr(roles, "none"), len(users), joinOr(users, "none"), len(groups), joinOr(groups, "none"))
}

func (m *policiesModule) row(a awsx.Account, e *polEntry) module.Row {
	name := aws.ToString(e.pol.PolicyName)
	return module.Row{Account: a,
		Cells: []string{scan.Label(a), name, e.cnt, fmt.Sprint(len(e.stmts)), yesno(e.wild), dateOrDash(e.pol.UpdateDate), dateOrDash(e.pol.CreateDate)},
		Detail: fmt.Sprintf("Policy: %s\nARN: %s\nDefault version: %s\nWildcard (Allow with Action * or Resource *): %s\n\n%s\n\nDocument:\n%s\n",
			name, aws.ToString(e.pol.Arn), aws.ToString(e.pol.DefaultVersionId), yesno(e.wild), e.ents, prettyDoc(e.doc))}
}
