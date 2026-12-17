package orgfind

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type accountsModule struct{ newOrg orgFactory }

func init() { module.Register(&accountsModule{newOrg: defaultOrg}) }

func (*accountsModule) ID() string       { return "org-accounts" }
func (*accountsModule) Category() string { return category }
func (*accountsModule) Name() string     { return "Organization accounts (all statuses + OU path)" }
func (*accountsModule) Description() string {
	return "Lists every account in the organization (including SUSPENDED / PENDING_CLOSURE) with its OU path. Needs the management or a delegated admin account."
}
func (*accountsModule) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Search", Help: "substring of account id, name or email"},
		{Key: "status", Label: "Status", Help: "optional: ACTIVE|SUSPENDED|PENDING_CLOSURE"},
		{Key: "joined", Label: "Joined method", Help: "optional: CREATED|INVITED (INVITED accounts have no OrganizationAccountAccessRole)"},
		{Key: "ou", Label: "OU path", Help: "substring of the OU path, e.g. Prod/Payments"},
	}
}
func (*accountsModule) Columns() []string {
	return []string{"Account ID", "Name", "Email", "Status", "Joined", "JoinedDate", "OU path", "Management?"}
}

func (m *accountsModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	status, err := oneOf(params, "status", "ACTIVE", "SUSPENDED", "PENDING_CLOSURE")
	if err != nil {
		return nil, err
	}
	joined, err := oneOf(params, "joined", "CREATED", "INVITED")
	if err != nil {
		return nil, err
	}
	query, ou := strings.TrimSpace(params["query"]), strings.TrimSpace(params["ou"])
	api := m.newOrg(env)
	return stream(ctx, len(m.Columns()), func(ctx context.Context) ([]module.Row, error) {
		org, err := api.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
		if err != nil {
			return nil, wrapOrgErr(err)
		}
		mgmt := ""
		if org.Organization != nil {
			mgmt = aws.ToString(org.Organization.MasterAccountId)
		}
		var accts []orgtypes.Account
		var token *string
		for {
			p, err := api.ListAccounts(ctx, &organizations.ListAccountsInput{NextToken: token})
			if err != nil {
				return nil, wrapOrgErr(fmt.Errorf("organizations ListAccounts: %w", err))
			}
			accts = append(accts, p.Accounts...)
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		paths, perr := ouPaths(ctx, api)
		var rows []module.Row
		for _, a := range accts {
			id := aws.ToString(a.Id)
			st := accountStatus(a)
			jm := string(a.JoinedMethod)
			if status != "" && st != status {
				continue
			}
			if joined != "" && jm != joined {
				continue
			}
			path := paths[id]
			if perr != nil {
				path = "n/a"
			}
			if ou != "" && !scan.Contains(path, ou) {
				continue
			}
			if query != "" && !scan.Contains(id, query) && !scan.Contains(aws.ToString(a.Name), query) && !scan.Contains(aws.ToString(a.Email), query) {
				continue
			}
			isMgmt := ""
			if id == mgmt {
				isMgmt = "yes"
			}
			det := []string{
				"Account: " + id + " (" + aws.ToString(a.Name) + ")",
				"Email: " + aws.ToString(a.Email),
				"Status: " + st,
				"Joined: " + jm + " " + fmtTime(a.JoinedTimestamp),
				"OU path: " + path,
				"ARN: " + aws.ToString(a.Arn),
			}
			if isMgmt != "" {
				det = append(det, "This is the organization's management account.")
			}
			if jm == string(orgtypes.AccountJoinedMethodInvited) {
				det = append(det, "NOTE: this account was INVITED, not created by the organization, so the default cross-account role OrganizationAccountAccessRole may not exist. Use a profile or a role you set up manually.")
			}
			if perr != nil {
				det = append(det, "OU path unavailable: "+perr.Error())
			}
			rows = append(rows, module.Row{
				Account: awsx.Account{ID: id, Name: aws.ToString(a.Name), Email: aws.ToString(a.Email)},
				Cells:   []string{id, aws.ToString(a.Name), aws.ToString(a.Email), st, jm, fmtTime(a.JoinedTimestamp), path, isMgmt},
				Detail:  lines(det...),
			})
		}
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Cells[1] < rows[j].Cells[1] })
		return rows, nil
	}), nil
}

func accountStatus(a orgtypes.Account) string {
	if a.State != "" {
		return string(a.State)
	}
	return string(a.Status)
}

// ouPaths walks the OU tree from the roots and returns account id -> "Root/OU/OU".
func ouPaths(ctx context.Context, api orgAPI) (map[string]string, error) {
	roots, err := listRoots(ctx, api)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var walk func(parentID, path string) error
	walk = func(parentID, path string) error {
		var token *string
		for {
			p, err := api.ListAccountsForParent(ctx, &organizations.ListAccountsForParentInput{ParentId: aws.String(parentID), NextToken: token})
			if err != nil {
				return err
			}
			for _, a := range p.Accounts {
				out[aws.ToString(a.Id)] = path
			}
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		for token = nil; ; {
			p, err := api.ListOrganizationalUnitsForParent(ctx, &organizations.ListOrganizationalUnitsForParentInput{ParentId: aws.String(parentID), NextToken: token})
			if err != nil {
				return err
			}
			for _, u := range p.OrganizationalUnits {
				if err := walk(aws.ToString(u.Id), path+"/"+aws.ToString(u.Name)); err != nil {
					return err
				}
			}
			if p.NextToken == nil || *p.NextToken == "" {
				return nil
			}
			token = p.NextToken
		}
	}
	for _, r := range roots {
		if err := walk(aws.ToString(r.Id), aws.ToString(r.Name)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func listRoots(ctx context.Context, api orgAPI) ([]orgtypes.Root, error) {
	var roots []orgtypes.Root
	var token *string
	for {
		p, err := api.ListRoots(ctx, &organizations.ListRootsInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		roots = append(roots, p.Roots...)
		if p.NextToken == nil || *p.NextToken == "" {
			return roots, nil
		}
		token = p.NextToken
	}
}
