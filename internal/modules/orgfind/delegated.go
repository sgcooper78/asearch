package orgfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type delegatedModule struct{ newOrg orgFactory }

func init() { module.Register(&delegatedModule{newOrg: defaultOrg}) }

func (*delegatedModule) ID() string       { return "org-delegated" }
func (*delegatedModule) Category() string { return category }
func (*delegatedModule) Name() string     { return "Delegated administrators & trusted services" }
func (*delegatedModule) Description() string {
	return "Shows which accounts are delegated administrators for which services, and which AWS services have trusted access to the organization."
}
func (*delegatedModule) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Search", Help: "substring of account, name or service principal"}}
}
func (*delegatedModule) Columns() []string {
	return []string{"Kind", "Account / Service principal", "Name", "Services / Enabled date"}
}

func (m *delegatedModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	query := strings.TrimSpace(params["query"])
	api := m.newOrg(env)
	return stream(ctx, len(m.Columns()), func(ctx context.Context) ([]module.Row, error) {
		var admins []orgtypes.DelegatedAdministrator
		var token *string
		for {
			p, err := api.ListDelegatedAdministrators(ctx, &organizations.ListDelegatedAdministratorsInput{NextToken: token})
			if err != nil {
				return nil, wrapOrgErr(fmt.Errorf("organizations ListDelegatedAdministrators: %w", err))
			}
			admins = append(admins, p.DelegatedAdministrators...)
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		var rows []module.Row
		for _, a := range admins {
			id := aws.ToString(a.Id)
			var svcs []string
			var serr error
			for token = nil; ; {
				p, err := api.ListDelegatedServicesForAccount(ctx, &organizations.ListDelegatedServicesForAccountInput{AccountId: aws.String(id), NextToken: token})
				if err != nil {
					serr = err
					break
				}
				for _, s := range p.DelegatedServices {
					svcs = append(svcs, aws.ToString(s.ServicePrincipal))
				}
				if p.NextToken == nil || *p.NextToken == "" {
					break
				}
				token = p.NextToken
			}
			list := strings.Join(svcs, ", ")
			if serr != nil {
				list = "n/a"
			}
			name := aws.ToString(a.Name)
			if query != "" && !scan.Contains(id, query) && !scan.Contains(name, query) && !scan.Contains(list, query) {
				continue
			}
			det := []string{"Delegated administrator: " + id + " (" + name + ")", "Email: " + aws.ToString(a.Email),
				"Delegation enabled: " + fmtTime(a.DelegationEnabledDate), "Services:"}
			if serr != nil {
				det = append(det, "  n/a: "+serr.Error())
			}
			for _, s := range svcs {
				det = append(det, "  "+s)
			}
			rows = append(rows, module.Row{
				Account: awsx.Account{ID: id, Name: name, Email: aws.ToString(a.Email)},
				Cells:   []string{"delegated-admin", id, name, list},
				Detail:  lines(det...),
			})
		}
		for token = nil; ; {
			p, err := api.ListAWSServiceAccessForOrganization(ctx, &organizations.ListAWSServiceAccessForOrganizationInput{NextToken: token})
			if err != nil {
				return rows, wrapOrgErr(fmt.Errorf("organizations ListAWSServiceAccessForOrganization: %w", err))
			}
			for _, s := range p.EnabledServicePrincipals {
				sp := aws.ToString(s.ServicePrincipal)
				if query != "" && !scan.Contains(sp, query) {
					continue
				}
				rows = append(rows, module.Row{
					Cells:  []string{"trusted-service", sp, "", fmtTime(s.DateEnabled)},
					Detail: lines("Trusted service: "+sp, "Trusted access enabled: "+fmtTime(s.DateEnabled)),
				})
			}
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		return rows, nil
	}), nil
}
