package orgfind

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/identitystore"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/ssoadmin/types"
	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type ssoAPI interface {
	ListInstances(ctx context.Context, in *ssoadmin.ListInstancesInput, opts ...func(*ssoadmin.Options)) (*ssoadmin.ListInstancesOutput, error)
	ListPermissionSets(ctx context.Context, in *ssoadmin.ListPermissionSetsInput, opts ...func(*ssoadmin.Options)) (*ssoadmin.ListPermissionSetsOutput, error)
	DescribePermissionSet(ctx context.Context, in *ssoadmin.DescribePermissionSetInput, opts ...func(*ssoadmin.Options)) (*ssoadmin.DescribePermissionSetOutput, error)
	ListAccountsForProvisionedPermissionSet(ctx context.Context, in *ssoadmin.ListAccountsForProvisionedPermissionSetInput, opts ...func(*ssoadmin.Options)) (*ssoadmin.ListAccountsForProvisionedPermissionSetOutput, error)
	ListAccountAssignments(ctx context.Context, in *ssoadmin.ListAccountAssignmentsInput, opts ...func(*ssoadmin.Options)) (*ssoadmin.ListAccountAssignmentsOutput, error)
}

type idsAPI interface {
	DescribeUser(ctx context.Context, in *identitystore.DescribeUserInput, opts ...func(*identitystore.Options)) (*identitystore.DescribeUserOutput, error)
	DescribeGroup(ctx context.Context, in *identitystore.DescribeGroupInput, opts ...func(*identitystore.Options)) (*identitystore.DescribeGroupOutput, error)
}

type ssoModule struct {
	newSSO func(env awsx.Env) ssoAPI
	newIDS func(env awsx.Env) idsAPI
	newOrg orgFactory
}

func init() {
	module.Register(&ssoModule{
		newSSO: func(env awsx.Env) ssoAPI { return ssoadmin.NewFromConfig(env.Base) },
		newIDS: func(env awsx.Env) idsAPI { return identitystore.NewFromConfig(env.Base) },
		newOrg: defaultOrg,
	})
}

func (*ssoModule) ID() string       { return "sso-assignments" }
func (*ssoModule) Category() string { return category }
func (*ssoModule) Name() string     { return "Identity Center assignments (who can access which account)" }
func (*ssoModule) Description() string {
	return "Lists IAM Identity Center permission-set assignments per account, with user/group names. Run it in the region where Identity Center is configured."
}
func (*ssoModule) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Search", Help: "substring of user, group, permission set or account"},
		{Key: "principal_type", Label: "Principal type", Help: "optional: USER|GROUP"},
		{Key: "permission_set", Label: "Permission set", Help: "optional: name substring or ARN"},
		{Key: "account", Label: "Account", Help: "optional: 12-digit account id"},
	}
}
func (*ssoModule) Columns() []string {
	return []string{"Account ID", "Account Name", "Permission set", "Principal type", "Principal name"}
}

// nameCache resolves principal ids to names once each, even under concurrency.
type nameCache struct {
	mu      sync.Mutex
	entries map[string]*nameEntry
	api     idsAPI
	storeID string
}

type nameEntry struct {
	mu   sync.Mutex // held while resolving, so each id is looked up once
	name string
	done bool
}

func (c *nameCache) get(ctx context.Context, typ, id string) string {
	key := typ + "/" + id
	c.mu.Lock()
	e := c.entries[key]
	if e == nil {
		e = &nameEntry{}
		c.entries[key] = e
	}
	c.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.done {
		e.done = true
		e.name = c.resolve(ctx, typ, id)
	}
	return e.name
}

func (c *nameCache) resolve(ctx context.Context, typ, id string) string {
	var name string
	func() {
		switch typ {
		case "USER":
			o, err := c.api.DescribeUser(ctx, &identitystore.DescribeUserInput{IdentityStoreId: aws.String(c.storeID), UserId: aws.String(id)})
			if err != nil {
				name = "n/a (" + id + ")"
				return
			}
			name = aws.ToString(o.UserName)
			if name == "" {
				name = aws.ToString(o.DisplayName)
			}
		case "GROUP":
			o, err := c.api.DescribeGroup(ctx, &identitystore.DescribeGroupInput{IdentityStoreId: aws.String(c.storeID), GroupId: aws.String(id)})
			if err != nil {
				name = "n/a (" + id + ")"
				return
			}
			name = aws.ToString(o.DisplayName)
		default:
			name = id
		}
		if name == "" {
			name = id
		}
	}()
	return name
}

func (m *ssoModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	ptype, err := oneOf(params, "principal_type", "USER", "GROUP")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	psFilter := strings.TrimSpace(params["permission_set"])
	acctFilter := strings.TrimSpace(params["account"])
	sso := m.newSSO(env)
	ids := m.newIDS(env)
	org := m.newOrg(env)
	region := env.Base.Region
	return stream(ctx, len(m.Columns()), func(ctx context.Context) ([]module.Row, error) {
		var inst *ssotypes.InstanceMetadata
		var token *string
		for {
			p, err := sso.ListInstances(ctx, &ssoadmin.ListInstancesInput{NextToken: token})
			if err != nil {
				if scan.Code(err) == "AccessDeniedException" || scan.Code(err) == "AccessDenied" {
					return nil, fmt.Errorf("access denied listing IAM Identity Center instances in %s: Identity Center is managed from the management account or a delegated admin: %w", region, err)
				}
				return nil, fmt.Errorf("ssoadmin ListInstances: %w", err)
			}
			if len(p.Instances) > 0 {
				inst = &p.Instances[0]
				break
			}
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		if inst == nil {
			return nil, fmt.Errorf("no IAM Identity Center instance found in region %q: set --profile / region to the region where Identity Center is enabled (and use the management or delegated admin account)", region)
		}
		instArn := aws.ToString(inst.InstanceArn)
		cache := &nameCache{entries: map[string]*nameEntry{}, api: ids, storeID: aws.ToString(inst.IdentityStoreId)}

		// Account names (best effort).
		acctNames := map[string]string{}
		for token = nil; ; {
			p, err := org.ListAccounts(ctx, &organizations.ListAccountsInput{NextToken: token})
			if err != nil {
				break
			}
			for _, a := range p.Accounts {
				acctNames[aws.ToString(a.Id)] = aws.ToString(a.Name)
			}
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}

		// Permission sets.
		var psArns []string
		for token = nil; ; {
			p, err := sso.ListPermissionSets(ctx, &ssoadmin.ListPermissionSetsInput{InstanceArn: aws.String(instArn), NextToken: token})
			if err != nil {
				return nil, fmt.Errorf("ssoadmin ListPermissionSets: %w", err)
			}
			psArns = append(psArns, p.PermissionSets...)
			if p.NextToken == nil || *p.NextToken == "" {
				break
			}
			token = p.NextToken
		}
		type ps struct{ arn, name string }
		sets := make([]ps, len(psArns))
		forEach(ctx, 8, len(psArns), func(i int) {
			sets[i] = ps{arn: psArns[i], name: psArns[i]}
			if d, err := sso.DescribePermissionSet(ctx, &ssoadmin.DescribePermissionSetInput{InstanceArn: aws.String(instArn), PermissionSetArn: aws.String(psArns[i])}); err == nil && d.PermissionSet != nil && d.PermissionSet.Name != nil {
				sets[i].name = *d.PermissionSet.Name
			}
		})
		var keep []ps
		for _, s := range sets {
			if psFilter != "" && !scan.Contains(s.name, psFilter) && s.arn != psFilter {
				continue
			}
			keep = append(keep, s)
		}

		// (permission set) -> accounts, then (account, permission set) -> assignments.
		type pair struct {
			ps   ps
			acct string
		}
		perPS := make([][]string, len(keep))
		perPSErr := make([]error, len(keep))
		forEach(ctx, 8, len(keep), func(i int) {
			var tok *string
			for {
				p, err := sso.ListAccountsForProvisionedPermissionSet(ctx, &ssoadmin.ListAccountsForProvisionedPermissionSetInput{InstanceArn: aws.String(instArn), PermissionSetArn: aws.String(keep[i].arn), NextToken: tok})
				if err != nil {
					perPSErr[i] = err
					return
				}
				perPS[i] = append(perPS[i], p.AccountIds...)
				if p.NextToken == nil || *p.NextToken == "" {
					return
				}
				tok = p.NextToken
			}
		})
		var rows []module.Row
		var pairs []pair
		for i, k := range keep {
			if perPSErr[i] != nil {
				rows = append(rows, module.Row{Cells: []string{"ERROR", "", k.name, "", perPSErr[i].Error()}, Err: fmt.Errorf("permission set %s: %w", k.name, perPSErr[i]),
					Detail: "Could not list accounts for permission set " + k.name + ": " + perPSErr[i].Error()})
				continue
			}
			for _, a := range perPS[i] {
				if acctFilter != "" && a != acctFilter {
					continue
				}
				pairs = append(pairs, pair{k, a})
			}
		}
		results := make([][]module.Row, len(pairs))
		forEach(ctx, 8, len(pairs), func(i int) {
			pr := pairs[i]
			var tok *string
			for {
				p, err := sso.ListAccountAssignments(ctx, &ssoadmin.ListAccountAssignmentsInput{InstanceArn: aws.String(instArn), AccountId: aws.String(pr.acct), PermissionSetArn: aws.String(pr.ps.arn), NextToken: tok})
				if err != nil {
					results[i] = append(results[i], module.Row{Cells: []string{pr.acct, acctNames[pr.acct], pr.ps.name, "", "n/a: " + scan.Code(err)}, Err: fmt.Errorf("account %s / %s: %w", pr.acct, pr.ps.name, err),
						Detail: "Could not list assignments: " + err.Error()})
					return
				}
				for _, a := range p.AccountAssignments {
					typ := string(a.PrincipalType)
					if ptype != "" && typ != ptype {
						continue
					}
					name := cache.get(ctx, typ, aws.ToString(a.PrincipalId))
					an := acctNames[pr.acct]
					if query != "" && !scan.Contains(name, query) && !scan.Contains(pr.ps.name, query) && !scan.Contains(pr.acct, query) && !scan.Contains(an, query) {
						continue
					}
					results[i] = append(results[i], module.Row{
						Account: awsx.Account{ID: pr.acct, Name: an},
						Cells:   []string{pr.acct, an, pr.ps.name, typ, name},
						Detail: lines("Account: "+pr.acct+" ("+an+")", "Permission set: "+pr.ps.name, "Permission set ARN: "+pr.ps.arn,
							"Principal: "+typ+" "+name, "Principal id: "+aws.ToString(a.PrincipalId)),
					})
				}
				if p.NextToken == nil || *p.NextToken == "" {
					return
				}
				tok = p.NextToken
			}
		})
		var data []module.Row
		for _, r := range results {
			data = append(data, r...)
		}
		sort.SliceStable(data, func(i, j int) bool {
			a, b := data[i].Cells, data[j].Cells
			for k := 0; k < 5; k++ {
				if a[k] != b[k] {
					return a[k] < b[k]
				}
			}
			return false
		})
		return append(rows, data...), nil
	}), nil
}
