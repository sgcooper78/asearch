package orgfind

import (
	"context"
	"encoding/json"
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

var policyTypes = []string{"SERVICE_CONTROL_POLICY", "TAG_POLICY", "BACKUP_POLICY", "AISERVICES_OPT_OUT_POLICY"}

type policiesModule struct{ newOrg orgFactory }

func init() { module.Register(&policiesModule{newOrg: defaultOrg}) }

func (*policiesModule) ID() string       { return "org-policies" }
func (*policiesModule) Category() string { return category }
func (*policiesModule) Name() string     { return "Organization policies (SCP, tag, backup, AI opt-out)" }
func (*policiesModule) Description() string {
	return "Lists organization policies with where they are attached; search policy JSON (e.g. ec2:RunInstances or a region) or find SCPs with Deny statements."
}
func (*policiesModule) Params() []module.Param {
	return []module.Param{
		{Key: "type", Label: "Type", Help: "optional: SERVICE_CONTROL_POLICY|TAG_POLICY|BACKUP_POLICY|AISERVICES_OPT_OUT_POLICY"},
		{Key: "query", Label: "Search", Help: "substring of name, description or policy JSON"},
		{Key: "deny", Label: "Deny only", Help: "true = only SCPs containing a Deny statement"},
	}
}
func (*policiesModule) Columns() []string {
	return []string{"Policy", "Type", "AWS managed?", "Targets", "Description", "Updated"}
}

type polResult struct {
	sum     orgtypes.PolicySummary
	content string
	targets []orgtypes.PolicyTargetSummary
	derr    error
	terr    error
}

func (m *policiesModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	typ, err := oneOf(params, "type", policyTypes...)
	if err != nil {
		return nil, err
	}
	deny, err := optBool(params, "deny")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	types := policyTypes
	if typ != "" {
		types = []string{typ}
	}
	if deny {
		types = []string{"SERVICE_CONTROL_POLICY"}
		if typ != "" && typ != "SERVICE_CONTROL_POLICY" {
			return nil, fmt.Errorf("deny=true only applies to SERVICE_CONTROL_POLICY, not %s", typ)
		}
	}
	api := m.newOrg(env)
	return stream(ctx, len(m.Columns()), func(ctx context.Context) ([]module.Row, error) {
		var sums []orgtypes.PolicySummary
		for _, t := range types {
			var token *string
			for {
				p, err := api.ListPolicies(ctx, &organizations.ListPoliciesInput{Filter: orgtypes.PolicyType(t), NextToken: token})
				if err != nil {
					return nil, wrapOrgErr(fmt.Errorf("organizations ListPolicies %s: %w", t, err))
				}
				for _, s := range p.Policies {
					if s.Type == "" {
						s.Type = orgtypes.PolicyType(t)
					}
					sums = append(sums, s)
				}
				if p.NextToken == nil || *p.NextToken == "" {
					break
				}
				token = p.NextToken
			}
		}
		res := make([]polResult, len(sums))
		forEach(ctx, 8, len(sums), func(i int) {
			r := polResult{sum: sums[i]}
			id := aws.ToString(sums[i].Id)
			d, err := api.DescribePolicy(ctx, &organizations.DescribePolicyInput{PolicyId: aws.String(id)})
			if err != nil {
				r.derr = err
			} else if d.Policy != nil {
				r.content = aws.ToString(d.Policy.Content)
			}
			var token *string
			for {
				p, err := api.ListTargetsForPolicy(ctx, &organizations.ListTargetsForPolicyInput{PolicyId: aws.String(id), NextToken: token})
				if err != nil {
					r.terr = err
					break
				}
				r.targets = append(r.targets, p.Targets...)
				if p.NextToken == nil || *p.NextToken == "" {
					break
				}
				token = p.NextToken
			}
			res[i] = r
		})
		var rows []module.Row
		for _, r := range res {
			name := aws.ToString(r.sum.Name)
			if query != "" && !scan.Contains(name, query) && !scan.Contains(aws.ToString(r.sum.Description), query) && !scan.Contains(r.content, query) {
				continue
			}
			if deny && !hasDeny(r.content) {
				continue
			}
			tcount := "n/a"
			if r.terr == nil {
				tcount = fmt.Sprint(len(r.targets))
			}
			det := []string{
				fmt.Sprintf("Policy: %s (%s)", name, aws.ToString(r.sum.Id)),
				"Type: " + string(r.sum.Type),
				"AWS managed: " + yesNo(r.sum.AwsManaged),
				"ARN: " + aws.ToString(r.sum.Arn),
				"Description: " + aws.ToString(r.sum.Description),
				"",
				"Targets:",
			}
			switch {
			case r.terr != nil:
				det = append(det, "  n/a: "+r.terr.Error())
			case len(r.targets) == 0:
				det = append(det, "  (not attached anywhere)")
			}
			for _, t := range r.targets {
				det = append(det, fmt.Sprintf("  %s  %s (%s)", t.Type, aws.ToString(t.Name), aws.ToString(t.TargetId)))
			}
			det = append(det, "", "Content:")
			if r.derr != nil {
				det = append(det, "n/a: "+r.derr.Error())
			} else {
				det = append(det, prettyJSON(r.content))
			}
			rows = append(rows, module.Row{
				Cells:  []string{name, string(r.sum.Type), yesNo(r.sum.AwsManaged), tcount, aws.ToString(r.sum.Description), "n/a"},
				Detail: lines(det...),
			})
		}
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].Cells[1] != rows[j].Cells[1] {
				return rows[i].Cells[1] < rows[j].Cells[1]
			}
			return rows[i].Cells[0] < rows[j].Cells[0]
		})
		return rows, nil
	}), nil
}

func prettyJSON(s string) string {
	var b strings.Builder
	var buf = []byte(s)
	var v any
	if json.Unmarshal(buf, &v) != nil {
		return s
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return s
	}
	b.Write(out)
	return b.String()
}

// hasDeny reports whether an IAM-style policy document has an Effect=Deny statement.
func hasDeny(content string) bool {
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(content), &doc) != nil || len(doc.Statement) == 0 {
		return false
	}
	type stmt struct {
		Effect string `json:"Effect"`
	}
	var many []stmt
	if json.Unmarshal(doc.Statement, &many) != nil {
		var one stmt
		if json.Unmarshal(doc.Statement, &one) != nil {
			return false
		}
		many = []stmt{one}
	}
	for _, s := range many {
		if strings.EqualFold(s.Effect, "Deny") {
			return true
		}
	}
	return false
}
