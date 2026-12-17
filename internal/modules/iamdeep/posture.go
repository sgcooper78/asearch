package iamdeep

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type postureModule struct{ newIAM factory }

func init() { module.Register(&postureModule{newIAM: realFactory}) }

func (*postureModule) ID() string       { return "iam-account-posture" }
func (*postureModule) Category() string { return category }
func (*postureModule) Name() string     { return "IAM account posture (root, password policy, alias)" }
func (*postureModule) Description() string {
	return "Per account: root MFA and access keys, password policy, alias, identity providers (iam:GetAccountSummary and friends)."
}
func (*postureModule) Columns() []string {
	return []string{"Account", "Alias", "RootMFA", "RootKeys", "PasswordPolicy", "Users", "Roles", "OIDC/SAML providers"}
}
func (*postureModule) Params() []module.Param {
	return []module.Param{{Key: "risky", Label: "Risky accounts only", Help: "true = root access keys present, no root MFA, or no password policy", Default: "false"}}
}

func (m *postureModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	risky := isTrue(params["risky"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.account(ctx, m.newIAM(cfg), a, risky)
		})
}

func (m *postureModule) account(ctx context.Context, api iamAPI, a awsx.Account, risky bool) ([]module.Row, error) {
	sum, err := api.GetAccountSummary(ctx, &iam.GetAccountSummaryInput{})
	if err != nil {
		return nil, fmt.Errorf("GetAccountSummary: %w", err)
	}
	s := sum.SummaryMap
	var notes, risks []string

	rootMFA := s["AccountMFAEnabled"] > 0
	rootKeys := s["AccountAccessKeysPresent"] > 0
	if !rootMFA {
		risks = append(risks, "Root user has no MFA device. Enable (preferably hardware) MFA on the root user.")
	}
	if rootKeys {
		risks = append(risks, "Root user has access keys. Delete them and use IAM roles instead.")
	}

	policy := "n/a"
	policyDetail := ""
	if pp, err := api.GetAccountPasswordPolicy(ctx, &iam.GetAccountPasswordPolicyInput{}); err == nil && pp.PasswordPolicy != nil {
		pw := pp.PasswordPolicy
		age := "no expiry"
		if pw.MaxPasswordAge != nil && *pw.MaxPasswordAge > 0 {
			age = fmt.Sprintf("%dd max age", *pw.MaxPasswordAge)
		}
		policy = fmt.Sprintf("min %d / %s", aws.ToInt32(pw.MinimumPasswordLength), age)
		policyDetail = fmt.Sprintf("min length %d, max age %s, reuse prevention %d, upper %v, lower %v, numbers %v, symbols %v",
			aws.ToInt32(pw.MinimumPasswordLength), age, aws.ToInt32(pw.PasswordReusePrevention),
			pw.RequireUppercaseCharacters, pw.RequireLowercaseCharacters, pw.RequireNumbers, pw.RequireSymbols)
	} else if err != nil && scan.Code(err) == "NoSuchEntity" {
		policy = "none"
		risks = append(risks, "No account password policy is set (IAM defaults apply). Set a minimum length and expiry.")
	} else if err != nil {
		notes = append(notes, "GetAccountPasswordPolicy: "+errText(err))
	}

	alias := "-"
	if out, err := api.ListAccountAliases(ctx, &iam.ListAccountAliasesInput{}); err != nil {
		notes = append(notes, "ListAccountAliases: "+errText(err))
		alias = "n/a"
	} else if len(out.AccountAliases) > 0 {
		alias = strings.Join(out.AccountAliases, ", ")
	}
	oidc, saml := "n/a", "n/a"
	if out, err := api.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{}); err != nil {
		notes = append(notes, "ListOpenIDConnectProviders: "+errText(err))
	} else {
		oidc = fmt.Sprint(len(out.OpenIDConnectProviderList))
	}
	if out, err := api.ListSAMLProviders(ctx, &iam.ListSAMLProvidersInput{}); err != nil {
		notes = append(notes, "ListSAMLProviders: "+errText(err))
	} else {
		saml = fmt.Sprint(len(out.SAMLProviderList))
	}

	if risky && len(risks) == 0 {
		return nil, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Account: %s (%s)\nAlias: %s\nRoot MFA: %s\nRoot access keys present: %s\nPassword policy: %s\n",
		scan.Label(a), a.ID, alias, yesno(rootMFA), yesno(rootKeys), policy)
	if policyDetail != "" {
		b.WriteString("  " + policyDetail + "\n")
	}
	fmt.Fprintf(&b, "Users: %d  Roles: %d  Groups: %d  Policies: %d  MFA devices: %d\nOIDC providers: %s  SAML providers: %s\n",
		s["Users"], s["Roles"], s["Groups"], s["Policies"], s["MFADevices"], oidc, saml)
	if len(risks) == 0 {
		b.WriteString("\nRisks: none found.\n")
	} else {
		b.WriteString("\nRisks:\n")
		for _, r := range risks {
			b.WriteString("  - " + r + "\n")
		}
	}
	if len(notes) > 0 {
		b.WriteString("\nUnavailable (shown as n/a): " + strings.Join(notes, "; ") + "\n")
	}
	return []module.Row{{Account: a, Detail: b.String(), Cells: []string{
		scan.Label(a), alias, yesno(rootMFA), yesno(rootKeys), policy, fmt.Sprint(s["Users"]), fmt.Sprint(s["Roles"]), oidc + "/" + saml}}}, nil
}
