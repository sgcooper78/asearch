package platform

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// secretsAPI deliberately exposes only metadata listing. Secret values are
// never requested by this tool.
type secretsAPI interface {
	ListSecrets(ctx context.Context, in *secretsmanager.ListSecretsInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error)
}

type secretsFind struct {
	newClient func(aws.Config) secretsAPI
	now       func() time.Time
}

func init() {
	module.Register(&secretsFind{newClient: func(c aws.Config) secretsAPI { return secretsmanager.NewFromConfig(c) }, now: time.Now})
}

func (m *secretsFind) ID() string       { return "secrets-find" }
func (m *secretsFind) Category() string { return category }
func (m *secretsFind) Name() string     { return "Secrets (names only)" }
func (m *secretsFind) Description() string {
	return "NOTE: NO SECRET VALUES ARE EVER READ. Lists Secrets Manager metadata only (name, rotation, last accessed, KMS key). " +
		"Find secrets by name/description/tag, secrets unused for N days, or without rotation."
}
func (m *secretsFind) Columns() []string {
	return []string{"Account", "Region", "Name", "Rotation", "LastRotated", "LastAccessed", "Created", "KMSKey"}
}
func (m *secretsFind) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Name/description/tag contains", Help: "optional"},
		{Key: "unused_days", Label: "Unused for (days)", Help: "only secrets last accessed more than N days ago, or never (optional)"},
		{Key: "rotation", Label: "Rotation", Help: "'off' = only secrets without rotation enabled (optional)"},
	}
}

type secretsParams struct {
	query       string
	unusedDays  int
	unusedSet   bool
	rotationOff bool
}

func (m *secretsFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	p := secretsParams{query: strings.TrimSpace(params["query"])}
	if strings.TrimSpace(params["unused_days"]) != "" {
		n, err := optInt(params, "unused_days", 0)
		if err != nil {
			return nil, err
		}
		p.unusedDays, p.unusedSet = n, true
	}
	switch r := strings.ToLower(strings.TrimSpace(params["rotation"])); r {
	case "":
	case "off":
		p.rotationOff = true
	default:
		return nil, errors.New(`rotation must be empty or "off"`)
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, p)
		})
}

func (m *secretsFind) scanTarget(ctx context.Context, c secretsAPI, a awsx.Account, region string, p secretsParams) ([]module.Row, error) {
	var rows []module.Row
	in := &secretsmanager.ListSecretsInput{}
	for {
		out, err := c.ListSecrets(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, s := range out.SecretList {
			if r, ok := m.row(a, region, s, p); ok {
				rows = append(rows, r)
			}
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}

func (m *secretsFind) row(a awsx.Account, region string, s smtypes.SecretListEntry, p secretsParams) (module.Row, bool) {
	name, desc := aws.ToString(s.Name), aws.ToString(s.Description)
	hit := scan.Contains(name, p.query) || scan.Contains(desc, p.query)
	var tags []string
	for _, t := range s.Tags {
		tags = append(tags, aws.ToString(t.Key)+"="+aws.ToString(t.Value))
		hit = hit || scan.Contains(aws.ToString(t.Key), p.query) || scan.Contains(aws.ToString(t.Value), p.query)
	}
	if !hit {
		return module.Row{}, false
	}
	rot := aws.ToBool(s.RotationEnabled)
	if p.rotationOff && rot {
		return module.Row{}, false
	}
	if p.unusedSet && s.LastAccessedDate != nil &&
		!s.LastAccessedDate.Before(m.now().Add(-time.Duration(p.unusedDays)*24*time.Hour)) {
		return module.Row{}, false
	}
	rotCell := "off"
	if rot {
		rotCell = "on"
	}
	accessed := fmtTime(s.LastAccessedDate)
	if accessed == "" {
		accessed = "never"
	}
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, name, rotCell, fmtTime(s.LastRotatedDate), accessed,
			fmtTime(s.CreatedDate), aws.ToString(s.KmsKeyId)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Name: "+name,
			"ARN: "+aws.ToString(s.ARN),
			"Description: "+desc,
			"Rotation enabled: "+rotCell+"   Last rotated: "+fmtTime(s.LastRotatedDate),
			"Last accessed: "+accessed+" (date granularity)",
			"Created: "+fmtTime(s.CreatedDate),
			"KMS key: "+aws.ToString(s.KmsKeyId),
			"Tags:\n  "+strings.Join(tags, "\n  "),
			"(metadata only; secret values are never read)",
		),
	}, true
}
