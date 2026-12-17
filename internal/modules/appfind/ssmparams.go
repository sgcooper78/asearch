package appfind

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// ssmAPI deliberately exposes only DescribeParameters (metadata). Parameter
// values are never requested.
type ssmAPI interface {
	DescribeParameters(ctx context.Context, in *ssm.DescribeParametersInput, optFns ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error)
}

type ssmParams struct {
	newClient func(aws.Config) ssmAPI
	now       func() time.Time
}

func init() {
	module.Register(&ssmParams{newClient: func(c aws.Config) ssmAPI { return ssm.NewFromConfig(c) }, now: time.Now})
}

func (m *ssmParams) ID() string       { return "ssm-params" }
func (m *ssmParams) Category() string { return category }
func (m *ssmParams) Name() string     { return "SSM parameters (names only)" }
func (m *ssmParams) Description() string {
	return "NOTE: PARAMETER VALUES ARE NEVER READ. Lists SSM Parameter Store metadata only (name, type, tier, last modified, KMS key) " +
		"via DescribeParameters. Filter by name, type, or parameters not modified for N days."
}
func (m *ssmParams) Columns() []string {
	return []string{"Account", "Region", "Name", "Type", "Tier", "LastModified", "AgeDays", "KMSKey"}
}
func (m *ssmParams) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Name contains", Help: "optional"},
		{Key: "type", Label: "Type", Help: "String, StringList or SecureString (optional)"},
		{Key: "older_than_days", Label: "Not modified for (days)", Help: "optional"},
	}
}

type ssmFilter struct {
	query    string
	typ      string
	olderSet bool
	older    int
}

func (m *ssmParams) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	f := ssmFilter{query: strings.TrimSpace(params["query"])}
	switch t := strings.TrimSpace(params["type"]); strings.ToLower(t) {
	case "":
	case "string":
		f.typ = "String"
	case "stringlist":
		f.typ = "StringList"
	case "securestring":
		f.typ = "SecureString"
	default:
		return nil, errors.New("type must be String, StringList or SecureString")
	}
	if v := strings.TrimSpace(params["older_than_days"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("older_than_days must be a non-negative whole number, got %q", v)
		}
		f.older, f.olderSet = n, true
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, f)
		})
}

func (m *ssmParams) scanTarget(ctx context.Context, c ssmAPI, a awsx.Account, region string, f ssmFilter) ([]module.Row, error) {
	var rows []module.Row
	in := &ssm.DescribeParametersInput{}
	for {
		out, err := c.DescribeParameters(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, p := range out.Parameters {
			name := aws.ToString(p.Name)
			if !scan.Contains(name, f.query) {
				continue
			}
			if f.typ != "" && string(p.Type) != f.typ {
				continue
			}
			age := ""
			if p.LastModifiedDate != nil {
				days := int(m.now().Sub(*p.LastModifiedDate).Hours() / 24)
				if days < 0 {
					days = 0
				}
				age = strconv.Itoa(days)
				if f.olderSet && days < f.older {
					continue
				}
			} else if f.olderSet {
				continue
			}
			modified := fmtTime(p.LastModifiedDate)
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, name, string(p.Type), string(p.Tier), modified, age, aws.ToString(p.KeyId)},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"Region: "+region,
					"Name: "+name,
					"ARN: "+aws.ToString(p.ARN),
					"Type: "+string(p.Type)+"   Tier: "+string(p.Tier),
					"Last modified: "+modified+" ("+age+" days ago)",
					"Last modified by: "+aws.ToString(p.LastModifiedUser),
					"KMS key: "+aws.ToString(p.KeyId),
					"(metadata only; parameter values are never read)",
				),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}
