package appfind

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type cfAPI interface {
	ListDistributions(ctx context.Context, in *cloudfront.ListDistributionsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error)
}

type cfFind struct{ newClient func(aws.Config) cfAPI }

func init() {
	module.Register(&cfFind{newClient: func(c aws.Config) cfAPI { return cloudfront.NewFromConfig(c) }})
}

func (m *cfFind) ID() string       { return "cloudfront-find" }
func (m *cfFind) Category() string { return category }
func (m *cfFind) Name() string     { return "CloudFront distributions" }
func (m *cfFind) Description() string {
	return "Finds CloudFront distributions by domain name, CNAME alias, origin domain or ID. Answers 'which account serves this hostname'. Global; metadata only."
}
func (m *cfFind) Columns() []string {
	return []string{"Account", "ID", "Domain", "Aliases", "Origins", "Status", "Enabled", "WAF", "Certificate", "Comment"}
}
func (m *cfFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Domain/alias/origin/ID contains", Help: "optional"}}
}

func (m *cfFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, q)
		})
}

func (m *cfFind) scanTarget(ctx context.Context, c cfAPI, a awsx.Account, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &cloudfront.ListDistributionsInput{}
	for {
		out, err := c.ListDistributions(ctx, in)
		if err != nil {
			return rows, err
		}
		dl := out.DistributionList
		if dl == nil {
			return rows, nil
		}
		for _, d := range dl.Items {
			id, domain := aws.ToString(d.Id), aws.ToString(d.DomainName)
			var aliases, origins []string
			if d.Aliases != nil {
				aliases = d.Aliases.Items
			}
			if d.Origins != nil {
				for _, o := range d.Origins.Items {
					origins = append(origins, aws.ToString(o.DomainName))
				}
			}
			hit := scan.Contains(id, q) || scan.Contains(domain, q)
			for _, s := range append(append([]string{}, aliases...), origins...) {
				hit = hit || scan.Contains(s, q)
			}
			if !hit {
				continue
			}
			waf := "none"
			if w := aws.ToString(d.WebACLId); w != "" {
				waf = w
			}
			cert := "n/a"
			if v := d.ViewerCertificate; v != nil {
				switch {
				case aws.ToString(v.ACMCertificateArn) != "":
					cert = aws.ToString(v.ACMCertificateArn)
				case aws.ToString(v.IAMCertificateId) != "":
					cert = "iam:" + aws.ToString(v.IAMCertificateId)
				case aws.ToBool(v.CloudFrontDefaultCertificate):
					cert = "cloudfront-default"
				}
			}
			enabled := yesNo(aws.ToBool(d.Enabled))
			comment := aws.ToString(d.Comment)
			rows = append(rows, module.Row{
				Account: a,
				Cells: []string{scan.Label(a), id, domain, strings.Join(aliases, ","), strings.Join(origins, ","),
					aws.ToString(d.Status), enabled, waf, cert, comment},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"ID: "+id,
					"ARN: "+aws.ToString(d.ARN),
					"Domain: "+domain,
					"Aliases: "+strings.Join(aliases, ", "),
					"Origins: "+strings.Join(origins, ", "),
					"Status: "+aws.ToString(d.Status)+"   Enabled: "+enabled,
					"WAF: "+waf,
					"Certificate: "+cert,
					"Comment: "+comment,
				),
			})
		}
		if !aws.ToBool(dl.IsTruncated) || dl.NextMarker == nil {
			return rows, nil
		}
		in.Marker = dl.NextMarker
	}
}
