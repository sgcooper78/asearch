package platform

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type route53API interface {
	ListHostedZones(ctx context.Context, in *route53.ListHostedZonesInput, optFns ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error)
	ListResourceRecordSets(ctx context.Context, in *route53.ListResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error)
}

type r53Find struct{ newClient func(aws.Config) route53API }

func init() {
	module.Register(&r53Find{newClient: func(c aws.Config) route53API { return route53.NewFromConfig(c) }})
}

func (m *r53Find) ID() string       { return "route53-find" }
func (m *r53Find) Category() string { return category }
func (m *r53Find) Name() string     { return "DNS records (Route 53)" }
func (m *r53Find) Description() string {
	return "Find which account owns a DNS name or IP: searches every hosted zone's records by record name or by value (IP, CNAME target, alias target)."
}
func (m *r53Find) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Query", Required: true,
		Help: "substring of a record name (app.example.com) or value (10.1.2.3, an ELB hostname, a CNAME target)"}}
}
func (m *r53Find) Columns() []string {
	return []string{"Account", "Zone", "Private?", "Record", "Type", "TTL", "Value(s)", "Alias"}
}

func (m *r53Find) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	if q == "" {
		return nil, errors.New("query is required")
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.scanAccount(ctx, m.newClient(cfg), a, q)
		})
}

func (m *r53Find) scanAccount(ctx context.Context, c route53API, a awsx.Account, q string) ([]module.Row, error) {
	var rows []module.Row
	var marker *string
	for {
		zs, err := c.ListHostedZones(ctx, &route53.ListHostedZonesInput{Marker: marker})
		if err != nil {
			return rows, err
		}
		for _, z := range zs.HostedZones {
			zr, err := m.scanZone(ctx, c, a, z, q)
			rows = append(rows, zr...)
			if err != nil {
				return rows, fmt.Errorf("zone %s: %w", aws.ToString(z.Name), err)
			}
		}
		if !zs.IsTruncated || zs.NextMarker == nil {
			return rows, nil
		}
		marker = zs.NextMarker
	}
}

func (m *r53Find) scanZone(ctx context.Context, c route53API, a awsx.Account, z r53types.HostedZone, q string) ([]module.Row, error) {
	var rows []module.Row
	private := z.Config != nil && z.Config.PrivateZone
	in := &route53.ListResourceRecordSetsInput{HostedZoneId: z.Id}
	for {
		out, err := c.ListResourceRecordSets(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, rs := range out.ResourceRecordSets {
			var vals []string
			for _, rr := range rs.ResourceRecords {
				vals = append(vals, aws.ToString(rr.Value))
			}
			alias := ""
			if rs.AliasTarget != nil {
				alias = aws.ToString(rs.AliasTarget.DNSName)
			}
			name := aws.ToString(rs.Name)
			hit := scan.Contains(name, q) || scan.Contains(alias, q)
			for _, v := range vals {
				hit = hit || scan.Contains(v, q)
			}
			if !hit {
				continue
			}
			ttl := ""
			if rs.TTL != nil {
				ttl = strconv.FormatInt(*rs.TTL, 10)
			}
			joined := strings.Join(vals, ", ")
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), aws.ToString(z.Name), yesNo(private), name, string(rs.Type), ttl, joined, alias},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"Hosted zone: "+aws.ToString(z.Name)+" ["+aws.ToString(z.Id)+"] private="+yesNo(private),
					"Record: "+name+" "+string(rs.Type)+" TTL="+ttl,
					"Values: "+strings.Join(vals, "\n        "),
					"Alias target: "+alias,
					"Set identifier: "+aws.ToString(rs.SetIdentifier),
				),
			})
		}
		if !out.IsTruncated {
			return rows, nil
		}
		in.StartRecordName, in.StartRecordType, in.StartRecordIdentifier = out.NextRecordName, out.NextRecordType, out.NextRecordIdentifier
	}
}
