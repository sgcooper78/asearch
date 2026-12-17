package platform

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type acmAPI interface {
	ListCertificates(ctx context.Context, in *acm.ListCertificatesInput, optFns ...func(*acm.Options)) (*acm.ListCertificatesOutput, error)
	DescribeCertificate(ctx context.Context, in *acm.DescribeCertificateInput, optFns ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
}

type acmCerts struct {
	newClient func(aws.Config) acmAPI
	now       func() time.Time
}

func init() {
	module.Register(&acmCerts{newClient: func(c aws.Config) acmAPI { return acm.NewFromConfig(c) }, now: time.Now})
}

func (m *acmCerts) ID() string       { return "acm-certs" }
func (m *acmCerts) Category() string { return category }
func (m *acmCerts) Name() string     { return "Certificates (ACM) & expiry" }
func (m *acmCerts) Description() string {
	return "List ACM certificates in every account and region (all statuses) with expiry, usage and SANs. Use expiring_days to find certificates about to expire or already expired."
}
func (m *acmCerts) Columns() []string {
	return []string{"Account", "Region", "Domain", "SANs", "Status", "Type", "NotAfter", "DaysLeft", "InUse", "Issuer"}
}
func (m *acmCerts) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Domain contains", Help: "substring of the domain or any SAN (optional)"},
		{Key: "expiring_days", Label: "Expiring within (days)", Default: "0", Help: "0 = all certificates; N = only those expiring within N days or already expired"},
		{Key: "status", Label: "Status contains", Help: "e.g. ISSUED, EXPIRED, PENDING, FAILED (optional)"},
	}
}

type acmParams struct {
	query, status string
	days          int
}

func (m *acmCerts) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	days, err := optInt(params, "expiring_days", 0)
	if err != nil {
		return nil, err
	}
	p := acmParams{query: strings.TrimSpace(params["query"]), status: strings.TrimSpace(params["status"]), days: days}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, p)
		})
}

func allCertStatuses() []acmtypes.CertificateStatus {
	return acmtypes.CertificateStatus("").Values()
}

func (m *acmCerts) scanTarget(ctx context.Context, c acmAPI, a awsx.Account, region string, p acmParams) ([]module.Row, error) {
	var rows []module.Row
	in := &acm.ListCertificatesInput{CertificateStatuses: allCertStatuses()}
	for {
		out, err := c.ListCertificates(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, s := range out.CertificateSummaryList {
			d, err := c.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: s.CertificateArn})
			if err != nil {
				return rows, fmt.Errorf("describe %s: %w", aws.ToString(s.CertificateArn), err)
			}
			if d.Certificate == nil {
				continue
			}
			if r, ok := m.row(a, region, d.Certificate, p); ok {
				rows = append(rows, r)
			}
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}

func (m *acmCerts) row(a awsx.Account, region string, c *acmtypes.CertificateDetail, p acmParams) (module.Row, bool) {
	domain := aws.ToString(c.DomainName)
	hit := scan.Contains(domain, p.query)
	for _, s := range c.SubjectAlternativeNames {
		hit = hit || scan.Contains(s, p.query)
	}
	status := string(c.Status)
	if !hit || !scan.Contains(status, p.status) {
		return module.Row{}, false
	}
	daysLeft := ""
	if c.NotAfter != nil {
		left := c.NotAfter.Sub(m.now())
		if p.days > 0 && left > time.Duration(p.days)*24*time.Hour {
			return module.Row{}, false
		}
		daysLeft = strconv.Itoa(int(left.Hours() / 24)) // truncates toward zero; negative = expired
	} else if p.days > 0 {
		return module.Row{}, false // no expiry yet (pending/failed): cannot be "expiring"
	}
	inUse := append([]string(nil), c.InUseBy...)
	sort.Strings(inUse)
	sans := append([]string(nil), c.SubjectAlternativeNames...)
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, domain, strconv.Itoa(len(sans)), status, string(c.Type),
			fmtTime(c.NotAfter), daysLeft, strconv.Itoa(len(inUse)), aws.ToString(c.Issuer)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"ARN: "+aws.ToString(c.CertificateArn),
			"Domain: "+domain,
			"Status: "+status+"   Type: "+string(c.Type),
			"Not after: "+fmtTime(c.NotAfter)+"   Days left: "+daysLeft,
			"Key algorithm: "+string(c.KeyAlgorithm),
			"Renewal eligibility: "+string(c.RenewalEligibility),
			"SANs:\n  "+strings.Join(sans, "\n  "),
			"In use by:\n  "+strings.Join(inUse, "\n  "),
		),
	}, true
}
