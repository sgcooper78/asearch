package opsfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	"github.com/aws/aws-sdk-go-v2/service/redshift"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type osAPI interface {
	ListDomainNames(ctx context.Context, in *opensearch.ListDomainNamesInput, optFns ...func(*opensearch.Options)) (*opensearch.ListDomainNamesOutput, error)
	DescribeDomains(ctx context.Context, in *opensearch.DescribeDomainsInput, optFns ...func(*opensearch.Options)) (*opensearch.DescribeDomainsOutput, error)
}

type rsAPI interface {
	DescribeClusters(ctx context.Context, in *redshift.DescribeClustersInput, optFns ...func(*redshift.Options)) (*redshift.DescribeClustersOutput, error)
}

type analyticsFind struct {
	newOS func(aws.Config) osAPI
	newRS func(aws.Config) rsAPI
}

func init() {
	module.Register(&analyticsFind{
		newOS: func(c aws.Config) osAPI { return opensearch.NewFromConfig(c) },
		newRS: func(c aws.Config) rsAPI { return redshift.NewFromConfig(c) },
	})
}

func (m *analyticsFind) ID() string       { return "analytics-find" }
func (m *analyticsFind) Category() string { return "Data" }
func (m *analyticsFind) Name() string     { return "OpenSearch domains and Redshift clusters" }
func (m *analyticsFind) Description() string {
	return "List OpenSearch domains and Redshift clusters with node type/count, status, public access and encryption."
}
func (m *analyticsFind) Columns() []string {
	return []string{"Account", "Region", "Kind", "Name", "Engine/Version", "NodeType", "Nodes", "Status", "Public", "Encrypted", "Endpoint"}
}
func (m *analyticsFind) Params() []module.Param {
	return []module.Param{
		{Key: "kind", Label: "Kind", Default: "all", Help: "opensearch, redshift or all"},
		{Key: "query", Label: "Name contains"},
	}
}

const osBatch = 5

func (m *analyticsFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	kind, err := enumParam(params, "kind", "all", "opensearch", "redshift", "all")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		var rows []module.Row
		if kind != "redshift" {
			r, err := m.openSearch(ctx, m.newOS(cfg), region, query)
			if err != nil {
				if !(denied(err) && kind == "all") {
					return nil, err
				}
				rows = append(rows, module.Row{Cells: []string{"", region, "opensearch", "n/a", "access denied", "", "", "", "", "", ""}, Detail: "OpenSearch list was denied: " + err.Error()})
			}
			rows = append(rows, r...)
		}
		if kind != "opensearch" {
			r, err := m.redshift(ctx, m.newRS(cfg), region, query)
			if err != nil {
				if !(denied(err) && kind == "all") {
					return nil, err
				}
				rows = append(rows, module.Row{Cells: []string{"", region, "redshift", "n/a", "access denied", "", "", "", "", "", ""}, Detail: "Redshift describe was denied: " + err.Error()})
			}
			rows = append(rows, r...)
		}
		return rows, nil
	})
}

func (m *analyticsFind) openSearch(ctx context.Context, api osAPI, region, query string) ([]module.Row, error) {
	ln, err := api.ListDomainNames(ctx, &opensearch.ListDomainNamesInput{})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, d := range ln.DomainNames {
		if n := p(d.DomainName); scan.Contains(n, query) {
			names = append(names, n)
		}
	}
	var rows []module.Row
	for i := 0; i < len(names); i += osBatch {
		batch := names[i:min(i+osBatch, len(names))]
		out, err := api.DescribeDomains(ctx, &opensearch.DescribeDomainsInput{DomainNames: batch})
		if err != nil {
			if !denied(err) {
				return nil, err
			}
			for _, n := range batch {
				rows = append(rows, module.Row{Cells: []string{"", region, "opensearch", n, "n/a", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"},
					Detail: fmt.Sprintf("Domain: %s\nDescribeDomains was denied: %v", n, err)})
			}
			continue
		}
		for _, d := range out.DomainStatusList {
			name := p(d.DomainName)
			var nodeType, nodes string
			if c := d.ClusterConfig; c != nil {
				nodeType = string(c.InstanceType)
				nodes = fmt.Sprint(aws.ToInt32(c.InstanceCount))
			}
			status := "active"
			switch {
			case aws.ToBool(d.Deleted):
				status = "deleted"
			case aws.ToBool(d.Processing):
				status = "processing"
			}
			public := "yes"
			if d.VPCOptions != nil && d.VPCOptions.VPCId != nil {
				public = "no (VPC)"
			}
			enc := "false"
			if d.EncryptionAtRestOptions != nil && aws.ToBool(d.EncryptionAtRestOptions.Enabled) {
				enc = "true"
			}
			ep := p(d.Endpoint)
			if ep == "" {
				for _, v := range d.Endpoints {
					ep = v
					break
				}
			}
			ver := "OpenSearch/" + p(d.EngineVersion)
			cells := []string{"", region, "opensearch", name, ver, nodeType, nodes, status, public, enc, ep}
			detail := fmt.Sprintf("Domain: %s\nRegion: %s\nEngine: %s\nNode type: %s\nNodes: %s\nStatus: %s\nPublic: %s\nEncrypted at rest: %s\nEndpoint: %s\nARN: %s",
				name, region, ver, nodeType, nodes, status, public, enc, ep, p(d.ARN))
			rows = append(rows, module.Row{Cells: cells, Detail: detail})
		}
	}
	return rows, nil
}

func (m *analyticsFind) redshift(ctx context.Context, api rsAPI, region, query string) ([]module.Row, error) {
	in := &redshift.DescribeClustersInput{}
	var rows []module.Row
	for {
		out, err := api.DescribeClusters(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, c := range out.Clusters {
			name := p(c.ClusterIdentifier)
			if !scan.Contains(name, query) {
				continue
			}
			ep := ""
			if c.Endpoint != nil {
				ep = fmt.Sprintf("%s:%d", p(c.Endpoint.Address), aws.ToInt32(c.Endpoint.Port))
			}
			ver := "Redshift/" + p(c.ClusterVersion)
			public := fmt.Sprint(aws.ToBool(c.PubliclyAccessible))
			enc := fmt.Sprint(aws.ToBool(c.Encrypted))
			nodes := fmt.Sprint(aws.ToInt32(c.NumberOfNodes))
			cells := []string{"", region, "redshift", name, ver, p(c.NodeType), nodes, p(c.ClusterStatus), public, enc, ep}
			detail := fmt.Sprintf("Cluster: %s\nRegion: %s\nVersion: %s\nNode type: %s\nNodes: %s\nStatus: %s\nAvailability status: %s\nPublicly accessible: %s\nEncrypted: %s\nVPC: %s\nEndpoint: %s\nCreated: %s",
				name, region, ver, p(c.NodeType), nodes, p(c.ClusterStatus), p(c.ClusterAvailabilityStatus), public, enc, p(c.VpcId), ep, fmtTime(c.ClusterCreateTime))
			rows = append(rows, module.Row{Cells: cells, Detail: detail})
		}
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		in.Marker = out.Marker
	}
	return rows, nil
}
