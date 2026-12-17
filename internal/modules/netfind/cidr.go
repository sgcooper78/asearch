package netfind

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type cidrLookup struct {
	newEC2 func(aws.Config) ec2API
}

func (m *cidrLookup) ID() string       { return "cidr-lookup" }
func (m *cidrLookup) Category() string { return "Network" }
func (m *cidrLookup) Name() string     { return "Which VPC/subnet owns this IP or CIDR?" }
func (m *cidrLookup) Description() string {
	return "Find every VPC (including secondary CIDRs), subnet and peering connection whose CIDR contains an IP address or overlaps a CIDR, across accounts and regions."
}
func (m *cidrLookup) Columns() []string {
	return []string{"Account", "Region", "Kind", "ID", "Name", "CIDR", "Relation", "Details"}
}
func (m *cidrLookup) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "IP or CIDR", Required: true, Help: "IPv4/IPv6 address or CIDR, e.g. 10.1.2.3 or 10.0.0.0/16"},
	}
}

// parseQuery accepts an address or a CIDR and returns a masked prefix.
func parseQuery(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("query is required: an IPv4/IPv6 address or CIDR")
	}
	if strings.Contains(s, "/") {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %v", s, err)
		}
		return pf.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or CIDR %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// relation compares a resource CIDR with the query. Relation is from the
// resource's point of view: "contains" (resource CIDR holds the query, incl.
// equal), "contained-by" (resource lies inside the query), "overlaps" (any
// other intersection). ok is false when they are disjoint or of different
// families.
func relation(res string, q netip.Prefix) (string, bool) {
	c, err := netip.ParsePrefix(res)
	if err != nil {
		return "", false
	}
	c = c.Masked()
	if c.Addr().Is4() != q.Addr().Is4() {
		return "", false
	}
	switch {
	case c.Bits() <= q.Bits() && c.Contains(q.Addr()):
		return "contains", true
	case q.Bits() < c.Bits() && q.Contains(c.Addr()):
		return "contained-by", true
	case c.Overlaps(q):
		return "overlaps", true
	}
	return "", false
}

func (m *cidrLookup) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q, err := parseQuery(params["query"])
	if err != nil {
		return nil, err
	}
	ncols := len(m.Columns())
	return scan.Run(ctx, env, scan.Options{Columns: ncols}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newEC2(cfg)
		var rows []module.Row
		add := func(kind, id, name, cidr, rel, detail string) {
			rows = append(rows, module.Row{
				Cells:  []string{"", region, kind, id, name, cidr, rel, detail},
				Detail: fmt.Sprintf("Query: %s\nKind: %s\nID: %s\nName: %s\nRegion: %s\nCIDR: %s\nRelation: %s (resource CIDR %s the query)\n%s", q, kind, id, name, region, cidr, rel, rel, detail),
			})
		}
		fail := func(kind string, err error) error {
			if scan.Skippable(err) {
				return err
			}
			rows = append(rows, failRow(ncols, region, kind, err))
			return nil
		}

		vin := &ec2.DescribeVpcsInput{}
		for {
			o, err := api.DescribeVpcs(ctx, vin)
			if err != nil {
				if e := fail("vpc", err); e != nil {
					return nil, e
				}
				break
			}
			for _, v := range o.Vpcs {
				cs := vpcCIDRs(v)
				for i, c := range cs {
					if rel, ok := relation(c, q); ok {
						d := "Owner: " + p(v.OwnerId) + "\nAll VPC CIDRs: " + strings.Join(cs, ", ")
						if i > 0 {
							d += "\nMatched an additional (secondary) CIDR"
						}
						add("vpc", p(v.VpcId), nameTag(v.Tags), c, rel, d)
					}
				}
			}
			if p(o.NextToken) == "" {
				break
			}
			vin.NextToken = o.NextToken
		}

		sin := &ec2.DescribeSubnetsInput{}
		for {
			o, err := api.DescribeSubnets(ctx, sin)
			if err != nil {
				if e := fail("subnet", err); e != nil {
					return nil, e
				}
				break
			}
			for _, s := range o.Subnets {
				for _, c := range subnetCIDRs(s) {
					if rel, ok := relation(c, q); ok {
						add("subnet", p(s.SubnetId), nameTag(s.Tags), c, rel, fmt.Sprintf("VPC: %s\nAZ: %s\nFree IPv4 addresses: %d", p(s.VpcId), p(s.AvailabilityZone), aws.ToInt32(s.AvailableIpAddressCount)))
					}
				}
			}
			if p(o.NextToken) == "" {
				break
			}
			sin.NextToken = o.NextToken
		}

		pin := &ec2.DescribeVpcPeeringConnectionsInput{}
		for {
			o, err := api.DescribeVpcPeeringConnections(ctx, pin)
			if err != nil {
				if e := fail("peering", err); e != nil {
					return nil, e
				}
				break
			}
			for _, c := range o.VpcPeeringConnections {
				switch peerState(c) {
				case "deleted", "rejected", "failed", "expired":
					continue
				}
				for _, s := range []struct {
					label string
					cs    []string
					vpc   string
				}{
					{"requester", peerCIDRs(c.RequesterVpcInfo), vpcOf(c.RequesterVpcInfo)},
					{"accepter", peerCIDRs(c.AccepterVpcInfo), vpcOf(c.AccepterVpcInfo)},
				} {
					for _, cd := range s.cs {
						if rel, ok := relation(cd, q); ok {
							add("peering", p(c.VpcPeeringConnectionId), nameTag(c.Tags), cd, rel, fmt.Sprintf("Side: %s (VPC %s)\nState: %s\n%s\n%s", s.label, orNA(s.vpc), peerState(c), peerSide("Requester", c.RequesterVpcInfo), peerSide("Accepter", c.AccepterVpcInfo)))
						}
					}
				}
			}
			if p(o.NextToken) == "" {
				break
			}
			pin.NextToken = o.NextToken
		}
		return rows, nil
	})
}

func vpcOf(i *ec2types.VpcPeeringConnectionVpcInfo) string {
	if i == nil {
		return ""
	}
	return p(i.VpcId)
}
