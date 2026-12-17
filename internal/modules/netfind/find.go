package netfind

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

var allKinds = []string{"vpc", "subnet", "igw", "nat", "endpoint", "peering", "tgw", "route-table", "nacl", "eip"}

type finder struct {
	newEC2 func(aws.Config) ec2API
}

func init() {
	module.Register(&finder{newEC2: newAPI})
	module.Register(&cidrLookup{newEC2: newAPI})
}

func (m *finder) ID() string       { return "network-find" }
func (m *finder) Category() string { return "Network" }
func (m *finder) Name() string {
	return "Network resources (VPC, subnets, NAT, endpoints, peering...)"
}
func (m *finder) Description() string {
	return "Find VPCs, subnets, internet/NAT gateways, VPC endpoints, peering connections, transit gateway attachments, route tables, network ACLs and Elastic IPs across accounts and regions by ID, Name tag or CIDR text. Optionally only unused NAT gateways and unassociated Elastic IPs."
}
func (m *finder) Columns() []string {
	return []string{"Account", "Region", "Kind", "ID", "Name", "CIDR/Address", "VPC", "State", "Details"}
}
func (m *finder) Params() []module.Param {
	return []module.Param{
		{Key: "kind", Label: "Kinds", Default: "all", Help: "all, or comma list of: " + strings.Join(allKinds, ", ")},
		{Key: "query", Label: "ID / Name / CIDR contains"},
		{Key: "unused", Label: "Only unused", Default: "false", Help: "true: unassociated Elastic IPs and available NAT gateways that no route table routes to"},
	}
}

func parseKinds(s string) (map[string]bool, error) {
	set := map[string]bool{}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		s = "all"
	}
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if k == "all" {
			for _, a := range allKinds {
				set[a] = true
			}
			continue
		}
		ok := false
		for _, a := range allKinds {
			if a == k {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown kind %q (valid: all, %s)", k, strings.Join(allKinds, ", "))
		}
		set[k] = true
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("kind is empty (valid: all, %s)", strings.Join(allKinds, ", "))
	}
	return set, nil
}

// rec is a normalised resource before filtering.
type rec struct {
	kind, id, name, addr, vpc, state, short, detail string
	cidrs                                           []string
	tags                                            []ec2types.Tag
}

func (r rec) matches(q string) bool {
	if q == "" {
		return true
	}
	if scan.Contains(r.id, q) || scan.Contains(r.name, q) || scan.Contains(r.addr, q) {
		return true
	}
	for _, c := range r.cidrs {
		if scan.Contains(c, q) {
			return true
		}
	}
	return false
}

func (m *finder) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	kinds, err := parseKinds(params["kind"])
	if err != nil {
		return nil, err
	}
	unused := false
	if v := strings.TrimSpace(params["unused"]); v != "" {
		switch strings.ToLower(v) {
		case "true", "1", "yes":
			unused = true
		case "false", "0", "no":
		default:
			return nil, fmt.Errorf("param \"unused\" must be true or false, got %q", v)
		}
	}
	if unused {
		if !kinds["nat"] && !kinds["eip"] {
			return nil, fmt.Errorf("unused only applies to kinds nat and eip; add one of them to kind")
		}
		for k := range kinds {
			if k != "nat" && k != "eip" {
				delete(kinds, k)
			}
		}
	}
	query := strings.TrimSpace(params["query"])
	ncols := len(m.Columns())
	return scan.Run(ctx, env, scan.Options{Columns: ncols}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newEC2(cfg)
		var rows []module.Row

		// Route tables are shared by the route-table kind and the NAT "unused" check.
		var rts []ec2types.RouteTable
		var rtErr error
		rtDone := false
		getRTs := func() ([]ec2types.RouteTable, error) {
			if !rtDone {
				rts, rtErr = listRouteTables(ctx, api)
				rtDone = true
			}
			return rts, rtErr
		}

		for _, kind := range allKinds {
			if !kinds[kind] {
				continue
			}
			var recs []rec
			var err error
			switch kind {
			case "vpc":
				recs, err = fetchVPCs(ctx, api)
			case "subnet":
				recs, err = fetchSubnets(ctx, api)
			case "igw":
				recs, err = fetchIGWs(ctx, api)
			case "nat":
				recs, err = fetchNATs(ctx, api, unused, getRTs)
			case "endpoint":
				recs, err = fetchEndpoints(ctx, api)
			case "peering":
				recs, err = fetchPeerings(ctx, api)
			case "tgw":
				recs, err = fetchTGWAttachments(ctx, api)
			case "route-table":
				var t []ec2types.RouteTable
				if t, err = getRTs(); err == nil {
					recs = routeTableRecs(t)
				}
			case "nacl":
				recs, err = fetchNACLs(ctx, api)
			case "eip":
				recs, err = fetchEIPs(ctx, api, unused)
			}
			if err != nil {
				if scan.Skippable(err) {
					return nil, err
				}
				rows = append(rows, failRow(ncols, region, kind, err))
				continue
			}
			for _, r := range recs {
				if !r.matches(query) {
					continue
				}
				addr := r.addr
				if addr == "" {
					addr = strings.Join(r.cidrs, ", ")
				}
				rows = append(rows, module.Row{
					Cells:  []string{"", region, r.kind, r.id, r.name, addr, r.vpc, r.state, r.short},
					Detail: fmt.Sprintf("Kind: %s\nID: %s\nName: %s\nRegion: %s\nAddress/CIDR: %s\nVPC: %s\nState: %s\n%s\nTags:\n%s", r.kind, r.id, r.name, region, orNA(addr), orNA(r.vpc), r.state, r.detail, tagLines(r.tags)),
				})
			}
		}
		return rows, nil
	})
}

func fetchVPCs(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeVpcsInput{}
	for {
		o, err := api.DescribeVpcs(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, v := range o.Vpcs {
			cs := vpcCIDRs(v)
			short := "owner " + p(v.OwnerId)
			if aws.ToBool(v.IsDefault) {
				short = "default VPC; " + short
			}
			out = append(out, rec{kind: "vpc", id: p(v.VpcId), name: nameTag(v.Tags), cidrs: cs, state: string(v.State), short: short, tags: v.Tags,
				detail: fmt.Sprintf("Default VPC: %t\nOwner: %s\nTenancy: %s\nDHCP options: %s\nCIDRs:\n  %s", aws.ToBool(v.IsDefault), p(v.OwnerId), v.InstanceTenancy, p(v.DhcpOptionsId), strings.Join(cs, "\n  "))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func fetchSubnets(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeSubnetsInput{}
	for {
		o, err := api.DescribeSubnets(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, s := range o.Subnets {
			cs := subnetCIDRs(s)
			out = append(out, rec{kind: "subnet", id: p(s.SubnetId), name: nameTag(s.Tags), cidrs: cs, vpc: p(s.VpcId), state: string(s.State), tags: s.Tags,
				short:  fmt.Sprintf("%s; %d free IPs", p(s.AvailabilityZone), aws.ToInt32(s.AvailableIpAddressCount)),
				detail: fmt.Sprintf("AZ: %s\nFree IPv4 addresses: %d\nPublic IP on launch: %t\nDefault for AZ: %t\nOwner: %s\nCIDRs:\n  %s", p(s.AvailabilityZone), aws.ToInt32(s.AvailableIpAddressCount), aws.ToBool(s.MapPublicIpOnLaunch), aws.ToBool(s.DefaultForAz), p(s.OwnerId), strings.Join(cs, "\n  "))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func fetchIGWs(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeInternetGatewaysInput{}
	for {
		o, err := api.DescribeInternetGateways(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, g := range o.InternetGateways {
			vpc, state := "", "detached"
			var att []string
			for _, a := range g.Attachments {
				if vpc == "" {
					vpc, state = p(a.VpcId), string(a.State)
				}
				att = append(att, p(a.VpcId)+" ("+string(a.State)+")")
			}
			out = append(out, rec{kind: "igw", id: p(g.InternetGatewayId), name: nameTag(g.Tags), vpc: vpc, state: state, tags: g.Tags,
				short:  "attached to " + orNA(vpc),
				detail: "Owner: " + p(g.OwnerId) + "\nAttachments: " + orNA(strings.Join(att, ", "))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

// fetchNATs lists NAT gateways. With unused, only 'available' gateways that no
// route table route points at are returned; if route tables cannot be read the
// error is returned (no guess is made).
func fetchNATs(ctx context.Context, api ec2API, unused bool, getRTs func() ([]ec2types.RouteTable, error)) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeNatGatewaysInput{}
	for {
		o, err := api.DescribeNatGateways(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, n := range o.NatGateways {
			var pub, priv []string
			for _, a := range n.NatGatewayAddresses {
				if p(a.PublicIp) != "" {
					pub = append(pub, p(a.PublicIp))
				}
				if p(a.PrivateIp) != "" {
					priv = append(priv, p(a.PrivateIp))
				}
			}
			addr := strings.Join(pub, ", ")
			if addr == "" {
				addr = strings.Join(priv, ", ")
			}
			out = append(out, rec{kind: "nat", id: p(n.NatGatewayId), name: nameTag(n.Tags), addr: addr, vpc: p(n.VpcId), state: string(n.State), tags: n.Tags,
				short:  fmt.Sprintf("%s; subnet %s", n.ConnectivityType, p(n.SubnetId)),
				detail: fmt.Sprintf("Subnet: %s\nConnectivity: %s\nPublic IPs: %s\nPrivate IPs: %s\nCreated: %s", p(n.SubnetId), n.ConnectivityType, orNA(strings.Join(pub, ", ")), orNA(strings.Join(priv, ", ")), fmtTime(n.CreateTime))})
		}
		if p(o.NextToken) == "" {
			break
		}
		in.NextToken = o.NextToken
	}
	if !unused {
		return out, nil
	}
	rts, err := getRTs()
	if err != nil {
		return nil, fmt.Errorf("cannot check NAT usage (route tables unreadable): %w", err)
	}
	used := map[string]bool{}
	for _, rt := range rts {
		for _, r := range rt.Routes {
			if id := p(r.NatGatewayId); id != "" {
				used[id] = true
			}
		}
	}
	var res []rec
	for _, r := range out {
		if r.state == string(ec2types.NatGatewayStateAvailable) && !used[r.id] {
			r.short = "UNUSED: no route points here; " + r.short
			r.detail += "\nUnused: available but no route table route targets this NAT gateway"
			res = append(res, r)
		}
	}
	return res, nil
}

func fetchEndpoints(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeVpcEndpointsInput{}
	for {
		o, err := api.DescribeVpcEndpoints(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, e := range o.VpcEndpoints {
			custom := "default/none"
			if p(e.PolicyDocument) != "" {
				custom = "present"
			}
			out = append(out, rec{kind: "endpoint", id: p(e.VpcEndpointId), name: nameTag(e.Tags), vpc: p(e.VpcId), state: string(e.State), tags: e.Tags,
				short:  fmt.Sprintf("%s %s", e.VpcEndpointType, p(e.ServiceName)),
				detail: fmt.Sprintf("Service: %s\nType: %s\nPolicy document: %s\nPrivate DNS: %t\nSubnets: %s\nRoute tables: %s\nSecurity groups: %d\nOwner: %s", p(e.ServiceName), e.VpcEndpointType, custom, aws.ToBool(e.PrivateDnsEnabled), orNA(strings.Join(e.SubnetIds, ", ")), orNA(strings.Join(e.RouteTableIds, ", ")), len(e.Groups), p(e.OwnerId))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func peerSide(label string, i *ec2types.VpcPeeringConnectionVpcInfo) string {
	if i == nil {
		return label + ": n/a"
	}
	return fmt.Sprintf("%s: account %s, region %s, VPC %s, CIDRs %s", label, orNA(p(i.OwnerId)), orNA(p(i.Region)), orNA(p(i.VpcId)), orNA(strings.Join(peerCIDRs(i), ", ")))
}

func fetchPeerings(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeVpcPeeringConnectionsInput{}
	for {
		o, err := api.DescribeVpcPeeringConnections(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, c := range o.VpcPeeringConnections {
			var cs []string
			var reqVPC, reqOwner, accOwner string
			if c.RequesterVpcInfo != nil {
				cs = append(cs, peerCIDRs(c.RequesterVpcInfo)...)
				reqVPC, reqOwner = p(c.RequesterVpcInfo.VpcId), p(c.RequesterVpcInfo.OwnerId)
			}
			if c.AccepterVpcInfo != nil {
				cs = append(cs, peerCIDRs(c.AccepterVpcInfo)...)
				accOwner = p(c.AccepterVpcInfo.OwnerId)
			}
			msg := ""
			if c.Status != nil {
				msg = p(c.Status.Message)
			}
			out = append(out, rec{kind: "peering", id: p(c.VpcPeeringConnectionId), name: nameTag(c.Tags), cidrs: cs, vpc: reqVPC, state: peerState(c), tags: c.Tags,
				short:  fmt.Sprintf("requester %s -> accepter %s", orNA(reqOwner), orNA(accOwner)),
				detail: peerSide("Requester", c.RequesterVpcInfo) + "\n" + peerSide("Accepter", c.AccepterVpcInfo) + "\nStatus message: " + orNA(msg)})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func fetchTGWAttachments(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeTransitGatewayAttachmentsInput{}
	for {
		o, err := api.DescribeTransitGatewayAttachments(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, a := range o.TransitGatewayAttachments {
			vpc := ""
			if a.ResourceType == ec2types.TransitGatewayAttachmentResourceTypeVpc {
				vpc = p(a.ResourceId)
			}
			out = append(out, rec{kind: "tgw", id: p(a.TransitGatewayAttachmentId), name: nameTag(a.Tags), vpc: vpc, state: string(a.State), tags: a.Tags,
				short:  fmt.Sprintf("%s %s on %s", a.ResourceType, p(a.ResourceId), p(a.TransitGatewayId)),
				detail: fmt.Sprintf("Transit gateway: %s (owner %s)\nResource: %s %s (owner %s)\nAssociation: %s", p(a.TransitGatewayId), p(a.TransitGatewayOwnerId), a.ResourceType, p(a.ResourceId), p(a.ResourceOwnerId), assocState(a))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func assocState(a ec2types.TransitGatewayAttachment) string {
	if a.Association == nil {
		return "n/a"
	}
	return fmt.Sprintf("%s (route table %s)", a.Association.State, p(a.Association.TransitGatewayRouteTableId))
}

func listRouteTables(ctx context.Context, api ec2API) ([]ec2types.RouteTable, error) {
	var out []ec2types.RouteTable
	in := &ec2.DescribeRouteTablesInput{}
	for {
		o, err := api.DescribeRouteTables(ctx, in)
		if err != nil {
			return nil, err
		}
		out = append(out, o.RouteTables...)
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

func routeTarget(r ec2types.Route) string {
	for _, v := range []*string{r.GatewayId, r.NatGatewayId, r.TransitGatewayId, r.VpcPeeringConnectionId, r.NetworkInterfaceId, r.InstanceId, r.EgressOnlyInternetGatewayId, r.LocalGatewayId, r.CarrierGatewayId, r.CoreNetworkArn} {
		if p(v) != "" {
			return p(v)
		}
	}
	return "?"
}

func routeDest(r ec2types.Route) string {
	for _, v := range []*string{r.DestinationCidrBlock, r.DestinationIpv6CidrBlock, r.DestinationPrefixListId} {
		if p(v) != "" {
			return p(v)
		}
	}
	return "?"
}

func routeTableRecs(rts []ec2types.RouteTable) []rec {
	var out []rec
	for _, rt := range rts {
		main := false
		var assoc []string
		for _, a := range rt.Associations {
			if aws.ToBool(a.Main) {
				main = true
				assoc = append(assoc, "(main)")
			} else if p(a.SubnetId) != "" {
				assoc = append(assoc, p(a.SubnetId))
			} else if p(a.GatewayId) != "" {
				assoc = append(assoc, p(a.GatewayId))
			}
		}
		var routes []string
		for _, r := range rt.Routes {
			routes = append(routes, fmt.Sprintf("  %s -> %s (%s)", routeDest(r), routeTarget(r), r.State))
		}
		sort.Strings(routes)
		short := fmt.Sprintf("%d routes, %d associations", len(rt.Routes), len(rt.Associations))
		if main {
			short += ", main"
		}
		out = append(out, rec{kind: "route-table", id: p(rt.RouteTableId), name: nameTag(rt.Tags), vpc: p(rt.VpcId), state: "active", tags: rt.Tags, short: short,
			detail: fmt.Sprintf("Main: %t\nAssociations: %s\nRoutes:\n%s", main, orNA(strings.Join(assoc, ", ")), orNA(strings.Join(routes, "\n")))})
	}
	return out
}

func fetchNACLs(ctx context.Context, api ec2API) ([]rec, error) {
	var out []rec
	in := &ec2.DescribeNetworkAclsInput{}
	for {
		o, err := api.DescribeNetworkAcls(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, n := range o.NetworkAcls {
			var subs []string
			for _, a := range n.Associations {
				subs = append(subs, p(a.SubnetId))
			}
			def := ""
			if aws.ToBool(n.IsDefault) {
				def = "default; "
			}
			out = append(out, rec{kind: "nacl", id: p(n.NetworkAclId), name: nameTag(n.Tags), vpc: p(n.VpcId), state: "active", tags: n.Tags,
				short:  fmt.Sprintf("%s%d entries, %d subnets", def, len(n.Entries), len(subs)),
				detail: fmt.Sprintf("Default: %t\nEntries: %d\nAssociated subnets: %s", aws.ToBool(n.IsDefault), len(n.Entries), orNA(strings.Join(subs, ", ")))})
		}
		if p(o.NextToken) == "" {
			return out, nil
		}
		in.NextToken = o.NextToken
	}
}

// fetchEIPs lists Elastic IPs (DescribeAddresses is not paginated). With
// unused, only addresses with no association are returned.
func fetchEIPs(ctx context.Context, api ec2API, unused bool) ([]rec, error) {
	o, err := api.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{})
	if err != nil {
		return nil, err
	}
	var out []rec
	for _, a := range o.Addresses {
		assoc := p(a.InstanceId)
		if assoc == "" {
			assoc = p(a.NetworkInterfaceId)
		}
		associated := p(a.AssociationId) != "" || assoc != ""
		if unused && associated {
			continue
		}
		id := p(a.AllocationId)
		if id == "" {
			id = p(a.PublicIp)
		}
		state, short := "associated", "associated with "+assoc
		if !associated {
			state, short = "unassociated", "UNUSED: not associated"
		}
		out = append(out, rec{kind: "eip", id: id, name: nameTag(a.Tags), addr: p(a.PublicIp), state: state, tags: a.Tags, short: short,
			detail: fmt.Sprintf("Public IP: %s\nDomain: %s\nAssociation ID: %s\nInstance: %s\nNetwork interface: %s\nPrivate IP: %s", p(a.PublicIp), a.Domain, orNA(p(a.AssociationId)), orNA(p(a.InstanceId)), orNA(p(a.NetworkInterfaceId)), orNA(p(a.PrivateIpAddress)))})
	}
	return out, nil
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}
