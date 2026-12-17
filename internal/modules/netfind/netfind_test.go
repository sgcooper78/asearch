package netfind

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

func env() awsx.Env {
	return awsx.Env{Accounts: []awsx.Account{{ID: "111", Name: "a"}}, Regions: []string{"us-east-1"}, Configs: cf{}}
}

func collect(t *testing.T, ch <-chan module.Row, err error) []module.Row {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var out []module.Row
	for r := range ch {
		out = append(out, r)
	}
	if len(out) == 0 || !out[len(out)-1].Summary {
		t.Fatalf("summary must be last: %v", out)
	}
	return out[:len(out)-1]
}

func s(v string) *string { return &v }
func tag(n string) []ec2types.Tag {
	return []ec2types.Tag{{Key: s("Name"), Value: s(n)}}
}

type fake struct {
	calls   map[string]int
	rtErr   error
	subnets []ec2types.Subnet
}

func (f *fake) hit(n string) { f.calls[n]++ }

func (f *fake) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	f.hit("vpc")
	if in.NextToken == nil { // paginated
		return &ec2.DescribeVpcsOutput{NextToken: s("2"), Vpcs: []ec2types.Vpc{{VpcId: s("vpc-1"), CidrBlock: s("10.0.0.0/16"), Tags: tag("prod"),
			CidrBlockAssociationSet: []ec2types.VpcCidrBlockAssociation{
				{CidrBlock: s("10.0.0.0/16"), CidrBlockState: &ec2types.VpcCidrBlockState{State: ec2types.VpcCidrBlockStateCodeAssociated}},
				{CidrBlock: s("100.64.0.0/16"), CidrBlockState: &ec2types.VpcCidrBlockState{State: ec2types.VpcCidrBlockStateCodeAssociated}},
				{CidrBlock: s("172.16.0.0/16"), CidrBlockState: &ec2types.VpcCidrBlockState{State: ec2types.VpcCidrBlockStateCodeDisassociated}}}}}}, nil
	}
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: s("vpc-2"), CidrBlock: s("192.168.0.0/24"), Tags: tag("dev"),
		Ipv6CidrBlockAssociationSet: []ec2types.VpcIpv6CidrBlockAssociation{{Ipv6CidrBlock: s("2600:1f00::/56"), Ipv6CidrBlockState: &ec2types.VpcCidrBlockState{State: ec2types.VpcCidrBlockStateCodeAssociated}}}}}}, nil
}

func (f *fake) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	f.hit("subnet")
	if f.subnets != nil {
		return &ec2.DescribeSubnetsOutput{Subnets: f.subnets}, nil
	}
	if in.NextToken == nil {
		return &ec2.DescribeSubnetsOutput{NextToken: s("2"), Subnets: []ec2types.Subnet{{SubnetId: s("subnet-a"), VpcId: s("vpc-1"), CidrBlock: s("10.0.1.0/24"), AvailabilityZone: s("us-east-1a")}}}, nil
	}
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: s("subnet-b"), VpcId: s("vpc-1"), CidrBlock: s("10.0.1.128/25"), Tags: tag("web")}}}, nil
}

func (f *fake) DescribeInternetGateways(context.Context, *ec2.DescribeInternetGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	f.hit("igw")
	return &ec2.DescribeInternetGatewaysOutput{InternetGateways: []ec2types.InternetGateway{{InternetGatewayId: s("igw-1"), Attachments: []ec2types.InternetGatewayAttachment{{VpcId: s("vpc-1"), State: "available"}}}}}, nil
}

func (f *fake) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	f.hit("nat")
	nat := func(id string, st ec2types.NatGatewayState) ec2types.NatGateway {
		return ec2types.NatGateway{NatGatewayId: s(id), VpcId: s("vpc-1"), SubnetId: s("subnet-a"), State: st, NatGatewayAddresses: []ec2types.NatGatewayAddress{{PublicIp: s("54.1.1.1")}}}
	}
	if in.NextToken == nil {
		return &ec2.DescribeNatGatewaysOutput{NextToken: s("2"), NatGateways: []ec2types.NatGateway{nat("nat-used", "available"), nat("nat-idle", "available")}}, nil
	}
	return &ec2.DescribeNatGatewaysOutput{NatGateways: []ec2types.NatGateway{nat("nat-deleted", "deleted")}}, nil
}

func (f *fake) DescribeVpcEndpoints(context.Context, *ec2.DescribeVpcEndpointsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error) {
	f.hit("endpoint")
	return &ec2.DescribeVpcEndpointsOutput{VpcEndpoints: []ec2types.VpcEndpoint{{VpcEndpointId: s("vpce-1"), VpcId: s("vpc-1"), ServiceName: s("com.amazonaws.us-east-1.s3"), State: "available", PolicyDocument: s("{}")}}}, nil
}

func (f *fake) DescribeVpcPeeringConnections(context.Context, *ec2.DescribeVpcPeeringConnectionsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcPeeringConnectionsOutput, error) {
	f.hit("peering")
	st := func(c ec2types.VpcPeeringConnectionStateReasonCode) *ec2types.VpcPeeringConnectionStateReason {
		return &ec2types.VpcPeeringConnectionStateReason{Code: c}
	}
	return &ec2.DescribeVpcPeeringConnectionsOutput{VpcPeeringConnections: []ec2types.VpcPeeringConnection{
		{VpcPeeringConnectionId: s("pcx-1"), Status: st("active"),
			RequesterVpcInfo: &ec2types.VpcPeeringConnectionVpcInfo{OwnerId: s("111"), VpcId: s("vpc-1"), CidrBlock: s("10.0.0.0/16")},
			AccepterVpcInfo:  &ec2types.VpcPeeringConnectionVpcInfo{OwnerId: s("222"), VpcId: s("vpc-x"), CidrBlock: s("10.50.0.0/16")}},
		{VpcPeeringConnectionId: s("pcx-dead"), Status: st("deleted"),
			AccepterVpcInfo: &ec2types.VpcPeeringConnectionVpcInfo{CidrBlock: s("10.0.0.0/16")}},
	}}, nil
}

func (f *fake) DescribeTransitGatewayAttachments(context.Context, *ec2.DescribeTransitGatewayAttachmentsInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayAttachmentsOutput, error) {
	f.hit("tgw")
	return &ec2.DescribeTransitGatewayAttachmentsOutput{TransitGatewayAttachments: []ec2types.TransitGatewayAttachment{{TransitGatewayAttachmentId: s("tgw-attach-1"), TransitGatewayId: s("tgw-1"), ResourceType: ec2types.TransitGatewayAttachmentResourceTypeVpc, ResourceId: s("vpc-1"), State: "available"}}}, nil
}

func (f *fake) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	f.hit("rt")
	if f.rtErr != nil {
		return nil, f.rtErr
	}
	return &ec2.DescribeRouteTablesOutput{RouteTables: []ec2types.RouteTable{{RouteTableId: s("rtb-1"), VpcId: s("vpc-1"),
		Associations: []ec2types.RouteTableAssociation{{Main: aws.Bool(true)}},
		Routes:       []ec2types.Route{{DestinationCidrBlock: s("10.0.0.0/16"), GatewayId: s("local"), State: "active"}, {DestinationCidrBlock: s("0.0.0.0/0"), NatGatewayId: s("nat-used"), State: "active"}}}}}, nil
}

func (f *fake) DescribeNetworkAcls(context.Context, *ec2.DescribeNetworkAclsInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	f.hit("nacl")
	return &ec2.DescribeNetworkAclsOutput{NetworkAcls: []ec2types.NetworkAcl{{NetworkAclId: s("acl-1"), VpcId: s("vpc-1"), IsDefault: aws.Bool(true)}}}, nil
}

func (f *fake) DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	f.hit("eip")
	return &ec2.DescribeAddressesOutput{Addresses: []ec2types.Address{
		{AllocationId: s("eipalloc-used"), PublicIp: s("3.3.3.3"), AssociationId: s("eipassoc-1"), InstanceId: s("i-1")},
		{AllocationId: s("eipalloc-free"), PublicIp: s("4.4.4.4"), Tags: tag("spare")},
	}}, nil
}

func runFind(t *testing.T, f *fake, params map[string]string) []module.Row {
	f.calls = map[string]int{}
	m := &finder{newEC2: func(aws.Config) ec2API { return f }}
	ch, err := m.Run(context.Background(), env(), params)
	return collect(t, ch, err)
}

func ids(rows []module.Row) string {
	var o []string
	for _, r := range rows {
		o = append(o, r.Cells[3])
	}
	return strings.Join(o, ",")
}

func TestParseKinds(t *testing.T) {
	k, err := parseKinds("")
	if err != nil || len(k) != len(allKinds) {
		t.Fatal(k, err)
	}
	k, err = parseKinds(" VPC, nat ,vpc")
	if err != nil || len(k) != 2 || !k["vpc"] || !k["nat"] {
		t.Fatal(k, err)
	}
	if _, err = parseKinds("vpc,bogus"); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Fatal(err)
	}
	if _, err = parseKinds(" , "); err == nil {
		t.Fatal("empty list must fail")
	}
}

func TestFindOnlyCallsNeededAPIs(t *testing.T) {
	f := &fake{}
	rows := runFind(t, f, map[string]string{"kind": "vpc,subnet"})
	if len(f.calls) != 2 || f.calls["vpc"] != 2 || f.calls["subnet"] != 2 {
		t.Fatalf("calls %v", f.calls) // 2 pages each
	}
	if ids(rows) != "vpc-1,vpc-2,subnet-a,subnet-b" {
		t.Fatal(ids(rows))
	}
	if len(rows[0].Cells) != 9 || rows[0].Cells[2] != "vpc" || !strings.Contains(rows[0].Detail, "100.64.0.0/16") || strings.Contains(rows[0].Detail, "172.16") {
		t.Fatalf("%+v", rows[0])
	}
}

func TestFindAllKinds(t *testing.T) {
	f := &fake{}
	rows := runFind(t, f, nil)
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
		seen[r.Cells[2]] = true
	}
	for _, k := range allKinds {
		if !seen[k] {
			t.Errorf("kind %s missing", k)
		}
	}
	if f.calls["rt"] != 1 {
		t.Fatalf("route tables fetched %d times", f.calls["rt"])
	}
}

func TestFindQueryFilters(t *testing.T) {
	f := &fake{}
	cases := map[string]string{
		"prod":        "vpc-1",    // Name tag
		"192.168":     "vpc-2",    // CIDR text
		"SUBNET-B":    "subnet-b", // ID, case-insensitive
		"100.64":      "vpc-1",    // secondary CIDR
		"nomatchhere": "",         // nothing
		"10.0.1.":     "subnet-a,subnet-b",
	}
	for q, want := range cases {
		rows := runFind(t, f, map[string]string{"kind": "vpc,subnet", "query": q})
		if got := ids(rows); got != want {
			t.Errorf("query %q: got %q want %q", q, got, want)
		}
	}
	rows := runFind(t, f, map[string]string{"kind": "eip", "query": "4.4.4.4"})
	if ids(rows) != "eipalloc-free" || rows[0].Cells[5] != "4.4.4.4" {
		t.Fatalf("%+v", rows)
	}
}

func TestFindPeeringAndRouteTableDetail(t *testing.T) {
	rows := runFind(t, &fake{}, map[string]string{"kind": "peering"})
	if len(rows) != 2 {
		t.Fatal(len(rows))
	}
	d := rows[0].Detail
	if !strings.Contains(d, "account 222") || !strings.Contains(d, "10.50.0.0/16") || !strings.Contains(d, "account 111") {
		t.Fatal(d)
	}
	rows = runFind(t, &fake{}, map[string]string{"kind": "route-table"})
	if !strings.Contains(rows[0].Detail, "0.0.0.0/0 -> nat-used") || !strings.Contains(rows[0].Cells[8], "main") {
		t.Fatalf("%+v", rows[0])
	}
	rows = runFind(t, &fake{}, map[string]string{"kind": "endpoint"})
	if !strings.Contains(rows[0].Detail, "Policy document: present") {
		t.Fatal(rows[0].Detail)
	}
}

func TestUnused(t *testing.T) {
	f := &fake{}
	rows := runFind(t, f, map[string]string{"unused": "true"})
	if ids(rows) != "nat-idle,eipalloc-free" {
		t.Fatal(ids(rows))
	}
	if f.calls["vpc"] != 0 || f.calls["nat"] != 2 || f.calls["rt"] != 1 {
		t.Fatalf("calls %v", f.calls)
	}
	// route tables unreadable: no guessing, visible error row, EIPs still shown
	f = &fake{rtErr: errors.New("boom")}
	rows = runFind(t, f, map[string]string{"unused": "true"})
	if len(rows) != 2 || rows[0].Err == nil || rows[0].Cells[2] != "nat" || rows[1].Cells[3] != "eipalloc-free" {
		t.Fatalf("%+v", rows)
	}
	m := &finder{newEC2: func(aws.Config) ec2API { return f }}
	if _, err := m.Run(context.Background(), env(), map[string]string{"unused": "true", "kind": "vpc"}); err == nil {
		t.Fatal("unused with vpc only must fail")
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"unused": "maybe"}); err == nil {
		t.Fatal("bad bool must fail")
	}
	if _, err := m.Run(context.Background(), env(), map[string]string{"kind": "zzz"}); err == nil {
		t.Fatal("bad kind must fail")
	}
}

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

func TestDeniedSubCallKeepsOtherRows(t *testing.T) {
	f := &fake{rtErr: apiErr{"UnauthorizedOperation"}}
	rows := runFind(t, f, map[string]string{"kind": "route-table,igw"})
	if len(rows) != 2 || rows[0].Cells[3] != "igw-1" && rows[1].Cells[3] != "igw-1" {
		t.Fatalf("%+v", rows)
	}
	var errRows int
	for _, r := range rows {
		if r.Err != nil {
			errRows++
			if r.Cells[7] != "access denied" {
				t.Fatal(r.Cells)
			}
		}
	}
	if errRows != 1 {
		t.Fatal(errRows)
	}
}

// ---- cidr-lookup ----

func runCIDR(t *testing.T, f *fake, q string) []module.Row {
	f.calls = map[string]int{}
	m := &cidrLookup{newEC2: func(aws.Config) ec2API { return f }}
	ch, err := m.Run(context.Background(), env(), map[string]string{"query": q})
	return collect(t, ch, err)
}

func rel(rows []module.Row) string {
	var o []string
	for _, r := range rows {
		o = append(o, r.Cells[3]+":"+r.Cells[6])
	}
	return strings.Join(o, ",")
}

func TestRelation(t *testing.T) {
	cases := []struct {
		res, q, want string
	}{
		{"10.0.0.0/16", "10.0.5.5", "contains"},
		{"10.0.0.0/16", "10.0.0.0/16", "contains"},
		{"10.0.0.0/16", "10.0.1.0/24", "contains"},
		{"10.0.1.0/24", "10.0.0.0/16", "contained-by"},
		{"10.0.1.0/24", "10.0.1.7/32", "contains"},
		{"10.0.1.7/32", "10.0.1.7", "contains"},
		{"10.0.1.7/32", "10.0.1.8", ""},
		{"10.0.1.0/24", "10.0.2.0/24", ""},
		{"10.0.1.0/24", "0.0.0.0/0", "contained-by"},
		{"0.0.0.0/0", "10.1.1.1", "contains"},
		{"10.0.1.0/24", "2600::1", ""},                     // family mismatch
		{"2600:1f00::/56", "2600:1f00:0:1::5", "contains"}, // IPv6
		{"2600:1f00::/56", "2600::/16", "contained-by"},
		{"2600:1f00::/56", "::/0", "contained-by"},
		{"10.0.0.5/24", "10.0.0.200", "contains"}, // unmasked resource CIDR
		{"garbage", "10.0.0.1", ""},
	}
	for _, c := range cases {
		q, err := parseQuery(c.q)
		if err != nil {
			t.Fatal(c.q, err)
		}
		got, ok := relation(c.res, q)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("relation(%s, %s) = %q,%v want %q", c.res, c.q, got, ok, c.want)
		}
	}
}

func TestParseQueryErrors(t *testing.T) {
	for _, bad := range []string{"", "  ", "10.0.0", "10.0.0.256", "10.0.0.0/33", "abc", "10.0.0.0/", "fe80::1%eth0", "1.2.3.4/x"} {
		if _, err := parseQuery(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	m := &cidrLookup{newEC2: func(aws.Config) ec2API { return &fake{} }}
	if _, err := m.Run(context.Background(), env(), map[string]string{"query": "nope"}); err == nil {
		t.Fatal("Run must reject malformed input")
	}
}

func TestCIDRLookupIP(t *testing.T) {
	f := &fake{}
	rows := runCIDR(t, f, "10.0.1.200")
	// VPC vpc-1 primary, subnet-a (/24), subnet-b (10.0.1.128/25), peering requester side
	if got := rel(rows); got != "vpc-1:contains,subnet-a:contains,subnet-b:contains,pcx-1:contains" {
		t.Fatal(got)
	}
	if f.calls["vpc"] != 2 || f.calls["subnet"] != 2 {
		t.Fatalf("pagination calls %v", f.calls)
	}
	if len(rows[0].Cells) != 8 || rows[0].Detail == "" {
		t.Fatalf("%+v", rows[0])
	}
}

func TestCIDRLookupSecondaryAndV6(t *testing.T) {
	rows := runCIDR(t, &fake{}, "100.64.3.4")
	if rel(rows) != "vpc-1:contains" || !strings.Contains(rows[0].Detail, "secondary") || rows[0].Cells[5] != "100.64.0.0/16" {
		t.Fatalf("%+v", rows)
	}
	rows = runCIDR(t, &fake{}, "2600:1f00::1")
	if rel(rows) != "vpc-2:contains" {
		t.Fatal(rel(rows))
	}
	// disassociated secondary CIDR must not match
	if rows = runCIDR(t, &fake{}, "172.16.0.1"); len(rows) != 0 {
		t.Fatal(rel(rows))
	}
}

func TestCIDRLookupOverlapAndEdges(t *testing.T) {
	// query bigger than resources
	rows := runCIDR(t, &fake{}, "10.0.0.0/8")
	if got := rel(rows); got != "vpc-1:contained-by,subnet-a:contained-by,subnet-b:contained-by,pcx-1:contained-by,pcx-1:contained-by" {
		t.Fatal(got)
	}
	// /0 matches every IPv4 resource; the deleted peering is skipped
	rows = runCIDR(t, &fake{}, "0.0.0.0/0")
	if len(rows) != 7 { // vpc-1 x2 CIDRs, vpc-2, 2 subnets, pcx-1 x2
		t.Fatalf("%d: %s", len(rows), rel(rows))
	}
	// /32 equal to nothing
	if rows = runCIDR(t, &fake{}, "203.0.113.9/32"); len(rows) != 0 {
		t.Fatal(rel(rows))
	}
	// peering accepter side
	rows = runCIDR(t, &fake{}, "10.50.1.1")
	if rel(rows) != "pcx-1:contains" || !strings.Contains(rows[0].Detail, "Side: accepter") {
		t.Fatalf("%+v", rows)
	}
}

func TestCIDRLookupDeniedSubnets(t *testing.T) {
	f := &fake{}
	f.calls = map[string]int{}
	m := &cidrLookup{newEC2: func(aws.Config) ec2API { return deniedSubnets{f} }}
	ch, err := m.Run(context.Background(), env(), map[string]string{"query": "10.0.0.1"})
	rows := collect(t, ch, err)
	var errs, vpcs int
	for _, r := range rows {
		if r.Err != nil {
			errs++
		} else if r.Cells[2] == "vpc" {
			vpcs++
		}
	}
	if errs != 1 || vpcs != 1 {
		t.Fatalf("errs=%d vpcs=%d", errs, vpcs)
	}
}

type deniedSubnets struct{ *fake }

func (deniedSubnets) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return nil, apiErr{"UnauthorizedOperation"}
}

func TestMetadata(t *testing.T) {
	for _, m := range []module.Module{&finder{}, &cidrLookup{}} {
		if m.Category() != "Network" || len(m.Columns()) == 0 {
			t.Fatal(m.ID())
		}
	}
	if (&finder{}).Name() != "Network resources (VPC, subnets, NAT, endpoints, peering...)" || (&cidrLookup{}).Name() != "Which VPC/subnet owns this IP or CIDR?" {
		t.Fatal("names")
	}
	if !(&cidrLookup{}).Params()[0].Required {
		t.Fatal("query must be required")
	}
}
