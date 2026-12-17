// Package netfind holds read-only network lookup modules: a finder for VPC
// resources (VPCs, subnets, gateways, endpoints, peering, route tables...) and
// a "which VPC/subnet owns this IP or CIDR" resolver.
package netfind

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// ec2API is the set of read calls this package uses.
type ec2API interface {
	DescribeVpcs(ctx context.Context, in *ec2.DescribeVpcsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeInternetGateways(ctx context.Context, in *ec2.DescribeInternetGatewaysInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error)
	DescribeNatGateways(ctx context.Context, in *ec2.DescribeNatGatewaysInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error)
	DescribeVpcEndpoints(ctx context.Context, in *ec2.DescribeVpcEndpointsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error)
	DescribeVpcPeeringConnections(ctx context.Context, in *ec2.DescribeVpcPeeringConnectionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcPeeringConnectionsOutput, error)
	DescribeTransitGatewayAttachments(ctx context.Context, in *ec2.DescribeTransitGatewayAttachmentsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayAttachmentsOutput, error)
	DescribeRouteTables(ctx context.Context, in *ec2.DescribeRouteTablesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error)
	DescribeNetworkAcls(ctx context.Context, in *ec2.DescribeNetworkAclsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error)
	DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
}

func newAPI(c aws.Config) ec2API { return ec2.NewFromConfig(c) }

func p(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nameTag(tags []ec2types.Tag) string {
	for _, t := range tags {
		if p(t.Key) == "Name" {
			return p(t.Value)
		}
	}
	return ""
}

func tagLines(tags []ec2types.Tag) string {
	if len(tags) == 0 {
		return "  (none)"
	}
	ls := make([]string, 0, len(tags))
	for _, t := range tags {
		ls = append(ls, fmt.Sprintf("  %s = %s", p(t.Key), p(t.Value)))
	}
	sort.Strings(ls)
	return strings.Join(ls, "\n")
}

func orNA(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// failRow is a visible row for a sub-call that failed (for example access
// denied for one resource type) so the other rows of the target still show.
func failRow(columns int, region, kind string, err error) module.Row {
	reason, fix := scan.Diagnose(err)
	cells := make([]string, columns)
	cells[1] = region
	cells[2] = kind
	cells[3] = "n/a"
	cells[7] = reason
	return module.Row{
		Cells:  cells,
		Err:    fmt.Errorf("%s / %s: %w", region, kind, err),
		Detail: fmt.Sprintf("Kind: %s\nRegion: %s\nError: %v\nWhat it means: %s\nFix: %s", kind, region, err, reason, fix),
	}
}

// vpcCIDRs returns every IPv4 and IPv6 CIDR of a VPC, primary first, deduped.
func vpcCIDRs(v ec2types.Vpc) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(p(v.CidrBlock))
	for _, a := range v.CidrBlockAssociationSet {
		if a.CidrBlockState != nil && (a.CidrBlockState.State == ec2types.VpcCidrBlockStateCodeDisassociated || a.CidrBlockState.State == ec2types.VpcCidrBlockStateCodeFailed) {
			continue
		}
		add(p(a.CidrBlock))
	}
	for _, a := range v.Ipv6CidrBlockAssociationSet {
		if a.Ipv6CidrBlockState != nil && (a.Ipv6CidrBlockState.State == ec2types.VpcCidrBlockStateCodeDisassociated || a.Ipv6CidrBlockState.State == ec2types.VpcCidrBlockStateCodeFailed) {
			continue
		}
		add(p(a.Ipv6CidrBlock))
	}
	return out
}

func subnetCIDRs(s ec2types.Subnet) []string {
	var out []string
	if c := p(s.CidrBlock); c != "" {
		out = append(out, c)
	}
	for _, a := range s.Ipv6CidrBlockAssociationSet {
		if a.Ipv6CidrBlockState != nil && a.Ipv6CidrBlockState.State == ec2types.SubnetCidrBlockStateCodeDisassociated {
			continue
		}
		if c := p(a.Ipv6CidrBlock); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func peerCIDRs(i *ec2types.VpcPeeringConnectionVpcInfo) []string {
	if i == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(p(i.CidrBlock))
	for _, c := range i.CidrBlockSet {
		add(p(c.CidrBlock))
	}
	for _, c := range i.Ipv6CidrBlockSet {
		add(p(c.Ipv6CidrBlock))
	}
	return out
}

func peerState(c ec2types.VpcPeeringConnection) string {
	if c.Status == nil {
		return ""
	}
	return string(c.Status.Code)
}
