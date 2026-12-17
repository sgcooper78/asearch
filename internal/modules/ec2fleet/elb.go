package ec2fleet

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type elbAPI interface {
	DescribeLoadBalancers(ctx context.Context, in *elbv2.DescribeLoadBalancersInput, optFns ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error)
}

type elbFind struct {
	newELB func(aws.Config) elbAPI
}

func init() {
	module.Register(&elbFind{newELB: func(c aws.Config) elbAPI { return elbv2.NewFromConfig(c) }})
}

func (m *elbFind) ID() string       { return "elb-find" }
func (m *elbFind) Category() string { return "Compute" }
func (m *elbFind) Name() string     { return "Load balancers (ALB/NLB/CLB)" }
func (m *elbFind) Description() string {
	return "Find Application/Network/Gateway load balancers by name, DNS name or ARN across accounts and regions. Classic ELBs are not covered (v2 API only)."
}
func (m *elbFind) Columns() []string {
	return []string{"Account", "Region", "Name", "Type", "Scheme", "State", "DNSName", "VPC", "Created"}
}
func (m *elbFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name / DNS / ARN contains", Help: "leave empty to list all load balancers"}}
}

func (m *elbFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	query := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newELB(cfg)
		in := &elbv2.DescribeLoadBalancersInput{}
		var rows []module.Row
		for {
			out, err := api.DescribeLoadBalancers(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, lb := range out.LoadBalancers {
				if query != "" && !scan.Contains(p(lb.LoadBalancerName), query) && !scan.Contains(p(lb.DNSName), query) && !scan.Contains(p(lb.LoadBalancerArn), query) {
					continue
				}
				state := ""
				if lb.State != nil {
					state = string(lb.State.Code)
				}
				var azs []string
				for _, az := range lb.AvailabilityZones {
					azs = append(azs, fmt.Sprintf("%s (%s)", p(az.ZoneName), p(az.SubnetId)))
				}
				cells := []string{"", region, p(lb.LoadBalancerName), string(lb.Type), string(lb.Scheme), state, p(lb.DNSName), p(lb.VpcId), fmtTime(lb.CreatedTime)}
				detail := fmt.Sprintf("Name: %s\nARN: %s\nType: %s\nScheme: %s\nState: %s\nDNS name: %s\nVPC: %s\nIP address type: %s\nAvailability zones: %s\nSecurity groups: %s\nCreated: %s\nRegion: %s",
					p(lb.LoadBalancerName), p(lb.LoadBalancerArn), lb.Type, lb.Scheme, state, p(lb.DNSName), p(lb.VpcId), lb.IpAddressType,
					strings.Join(azs, ", "), strings.Join(lb.SecurityGroups, ", "), fmtTime(lb.CreatedTime), region)
				rows = append(rows, module.Row{Cells: cells, Detail: detail})
			}
			if out.NextMarker == nil || *out.NextMarker == "" {
				break
			}
			in.Marker = out.NextMarker
		}
		return rows, nil
	})
}
