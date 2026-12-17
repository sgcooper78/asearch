package opsfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	astypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type asgAPI interface {
	DescribeAutoScalingGroups(ctx context.Context, in *autoscaling.DescribeAutoScalingGroupsInput, optFns ...func(*autoscaling.Options)) (*autoscaling.DescribeAutoScalingGroupsOutput, error)
}

type asgFind struct {
	newASG func(aws.Config) asgAPI
}

func init() {
	module.Register(&asgFind{newASG: func(c aws.Config) asgAPI { return autoscaling.NewFromConfig(c) }})
}

func (m *asgFind) ID() string       { return "asg-find" }
func (m *asgFind) Category() string { return "Compute" }
func (m *asgFind) Name() string     { return "Auto Scaling groups" }
func (m *asgFind) Description() string {
	return "List Auto Scaling groups with sizes, launch template/config, AZs and health check; find groups scaled to zero."
}
func (m *asgFind) Columns() []string {
	return []string{"Account", "Region", "ASG", "Min", "Desired", "Max", "Instances", "LaunchTemplate/Config", "AZs", "Health check", "Created"}
}
func (m *asgFind) Params() []module.Param {
	return []module.Param{
		{Key: "min_size_zero", Label: "Only groups with desired 0", Default: "false", Help: "true to show groups whose desired capacity is 0"},
		{Key: "query", Label: "ASG name contains"},
	}
}

func ltName(s *astypes.LaunchTemplateSpecification) string {
	if s == nil {
		return ""
	}
	n := p(s.LaunchTemplateName)
	if n == "" {
		n = p(s.LaunchTemplateId)
	}
	return "lt:" + n + "@" + p(s.Version)
}

func (m *asgFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	zero, err := boolParam(params, "min_size_zero")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newASG(cfg)
		in := &autoscaling.DescribeAutoScalingGroupsInput{}
		var rows []module.Row
		for {
			out, err := api.DescribeAutoScalingGroups(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, g := range out.AutoScalingGroups {
				name := p(g.AutoScalingGroupName)
				if !scan.Contains(name, query) || (zero && aws.ToInt32(g.DesiredCapacity) != 0) {
					continue
				}
				lt := ltName(g.LaunchTemplate)
				if lt == "" && g.MixedInstancesPolicy != nil && g.MixedInstancesPolicy.LaunchTemplate != nil {
					lt = ltName(g.MixedInstancesPolicy.LaunchTemplate.LaunchTemplateSpecification) + " (mixed)"
				}
				if lt == "" && g.LaunchConfigurationName != nil {
					lt = "lc:" + *g.LaunchConfigurationName
				}
				azs := strings.Join(g.AvailabilityZones, ",")
				created := fmtTime(g.CreatedTime)
				cells := []string{"", region, name, fmt.Sprint(aws.ToInt32(g.MinSize)), fmt.Sprint(aws.ToInt32(g.DesiredCapacity)), fmt.Sprint(aws.ToInt32(g.MaxSize)),
					fmt.Sprint(len(g.Instances)), lt, azs, p(g.HealthCheckType), created}
				detail := fmt.Sprintf("ASG: %s\nRegion: %s\nMin/Desired/Max: %d / %d / %d\nInstances: %d\nLaunch: %s\nAZs: %s\nSubnets: %s\nHealth check: %s (grace %ds)\nTarget groups: %s\nStatus: %s\nCreated: %s",
					name, region, aws.ToInt32(g.MinSize), aws.ToInt32(g.DesiredCapacity), aws.ToInt32(g.MaxSize), len(g.Instances), lt, azs, p(g.VPCZoneIdentifier),
					p(g.HealthCheckType), aws.ToInt32(g.HealthCheckGracePeriod), strings.Join(g.TargetGroupARNs, ", "), p(g.Status), created)
				rows = append(rows, module.Row{Cells: cells, Detail: detail})
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			in.NextToken = out.NextToken
		}
		return rows, nil
	})
}
