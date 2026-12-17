package everything

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/eks"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type eksAPI interface {
	ListClusters(ctx context.Context, in *eks.ListClustersInput, optFns ...func(*eks.Options)) (*eks.ListClustersOutput, error)
	DescribeCluster(ctx context.Context, in *eks.DescribeClusterInput, optFns ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
}

type ecsAPI interface {
	ListClusters(ctx context.Context, in *ecs.ListClustersInput, optFns ...func(*ecs.Options)) (*ecs.ListClustersOutput, error)
	DescribeClusters(ctx context.Context, in *ecs.DescribeClustersInput, optFns ...func(*ecs.Options)) (*ecs.DescribeClustersOutput, error)
}

func newEKS(c aws.Config) eksAPI { return eks.NewFromConfig(c) }
func newECS(c aws.Config) ecsAPI { return ecs.NewFromConfig(c) }

type eksEcs struct {
	newEKS func(aws.Config) eksAPI
	newECS func(aws.Config) ecsAPI
}

func (s *eksEcs) ID() string       { return "eks-ecs-find" }
func (s *eksEcs) Category() string { return "Containers" }
func (s *eksEcs) Name() string     { return "Kubernetes (EKS) & ECS clusters" }
func (s *eksEcs) Description() string {
	return "List EKS and ECS clusters across all selected accounts and regions, optionally filtered by name substring."
}
func (s *eksEcs) Columns() []string {
	return []string{"Account", "Region", "Kind", "Name", "Status", "Version/Services", "Nodes/Tasks", "Endpoint/Capacity providers", "Created"}
}
func (s *eksEcs) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name contains", Help: "optional cluster name substring"}}
}

func (s *eksEcs) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(s.Columns())}, func(ctx context.Context, cfg aws.Config, acct awsx.Account, region string) ([]module.Row, error) {
		var rows []module.Row
		er, err := s.eksRows(ctx, s.newEKS(cfg), acct, region, q)
		if err != nil {
			return nil, err
		}
		rows = append(rows, er...)
		cr, err := s.ecsRows(ctx, s.newECS(cfg), acct, region, q)
		if err != nil {
			return nil, err
		}
		return append(rows, cr...), nil
	})
}

func (s *eksEcs) eksRows(ctx context.Context, api eksAPI, acct awsx.Account, region, q string) ([]module.Row, error) {
	var names []string
	var tok *string
	for {
		out, err := api.ListClusters(ctx, &eks.ListClustersInput{NextToken: tok})
		if err != nil {
			return nil, err
		}
		for _, n := range out.Clusters {
			if scan.Contains(n, q) {
				names = append(names, n)
			}
		}
		if aws.ToString(out.NextToken) == "" {
			break
		}
		tok = out.NextToken
	}
	var rows []module.Row
	for _, n := range names {
		d, err := api.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(n)})
		if err != nil || d.Cluster == nil {
			if err == nil {
				err = fmt.Errorf("empty response")
			}
			rows = append(rows, module.Row{
				Account: acct, Err: fmt.Errorf("describe EKS cluster %s: %w", n, err),
				Cells:  []string{scan.Label(acct), region, "eks", n, "describe failed"},
				Detail: fmt.Sprintf("Account: %s\nRegion: %s\nCluster: %s\nError: %v", scan.Label(acct), region, n, err),
			})
			continue
		}
		c := d.Cluster
		created := ""
		if c.CreatedAt != nil {
			created = c.CreatedAt.Format("2006-01-02")
		}
		var logs []string
		if c.Logging != nil {
			for _, l := range c.Logging.ClusterLogging {
				var ts []string
				for _, t := range l.Types {
					ts = append(ts, string(t))
				}
				logs = append(logs, fmt.Sprintf("%s enabled=%v", strings.Join(ts, ","), aws.ToBool(l.Enabled)))
			}
		}
		var cidrs []string
		pub, priv := false, false
		if v := c.ResourcesVpcConfig; v != nil {
			cidrs, pub, priv = v.PublicAccessCidrs, v.EndpointPublicAccess, v.EndpointPrivateAccess
		}
		oidc := ""
		if c.Identity != nil && c.Identity.Oidc != nil {
			oidc = aws.ToString(c.Identity.Oidc.Issuer)
		}
		detail := fmt.Sprintf("Account: %s\nRegion: %s\nKind: eks\nName: %s\nARN: %s\nStatus: %s\nKubernetes version: %s\nPlatform version: %s\nEndpoint: %s\nCreated: %s\nRole: %s\n"+
			"Endpoint public access: %v\nEndpoint private access: %v\nPublic access CIDRs: %s\nOIDC issuer: %s\nLogging: %s",
			scan.Label(acct), region, n, aws.ToString(c.Arn), c.Status, aws.ToString(c.Version), aws.ToString(c.PlatformVersion),
			aws.ToString(c.Endpoint), created, aws.ToString(c.RoleArn), pub, priv, orDash(strings.Join(cidrs, ", ")), orDash(oidc), orDash(strings.Join(logs, "; ")))
		rows = append(rows, module.Row{
			Account: acct,
			Cells:   []string{scan.Label(acct), region, "eks", n, string(c.Status), aws.ToString(c.Version), "-", aws.ToString(c.Endpoint), created},
			Detail:  detail,
		})
	}
	return rows, nil
}

func (s *eksEcs) ecsRows(ctx context.Context, api ecsAPI, acct awsx.Account, region, q string) ([]module.Row, error) {
	var arns []string
	var tok *string
	for {
		out, err := api.ListClusters(ctx, &ecs.ListClustersInput{NextToken: tok})
		if err != nil {
			return nil, err
		}
		for _, a := range out.ClusterArns {
			if scan.Contains(arnTail(a), q) {
				arns = append(arns, a)
			}
		}
		if aws.ToString(out.NextToken) == "" {
			break
		}
		tok = out.NextToken
	}
	var rows []module.Row
	for i := 0; i < len(arns); i += 100 {
		end := min(i+100, len(arns))
		out, err := api.DescribeClusters(ctx, &ecs.DescribeClustersInput{Clusters: arns[i:end]})
		if err != nil {
			return nil, err
		}
		for _, c := range out.Clusters {
			cps := append([]string(nil), c.CapacityProviders...)
			sort.Strings(cps)
			tasks := fmt.Sprintf("%d running / %d pending", c.RunningTasksCount, c.PendingTasksCount)
			detail := fmt.Sprintf("Account: %s\nRegion: %s\nKind: ecs\nName: %s\nARN: %s\nStatus: %s\nActive services: %d\nRunning tasks: %d\nPending tasks: %d\nRegistered container instances: %d\nCapacity providers: %s",
				scan.Label(acct), region, aws.ToString(c.ClusterName), aws.ToString(c.ClusterArn), aws.ToString(c.Status),
				c.ActiveServicesCount, c.RunningTasksCount, c.PendingTasksCount, c.RegisteredContainerInstancesCount, orDash(strings.Join(cps, ", ")))
			rows = append(rows, module.Row{
				Account: acct,
				Cells: []string{scan.Label(acct), region, "ecs", aws.ToString(c.ClusterName), aws.ToString(c.Status),
					fmt.Sprintf("%d services", c.ActiveServicesCount), tasks, strings.Join(cps, ", "), "-"},
				Detail: detail,
			})
		}
		for _, f := range out.Failures {
			rows = append(rows, module.Row{
				Account: acct, Err: fmt.Errorf("describe ECS cluster %s: %s", aws.ToString(f.Arn), aws.ToString(f.Reason)),
				Cells:  []string{scan.Label(acct), region, "ecs", arnTail(aws.ToString(f.Arn)), "describe failed"},
				Detail: fmt.Sprintf("Account: %s\nRegion: %s\nCluster: %s\nFailure: %s", scan.Label(acct), region, aws.ToString(f.Arn), aws.ToString(f.Reason)),
			})
		}
	}
	return rows, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
