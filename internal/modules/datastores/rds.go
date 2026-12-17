package datastores

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// rdsAPI is the read-only subset of the RDS client used here.
type rdsAPI interface {
	DescribeDBInstances(ctx context.Context, in *rds.DescribeDBInstancesInput, optFns ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error)
	DescribeDBClusters(ctx context.Context, in *rds.DescribeDBClustersInput, optFns ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error)
}

type rdsFind struct {
	newClient func(aws.Config) rdsAPI
}

func init() {
	module.Register(&rdsFind{newClient: func(c aws.Config) rdsAPI { return rds.NewFromConfig(c) }})
}

func (m *rdsFind) ID() string       { return "rds-find" }
func (m *rdsFind) Category() string { return "Data" }
func (m *rdsFind) Name() string     { return "RDS instances & Aurora clusters" }
func (m *rdsFind) Description() string {
	return "List RDS DB instances and Aurora/Multi-AZ clusters across accounts and regions; filter by identifier/ARN, engine, or public accessibility."
}
func (m *rdsFind) Columns() []string {
	return []string{"Account", "Region", "Identifier", "Kind", "Engine", "Version", "Class", "Status", "MultiAZ", "Public", "Encrypted", "Storage(GB)", "Endpoint"}
}
func (m *rdsFind) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Query", Help: "optional substring of identifier or ARN (empty = all)"},
		{Key: "engine", Label: "Engine", Help: "optional engine substring, e.g. postgres, aurora-mysql"},
		{Key: "public", Label: "Public only", Help: "true = only publicly accessible", Default: "false"},
	}
}

func (m *rdsFind) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(p["query"])
	eng := strings.TrimSpace(p["engine"])
	pub := truthy(p["public"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			c := m.newClient(cfg)
			insts, err := listDBInstances(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("rds:DescribeDBInstances: %w", err)
			}
			clusters, err := listDBClusters(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("rds:DescribeDBClusters: %w", err)
			}
			publicInst := map[string]bool{}
			for _, i := range insts {
				publicInst[aws.ToString(i.DBInstanceIdentifier)] = aws.ToBool(i.PubliclyAccessible)
			}
			var rows []module.Row
			for _, i := range insts {
				if !anyContains(q, aws.ToString(i.DBInstanceIdentifier), aws.ToString(i.DBInstanceArn)) ||
					!scan.Contains(aws.ToString(i.Engine), eng) || (pub && !aws.ToBool(i.PubliclyAccessible)) {
					continue
				}
				rows = append(rows, instanceRow(a, region, i))
			}
			for _, cl := range clusters {
				public := clusterPublic(cl, publicInst)
				if !anyContains(q, aws.ToString(cl.DBClusterIdentifier), aws.ToString(cl.DBClusterArn)) ||
					!scan.Contains(aws.ToString(cl.Engine), eng) || (pub && public != "yes") {
					continue
				}
				rows = append(rows, clusterRow(a, region, cl, public))
			}
			return rows, nil
		})
}

func listDBInstances(ctx context.Context, c rdsAPI) ([]rdstypes.DBInstance, error) {
	var res []rdstypes.DBInstance
	var marker *string
	for {
		out, err := c.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{Marker: marker})
		if err != nil {
			return res, err
		}
		res = append(res, out.DBInstances...)
		if out.Marker == nil || *out.Marker == "" {
			return res, nil
		}
		marker = out.Marker
	}
}

func listDBClusters(ctx context.Context, c rdsAPI) ([]rdstypes.DBCluster, error) {
	var res []rdstypes.DBCluster
	var marker *string
	for {
		out, err := c.DescribeDBClusters(ctx, &rds.DescribeDBClustersInput{Marker: marker})
		if err != nil {
			return res, err
		}
		res = append(res, out.DBClusters...)
		if out.Marker == nil || *out.Marker == "" {
			return res, nil
		}
		marker = out.Marker
	}
}

// clusterPublic: a cluster has no public flag of its own; it is public when
// any member instance is publicly accessible ("n/a" if no members are known).
func clusterPublic(cl rdstypes.DBCluster, publicInst map[string]bool) string {
	known := false
	for _, m := range cl.DBClusterMembers {
		pubm, ok := publicInst[aws.ToString(m.DBInstanceIdentifier)]
		if !ok {
			continue
		}
		known = true
		if pubm {
			return "yes"
		}
	}
	if !known {
		return "n/a"
	}
	return "no"
}

func instanceRow(a awsx.Account, region string, i rdstypes.DBInstance) module.Row {
	endpoint := ""
	if i.Endpoint != nil {
		endpoint = aws.ToString(i.Endpoint.Address)
		if i.Endpoint.Port != nil {
			endpoint += fmt.Sprintf(":%d", *i.Endpoint.Port)
		}
	}
	var pgs, sgs []string
	for _, g := range i.DBParameterGroups {
		pgs = append(pgs, aws.ToString(g.DBParameterGroupName)+" ("+aws.ToString(g.ParameterApplyStatus)+")")
	}
	for _, g := range i.VpcSecurityGroups {
		sgs = append(sgs, aws.ToString(g.VpcSecurityGroupId))
	}
	subnet := "-"
	if i.DBSubnetGroup != nil {
		subnet = aws.ToString(i.DBSubnetGroup.DBSubnetGroupName) + " (VPC " + aws.ToString(i.DBSubnetGroup.VpcId) + ")"
	}
	cluster := "none (standalone)"
	if id := aws.ToString(i.DBClusterIdentifier); id != "" {
		cluster = id + " (member of cluster; also listed as Kind=cluster)"
	}
	detail := fmt.Sprintf("DB instance %s\nARN: %s\nCluster: %s\nEngine: %s %s\nClass: %s\nStatus: %s\nMulti-AZ: %s\nPublicly accessible: %s\nStorage encrypted: %s\nAllocated storage: %s GB\nEndpoint: %s\nParameter groups: %s\nSubnet group: %s\nBackup retention: %s days\nDeletion protection: %s\nSecurity groups: %s",
		aws.ToString(i.DBInstanceIdentifier), aws.ToString(i.DBInstanceArn), cluster,
		aws.ToString(i.Engine), aws.ToString(i.EngineVersion), aws.ToString(i.DBInstanceClass),
		aws.ToString(i.DBInstanceStatus), yesNo(i.MultiAZ), yesNo(i.PubliclyAccessible), yesNo(i.StorageEncrypted),
		num32(i.AllocatedStorage), dash(endpoint), joinOr(pgs, ", "), subnet, num32(i.BackupRetentionPeriod),
		yesNo(i.DeletionProtection), joinOr(sgs, ", "))
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, aws.ToString(i.DBInstanceIdentifier), "instance", aws.ToString(i.Engine),
			aws.ToString(i.EngineVersion), aws.ToString(i.DBInstanceClass), aws.ToString(i.DBInstanceStatus),
			yesNo(i.MultiAZ), yesNo(i.PubliclyAccessible), yesNo(i.StorageEncrypted), num32(i.AllocatedStorage), endpoint},
		Detail: detail,
	}
}

func clusterRow(a awsx.Account, region string, cl rdstypes.DBCluster, public string) module.Row {
	var sgs, members []string
	for _, g := range cl.VpcSecurityGroups {
		sgs = append(sgs, aws.ToString(g.VpcSecurityGroupId))
	}
	for _, mb := range cl.DBClusterMembers {
		role := "reader"
		if aws.ToBool(mb.IsClusterWriter) {
			role = "writer"
		}
		members = append(members, aws.ToString(mb.DBInstanceIdentifier)+" ("+role+")")
	}
	multi := yesNo(cl.MultiAZ)
	if cl.MultiAZ == nil && len(cl.DBClusterMembers) > 1 {
		multi = "yes"
	}
	detail := fmt.Sprintf("DB cluster %s\nARN: %s\nEngine: %s %s\nInstance class: %s\nStatus: %s\nMulti-AZ: %s\nPublic (any member publicly accessible): %s\nStorage encrypted: %s\nAllocated storage: %s GB\nWriter endpoint: %s\nReader endpoint: %s\nCluster parameter group: %s\nSubnet group: %s\nBackup retention: %s days\nDeletion protection: %s\nSecurity groups: %s\nMembers: %s",
		aws.ToString(cl.DBClusterIdentifier), aws.ToString(cl.DBClusterArn),
		aws.ToString(cl.Engine), aws.ToString(cl.EngineVersion), dash(aws.ToString(cl.DBClusterInstanceClass)),
		aws.ToString(cl.Status), multi, public, yesNo(cl.StorageEncrypted), num32(cl.AllocatedStorage),
		dash(aws.ToString(cl.Endpoint)), dash(aws.ToString(cl.ReaderEndpoint)),
		dash(aws.ToString(cl.DBClusterParameterGroup)), dash(aws.ToString(cl.DBSubnetGroup)),
		num32(cl.BackupRetentionPeriod), yesNo(cl.DeletionProtection), joinOr(sgs, ", "), joinOr(members, ", "))
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, aws.ToString(cl.DBClusterIdentifier), "cluster", aws.ToString(cl.Engine),
			aws.ToString(cl.EngineVersion), aws.ToString(cl.DBClusterInstanceClass), aws.ToString(cl.Status),
			multi, public, yesNo(cl.StorageEncrypted), num32(cl.AllocatedStorage), aws.ToString(cl.Endpoint)},
		Detail: detail,
	}
}
