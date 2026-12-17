package datastores

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticache"
	ectypes "github.com/aws/aws-sdk-go-v2/service/elasticache/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// ecAPI is the read-only subset of the ElastiCache client used here.
type ecAPI interface {
	DescribeCacheClusters(ctx context.Context, in *elasticache.DescribeCacheClustersInput, optFns ...func(*elasticache.Options)) (*elasticache.DescribeCacheClustersOutput, error)
	DescribeReplicationGroups(ctx context.Context, in *elasticache.DescribeReplicationGroupsInput, optFns ...func(*elasticache.Options)) (*elasticache.DescribeReplicationGroupsOutput, error)
}

type ecFind struct {
	newClient func(aws.Config) ecAPI
}

func init() {
	module.Register(&ecFind{newClient: func(c aws.Config) ecAPI { return elasticache.NewFromConfig(c) }})
}

func (m *ecFind) ID() string       { return "elasticache-find" }
func (m *ecFind) Category() string { return "Data" }
func (m *ecFind) Name() string     { return "ElastiCache clusters" }
func (m *ecFind) Description() string {
	return "List ElastiCache cache clusters and replication groups (Redis/Valkey/Memcached) across accounts and regions."
}
func (m *ecFind) Columns() []string {
	return []string{"Account", "Region", "Identifier", "Engine", "Version", "NodeType", "Nodes", "Status", "Encrypted(rest/transit)", "Endpoint"}
}
func (m *ecFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Query", Help: "optional substring of identifier or ARN (empty = all)"}}
}

func (m *ecFind) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(p["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			c := m.newClient(cfg)
			clusters, err := listCacheClusters(ctx, c)
			if err != nil {
				return nil, fmt.Errorf("elasticache:DescribeCacheClusters: %w", err)
			}
			// Replication groups are supplementary: a failure here must not
			// drop the cluster rows, it is noted in each row's Detail.
			groups, gerr := listReplicationGroups(ctx, c)
			note := ""
			if gerr != nil {
				note = "\nReplication groups: unavailable (DescribeReplicationGroups failed: " + scan.Code(gerr) + ")"
			}
			engines := map[string]ectypes.CacheCluster{} // cluster id -> cluster
			for _, cl := range clusters {
				engines[aws.ToString(cl.CacheClusterId)] = cl
			}
			var rows []module.Row
			for _, cl := range clusters {
				if !anyContains(q, aws.ToString(cl.CacheClusterId), aws.ToString(cl.ARN)) {
					continue
				}
				rows = append(rows, cacheClusterRow(a, region, cl, note))
			}
			for _, g := range groups {
				if !anyContains(q, aws.ToString(g.ReplicationGroupId), aws.ToString(g.ARN)) {
					continue
				}
				rows = append(rows, replGroupRow(a, region, g, engines))
			}
			return rows, nil
		})
}

func listCacheClusters(ctx context.Context, c ecAPI) ([]ectypes.CacheCluster, error) {
	var res []ectypes.CacheCluster
	var marker *string
	for {
		out, err := c.DescribeCacheClusters(ctx, &elasticache.DescribeCacheClustersInput{Marker: marker})
		if err != nil {
			return res, err
		}
		res = append(res, out.CacheClusters...)
		if out.Marker == nil || *out.Marker == "" {
			return res, nil
		}
		marker = out.Marker
	}
}

func listReplicationGroups(ctx context.Context, c ecAPI) ([]ectypes.ReplicationGroup, error) {
	var res []ectypes.ReplicationGroup
	var marker *string
	for {
		out, err := c.DescribeReplicationGroups(ctx, &elasticache.DescribeReplicationGroupsInput{Marker: marker})
		if err != nil {
			return res, err
		}
		res = append(res, out.ReplicationGroups...)
		if out.Marker == nil || *out.Marker == "" {
			return res, nil
		}
		marker = out.Marker
	}
}

func epStr(e *ectypes.Endpoint) string {
	if e == nil {
		return ""
	}
	s := aws.ToString(e.Address)
	if e.Port != nil {
		s += fmt.Sprintf(":%d", *e.Port)
	}
	return s
}

func encPair(rest, transit *bool) string { return yesNo(rest) + "/" + yesNo(transit) }

func cacheClusterRow(a awsx.Account, region string, cl ectypes.CacheCluster, note string) module.Row {
	ep := epStr(cl.ConfigurationEndpoint)
	if ep == "" && len(cl.CacheNodes) > 0 {
		ep = epStr(cl.CacheNodes[0].Endpoint)
	}
	rg := "none"
	if id := aws.ToString(cl.ReplicationGroupId); id != "" {
		rg = id + " (also listed as a replication group)"
	}
	detail := fmt.Sprintf("Cache cluster %s\nARN: %s\nEngine: %s %s\nNode type: %s\nNodes: %s\nStatus: %s\nEncryption at rest / in transit: %s\nEndpoint: %s\nReplication group: %s\nAZ: %s\nSubnet group: %s%s",
		aws.ToString(cl.CacheClusterId), dash(aws.ToString(cl.ARN)), aws.ToString(cl.Engine), aws.ToString(cl.EngineVersion),
		aws.ToString(cl.CacheNodeType), num32(cl.NumCacheNodes), aws.ToString(cl.CacheClusterStatus),
		encPair(cl.AtRestEncryptionEnabled, cl.TransitEncryptionEnabled), dash(ep), rg,
		dash(aws.ToString(cl.PreferredAvailabilityZone)), dash(aws.ToString(cl.CacheSubnetGroupName)), note)
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, aws.ToString(cl.CacheClusterId), aws.ToString(cl.Engine), aws.ToString(cl.EngineVersion),
			aws.ToString(cl.CacheNodeType), num32(cl.NumCacheNodes), aws.ToString(cl.CacheClusterStatus),
			encPair(cl.AtRestEncryptionEnabled, cl.TransitEncryptionEnabled), ep},
		Detail: detail,
	}
}

func replGroupRow(a awsx.Account, region string, g ectypes.ReplicationGroup, clusters map[string]ectypes.CacheCluster) module.Row {
	engine, version := "", ""
	for _, id := range g.MemberClusters {
		if cl, ok := clusters[id]; ok {
			engine, version = aws.ToString(cl.Engine), aws.ToString(cl.EngineVersion)
			break
		}
	}
	ep := epStr(g.ConfigurationEndpoint)
	reader := ""
	if ep == "" && len(g.NodeGroups) > 0 {
		ep = epStr(g.NodeGroups[0].PrimaryEndpoint)
		reader = epStr(g.NodeGroups[0].ReaderEndpoint)
	}
	id := aws.ToString(g.ReplicationGroupId)
	detail := fmt.Sprintf("Replication group %s\nARN: %s\nDescription: %s\nEngine: %s %s\nNode type: %s\nMember clusters: %s\nStatus: %s\nCluster mode enabled: %s\nMulti-AZ: %s\nAutomatic failover: %s\nEncryption at rest / in transit: %s\nPrimary/configuration endpoint: %s\nReader endpoint: %s",
		id, dash(aws.ToString(g.ARN)), dash(aws.ToString(g.Description)), dash(engine), version,
		dash(aws.ToString(g.CacheNodeType)), joinOr(g.MemberClusters, ", "), aws.ToString(g.Status),
		yesNo(g.ClusterEnabled), string(g.MultiAZ), string(g.AutomaticFailover),
		encPair(g.AtRestEncryptionEnabled, g.TransitEncryptionEnabled), dash(ep), dash(reader))
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, id + " (replication group)", engine, version, aws.ToString(g.CacheNodeType),
			fmt.Sprint(len(g.MemberClusters)), aws.ToString(g.Status),
			encPair(g.AtRestEncryptionEnabled, g.TransitEncryptionEnabled), ep},
		Detail: detail,
	}
}
