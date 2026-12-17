package ec2fleet

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type volumesAPI interface {
	DescribeVolumes(ctx context.Context, in *ec2.DescribeVolumesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
}

type ebsVolumes struct {
	newEC2 func(aws.Config) volumesAPI
}

func init() {
	module.Register(&ebsVolumes{newEC2: func(c aws.Config) volumesAPI { return ec2.NewFromConfig(c) }})
}

func (m *ebsVolumes) ID() string       { return "ebs-volumes" }
func (m *ebsVolumes) Category() string { return "Compute" }
func (m *ebsVolumes) Name() string     { return "EBS volumes (unattached/unencrypted)" }
func (m *ebsVolumes) Description() string {
	return "List EBS volumes across accounts and regions; find unattached (available) or unencrypted volumes, filter by size."
}
func (m *ebsVolumes) Columns() []string {
	return []string{"Account", "Region", "VolumeID", "Name", "SizeGB", "Type", "State", "Encrypted", "Attached to", "Created", "Age(days)"}
}
func (m *ebsVolumes) Params() []module.Param {
	return []module.Param{
		{Key: "state", Label: "State", Default: "all", Help: "all, available (unattached) or in-use"},
		{Key: "unencrypted", Label: "Only unencrypted", Default: "false", Help: "true to show only unencrypted volumes"},
		{Key: "min_size_gb", Label: "Min size (GB)", Default: "0"},
		{Key: "query", Label: "Volume ID / Name contains"},
	}
}

func (m *ebsVolumes) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	state := strings.ToLower(strings.TrimSpace(params["state"]))
	switch state {
	case "", "all":
		state = ""
	case "available", "in-use":
	default:
		return nil, fmt.Errorf("state must be all, available or in-use, got %q", state)
	}
	unenc, err := boolParam(params, "unencrypted")
	if err != nil {
		return nil, err
	}
	minSize := 0
	if v := strings.TrimSpace(params["min_size_gb"]); v != "" {
		minSize, err = strconv.Atoi(v)
		if err != nil || minSize < 0 {
			return nil, fmt.Errorf("min_size_gb must be a non-negative integer, got %q", v)
		}
	}
	query := strings.TrimSpace(params["query"])
	var filters []ec2types.Filter
	if state != "" {
		filters = append(filters, ec2types.Filter{Name: aws.String("status"), Values: []string{state}})
	}
	if unenc {
		filters = append(filters, ec2types.Filter{Name: aws.String("encrypted"), Values: []string{"false"}})
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newEC2(cfg)
		in := &ec2.DescribeVolumesInput{Filters: filters}
		var rows []module.Row
		for {
			out, err := api.DescribeVolumes(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, v := range out.Volumes {
				st := string(v.State)
				enc := aws.ToBool(v.Encrypted)
				if state != "" && st != state {
					continue
				}
				if unenc && enc {
					continue
				}
				if int(aws.ToInt32(v.Size)) < minSize {
					continue
				}
				name := nameTag(v.Tags)
				if query != "" && !scan.Contains(name, query) && !scan.Contains(p(v.VolumeId), query) {
					continue
				}
				var att []string
				for _, a := range v.Attachments {
					att = append(att, p(a.InstanceId))
				}
				sort.Strings(att)
				attached := strings.Join(att, ", ")
				cells := []string{"", region, p(v.VolumeId), name, strconv.Itoa(int(aws.ToInt32(v.Size))), string(v.VolumeType), st, strconv.FormatBool(enc), attached, fmtTime(v.CreateTime), ageDays(v.CreateTime)}
				detail := fmt.Sprintf("Volume: %s\nName: %s\nRegion/AZ: %s / %s\nSize: %d GB\nType: %s\nIOPS: %d\nThroughput: %d\nState: %s\nEncrypted: %t\nKMS key: %s\nAttached to: %s\nSnapshot: %s\nCreated: %s (%s days ago)\nTags:\n%s",
					p(v.VolumeId), name, region, p(v.AvailabilityZone), aws.ToInt32(v.Size), v.VolumeType, aws.ToInt32(v.Iops), aws.ToInt32(v.Throughput), st, enc, p(v.KmsKeyId), attached, p(v.SnapshotId), fmtTime(v.CreateTime), ageDays(v.CreateTime), tagLines(v.Tags))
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
