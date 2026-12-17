package opsfind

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

type snapsAPI interface {
	DescribeSnapshots(ctx context.Context, in *ec2.DescribeSnapshotsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error)
	DescribeImages(ctx context.Context, in *ec2.DescribeImagesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error)
}

type snapshotsAMIs struct {
	newEC2 func(aws.Config) snapsAPI
}

func init() {
	module.Register(&snapshotsAMIs{newEC2: func(c aws.Config) snapsAPI { return ec2.NewFromConfig(c) }})
}

func (m *snapshotsAMIs) ID() string       { return "snapshots-amis" }
func (m *snapshotsAMIs) Category() string { return "Compute" }
func (m *snapshotsAMIs) Name() string     { return "EBS snapshots and AMIs (self-owned)" }
func (m *snapshotsAMIs) Description() string {
	return "List self-owned snapshots and AMIs; filter by age and find snapshots not referenced by any AMI in the same region."
}
func (m *snapshotsAMIs) Columns() []string {
	return []string{"Account", "Region", "Kind", "ID", "Name/Description", "SizeGB", "State", "Created", "AgeDays", "Referenced by AMI"}
}
func (m *snapshotsAMIs) Params() []module.Param {
	return []module.Param{
		{Key: "kind", Label: "Kind", Default: "all", Help: "snapshot, ami or all"},
		{Key: "older_than_days", Label: "Older than (days)", Default: "0"},
		{Key: "unused", Label: "Only unreferenced snapshots", Default: "false", Help: "true: snapshots older than N days not referenced by any AMI block mapping in the region (AMIs are hidden)"},
		{Key: "query", Label: "ID / name / description contains"},
	}
}

func (m *snapshotsAMIs) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	kind, err := enumParam(params, "kind", "all", "snapshot", "ami", "all")
	if err != nil {
		return nil, err
	}
	older, err := intParam(params, "older_than_days")
	if err != nil {
		return nil, err
	}
	unused, err := boolParam(params, "unused")
	if err != nil {
		return nil, err
	}
	if unused && kind == "ami" {
		return nil, fmt.Errorf("unused applies to snapshots; kind must be snapshot or all")
	}
	query := strings.TrimSpace(params["query"])
	wantSnaps := kind != "ami"
	wantAMIs := kind != "snapshot" && !unused

	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newEC2(cfg)
		var rows []module.Row

		// Images are needed for AMI rows and to compute snapshot references.
		var images []ec2types.Image
		imagesOK := true
		iin := &ec2.DescribeImagesInput{Owners: []string{"self"}}
		for {
			out, err := api.DescribeImages(ctx, iin)
			if err != nil {
				if denied(err) {
					imagesOK = false
					break
				}
				return nil, err
			}
			images = append(images, out.Images...)
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			iin.NextToken = out.NextToken
		}
		if !imagesOK && (wantAMIs || unused) {
			if unused {
				// Cannot know references: refuse silently-wrong results.
				return nil, fmt.Errorf("ec2:DescribeImages denied; cannot determine snapshot references")
			}
		}
		refs := map[string][]string{} // snapshot id -> AMI ids
		for _, im := range images {
			for _, bd := range im.BlockDeviceMappings {
				if bd.Ebs != nil && bd.Ebs.SnapshotId != nil {
					refs[*bd.Ebs.SnapshotId] = append(refs[*bd.Ebs.SnapshotId], p(im.ImageId))
				}
			}
		}

		if wantAMIs {
			if !imagesOK {
				rows = append(rows, module.Row{Cells: []string{"", region, "ami", "n/a", "access denied (ec2:DescribeImages)", "", "", "", "", ""},
					Detail: "ec2:DescribeImages was denied in this account/region; AMIs are not listed."})
			}
			for _, im := range images {
				var created *time.Time
				if t, err := time.Parse(time.RFC3339, p(im.CreationDate)); err == nil {
					created = &t
				}
				age := ageDaysOf(created)
				if age < older {
					continue
				}
				label := p(im.Name)
				if d := p(im.Description); d != "" {
					label += " - " + d
				}
				id := p(im.ImageId)
				if !scan.Contains(id, query) && !scan.Contains(label, query) {
					continue
				}
				var snaps []string
				var size int32
				for _, bd := range im.BlockDeviceMappings {
					if bd.Ebs != nil {
						snaps = append(snaps, p(bd.Ebs.SnapshotId))
						size += aws.ToInt32(bd.Ebs.VolumeSize)
					}
				}
				cells := []string{"", region, "ami", id, label, fmt.Sprint(size), string(im.State), fmtTime(created), ageStr(age), "-"}
				detail := fmt.Sprintf("AMI: %s\nName: %s\nDescription: %s\nRegion: %s\nState: %s\nPublic: %t\nArchitecture: %s\nCreated: %s (%s days ago)\nSnapshots: %s\nTotal EBS size: %d GB",
					id, p(im.Name), p(im.Description), region, im.State, aws.ToBool(im.Public), im.Architecture, fmtTime(created), ageStr(age), strings.Join(snaps, ", "), size)
				rows = append(rows, module.Row{Cells: cells, Detail: detail})
			}
		}

		if wantSnaps {
			sin := &ec2.DescribeSnapshotsInput{OwnerIds: []string{"self"}}
			for {
				out, err := api.DescribeSnapshots(ctx, sin)
				if err != nil {
					if denied(err) && kind == "all" && len(rows) > 0 {
						rows = append(rows, module.Row{Cells: []string{"", region, "snapshot", "n/a", "access denied (ec2:DescribeSnapshots)", "", "", "", "", ""},
							Detail: "ec2:DescribeSnapshots was denied in this account/region; snapshots are not listed."})
						return rows, nil
					}
					return nil, err
				}
				for _, s := range out.Snapshots {
					age := ageDaysOf(s.StartTime)
					if age < older {
						continue
					}
					id := p(s.SnapshotId)
					label := p(s.Description)
					if n := tagName(s.Tags); n != "" {
						label = n + " - " + label
					}
					if !scan.Contains(id, query) && !scan.Contains(label, query) {
						continue
					}
					amis := append([]string(nil), refs[id]...)
					sort.Strings(amis)
					ref := "no"
					switch {
					case !imagesOK:
						ref = "n/a"
					case len(amis) > 0:
						ref = "yes: " + strings.Join(amis, ",")
					}
					if unused && ref != "no" {
						continue
					}
					cells := []string{"", region, "snapshot", id, label, fmt.Sprint(aws.ToInt32(s.VolumeSize)), string(s.State), fmtTime(s.StartTime), ageStr(age), ref}
					detail := fmt.Sprintf("Snapshot: %s\nDescription: %s\nRegion: %s\nSource volume: %s\nSize: %d GB\nState: %s\nEncrypted: %t\nStorage tier: %s\nCreated: %s (%s days ago)\nReferenced by AMI: %s",
						id, p(s.Description), region, p(s.VolumeId), aws.ToInt32(s.VolumeSize), s.State, aws.ToBool(s.Encrypted), s.StorageTier, fmtTime(s.StartTime), ageStr(age), ref)
					rows = append(rows, module.Row{Cells: cells, Detail: detail})
				}
				if out.NextToken == nil || *out.NextToken == "" {
					break
				}
				sin.NextToken = out.NextToken
			}
		}
		return rows, nil
	})
}

func ageStr(a int) string {
	if a < 0 {
		return ""
	}
	return fmt.Sprint(a)
}

func tagName(tags []ec2types.Tag) string {
	for _, t := range tags {
		if p(t.Key) == "Name" {
			return p(t.Value)
		}
	}
	return ""
}
