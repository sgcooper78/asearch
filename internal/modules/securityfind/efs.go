package securityfind

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	efstypes "github.com/aws/aws-sdk-go-v2/service/efs/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type efsAPI interface {
	DescribeFileSystems(ctx context.Context, in *efs.DescribeFileSystemsInput, optFns ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error)
	DescribeBackupPolicy(ctx context.Context, in *efs.DescribeBackupPolicyInput, optFns ...func(*efs.Options)) (*efs.DescribeBackupPolicyOutput, error)
}

type efsFind struct {
	newClient func(aws.Config) efsAPI
}

func init() {
	module.Register(&efsFind{newClient: func(c aws.Config) efsAPI { return efs.NewFromConfig(c) }})
}

func (m *efsFind) ID() string       { return "efs-find" }
func (m *efsFind) Category() string { return catStorage }
func (m *efsFind) Name() string     { return "EFS file systems" }
func (m *efsFind) Description() string {
	return "List EFS file systems in every account and region with size, encryption, performance/throughput mode, backup policy and mount targets."
}
func (m *efsFind) Columns() []string {
	return []string{"Account", "Region", "FileSystemID", "Name", "SizeGB", "Encrypted", "PerfMode", "Throughput", "Backups", "MountTargets", "Created"}
}
func (m *efsFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "ID or name contains", Help: "substring of file system ID or Name (optional)"}}
}

func (m *efsFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q)
		})
}

func (m *efsFind) scanTarget(ctx context.Context, c efsAPI, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &efs.DescribeFileSystemsInput{}
	for {
		out, err := c.DescribeFileSystems(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, f := range out.FileSystems {
			if !scan.Contains(aws.ToString(f.FileSystemId), q) && !scan.Contains(aws.ToString(f.Name), q) {
				continue
			}
			rows = append(rows, m.row(ctx, c, a, region, f))
		}
		if out.NextMarker == nil {
			return rows, nil
		}
		in.Marker = out.NextMarker
	}
}

func (m *efsFind) row(ctx context.Context, c efsAPI, a awsx.Account, region string, f efstypes.FileSystemDescription) module.Row {
	id := aws.ToString(f.FileSystemId)
	backups := "n/a"
	bp, err := c.DescribeBackupPolicy(ctx, &efs.DescribeBackupPolicyInput{FileSystemId: f.FileSystemId})
	switch {
	case err == nil && bp.BackupPolicy != nil:
		backups = onOff(bp.BackupPolicy.Status == efstypes.StatusEnabled || bp.BackupPolicy.Status == efstypes.StatusEnabling)
	case err != nil && scan.Code(err) == "PolicyNotFound":
		backups = "off"
	}
	size := ""
	if f.SizeInBytes != nil {
		size = fmt.Sprintf("%.2f", float64(f.SizeInBytes.Value)/(1<<30))
	}
	tp := string(f.ThroughputMode)
	if f.ProvisionedThroughputInMibps != nil {
		tp += fmt.Sprintf(" (%.0f MiB/s)", *f.ProvisionedThroughputInMibps)
	}
	name := aws.ToString(f.Name)
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, id, name, size, yesNo(aws.ToBool(f.Encrypted)),
			string(f.PerformanceMode), tp, backups, strconv.Itoa(int(f.NumberOfMountTargets)), fmtTime(f.CreationTime)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"File system: "+id+"   Name: "+name,
			"ARN: "+aws.ToString(f.FileSystemArn),
			"Size: "+size+" GB   State: "+string(f.LifeCycleState),
			"Encrypted: "+yesNo(aws.ToBool(f.Encrypted))+"   KMS key: "+aws.ToString(f.KmsKeyId),
			"Performance mode: "+string(f.PerformanceMode)+"   Throughput: "+tp,
			"Backups: "+backups,
			"Mount targets: "+strconv.Itoa(int(f.NumberOfMountTargets)),
		),
	}
}
