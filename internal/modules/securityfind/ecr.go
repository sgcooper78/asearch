package securityfind

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type ecrAPI interface {
	DescribeRepositories(ctx context.Context, in *ecr.DescribeRepositoriesInput, optFns ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error)
	GetLifecyclePolicy(ctx context.Context, in *ecr.GetLifecyclePolicyInput, optFns ...func(*ecr.Options)) (*ecr.GetLifecyclePolicyOutput, error)
}

type ecrRepos struct {
	newClient func(aws.Config) ecrAPI
}

func init() {
	module.Register(&ecrRepos{newClient: func(c aws.Config) ecrAPI { return ecr.NewFromConfig(c) }})
}

func (m *ecrRepos) ID() string       { return "ecr-repos" }
func (m *ecrRepos) Category() string { return catStorage }
func (m *ecrRepos) Name() string     { return "ECR repositories" }
func (m *ecrRepos) Description() string {
	return "List ECR repositories in every account and region with scan-on-push, tag mutability, lifecycle policy presence and encryption."
}
func (m *ecrRepos) Columns() []string {
	return []string{"Account", "Region", "Repository", "URI", "ScanOnPush", "Mutability", "Lifecycle", "Encryption", "Created"}
}
func (m *ecrRepos) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Repository contains", Help: "substring of repository name or URI (optional)"}}
}

func (m *ecrRepos) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q)
		})
}

func (m *ecrRepos) scanTarget(ctx context.Context, c ecrAPI, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &ecr.DescribeRepositoriesInput{}
	for {
		out, err := c.DescribeRepositories(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, r := range out.Repositories {
			name, uri := aws.ToString(r.RepositoryName), aws.ToString(r.RepositoryUri)
			if !scan.Contains(name, q) && !scan.Contains(uri, q) {
				continue
			}
			rows = append(rows, m.row(ctx, c, a, region, r))
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}

func (m *ecrRepos) row(ctx context.Context, c ecrAPI, a awsx.Account, region string, r ecrtypes.Repository) module.Row {
	name := aws.ToString(r.RepositoryName)
	lifecycle := "yes"
	if _, err := c.GetLifecyclePolicy(ctx, &ecr.GetLifecyclePolicyInput{RepositoryName: r.RepositoryName, RegistryId: r.RegistryId}); err != nil {
		switch {
		case scan.Code(err) == "LifecyclePolicyNotFoundException" || scan.Code(err) == "RepositoryNotFoundException":
			lifecycle = "none"
		default:
			lifecycle = "n/a"
		}
	}
	scanOnPush := "n/a"
	if r.ImageScanningConfiguration != nil {
		scanOnPush = onOff(r.ImageScanningConfiguration.ScanOnPush)
	}
	enc, kmsKey := "n/a", ""
	if r.EncryptionConfiguration != nil {
		enc = string(r.EncryptionConfiguration.EncryptionType)
		kmsKey = aws.ToString(r.EncryptionConfiguration.KmsKey)
	}
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, name, aws.ToString(r.RepositoryUri), scanOnPush,
			string(r.ImageTagMutability), lifecycle, enc, fmtTime(r.CreatedAt)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Repository: "+name,
			"ARN: "+aws.ToString(r.RepositoryArn),
			"URI: "+aws.ToString(r.RepositoryUri),
			"Scan on push: "+scanOnPush,
			"Tag mutability: "+string(r.ImageTagMutability),
			"Lifecycle policy: "+lifecycle,
			"Encryption: "+enc+"   KMS key: "+kmsKey,
		),
	}
}
