package securityfind

import (
	"context"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

const s3Concurrency = 8

// s3API lists only bucket metadata/configuration calls; no object reads.
type s3API interface {
	ListBuckets(ctx context.Context, in *s3.ListBucketsInput, optFns ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetPublicAccessBlock(ctx context.Context, in *s3.GetPublicAccessBlockInput, optFns ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
	GetBucketPolicyStatus(ctx context.Context, in *s3.GetBucketPolicyStatusInput, optFns ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error)
	GetBucketEncryption(ctx context.Context, in *s3.GetBucketEncryptionInput, optFns ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
	GetBucketVersioning(ctx context.Context, in *s3.GetBucketVersioningInput, optFns ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetBucketLogging(ctx context.Context, in *s3.GetBucketLoggingInput, optFns ...func(*s3.Options)) (*s3.GetBucketLoggingOutput, error)
}

type s3Posture struct {
	newClient func(aws.Config) s3API
}

func init() {
	module.Register(&s3Posture{newClient: func(c aws.Config) s3API { return s3.NewFromConfig(c) }})
}

func (m *s3Posture) ID() string       { return "s3-posture" }
func (m *s3Posture) Category() string { return catStorage }
func (m *s3Posture) Name() string     { return "S3 bucket posture (public access, encryption, versioning)" }
func (m *s3Posture) Description() string {
	return "Per bucket in every account: public access block, public bucket policy, default encryption, versioning and access logging, with RISK reasons. Reads only bucket configuration, never objects."
}
func (m *s3Posture) Columns() []string {
	return []string{"Account", "Bucket", "Region", "PublicAccessBlock", "PolicyPublic", "Encryption", "Versioning", "Logging", "Created", "Risk"}
}
func (m *s3Posture) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Bucket contains", Help: "substring of the bucket name (optional)"},
		{Key: "risky", Label: "Only risky", Default: "false", Help: "true = only buckets without a full public-access-block, with a public policy, or without encryption"},
	}
}

func (m *s3Posture) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	risky, err := parseBool(params, "risky", false)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns()), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.scanAccount(ctx, cfg, a, q, risky)
		})
}

// regionClients hands out one S3 client per bucket region.
type regionClients struct {
	mu  sync.Mutex
	cfg aws.Config
	mk  func(aws.Config) s3API
	m   map[string]s3API
}

func (r *regionClients) get(region string) s3API {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.m[region]; ok {
		return c
	}
	c := r.mk(awsx.WithRegion(r.cfg, region))
	r.m[region] = c
	return c
}

func (m *s3Posture) scanAccount(ctx context.Context, cfg aws.Config, a awsx.Account, q string, risky bool) ([]module.Row, error) {
	clients := &regionClients{cfg: cfg, mk: m.newClient, m: map[string]s3API{}}
	var buckets []s3types.Bucket
	lister := clients.get(cfg.Region)
	in := &s3.ListBucketsInput{}
	for {
		out, err := lister.ListBuckets(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, b := range out.Buckets {
			if scan.Contains(aws.ToString(b.Name), q) {
				buckets = append(buckets, b)
			}
		}
		if out.ContinuationToken == nil || *out.ContinuationToken == "" {
			break
		}
		in.ContinuationToken = out.ContinuationToken
	}

	results := make([]module.Row, len(buckets))
	isRisky := make([]bool, len(buckets))
	sem := make(chan struct{}, s3Concurrency)
	var wg sync.WaitGroup
	for i, b := range buckets {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, b s3types.Bucket) {
			defer wg.Done()
			defer func() { <-sem }()
			region := aws.ToString(b.BucketRegion)
			if region == "" {
				region = cfg.Region
			}
			results[i], isRisky[i] = m.bucketRow(ctx, clients.get(region), a, b, region)
		}(i, b)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rows []module.Row
	for i, r := range results {
		if risky && !isRisky[i] {
			continue
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func (m *s3Posture) bucketRow(ctx context.Context, c s3API, a awsx.Account, b s3types.Bucket, region string) (module.Row, bool) {
	name := aws.ToString(b.Name)
	var risks []string

	pab := "n/a"
	if o, err := c.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: b.Name}); err == nil {
		cf := o.PublicAccessBlockConfiguration
		if cf != nil && aws.ToBool(cf.BlockPublicAcls) && aws.ToBool(cf.IgnorePublicAcls) &&
			aws.ToBool(cf.BlockPublicPolicy) && aws.ToBool(cf.RestrictPublicBuckets) {
			pab = "full"
		} else {
			pab = "partial"
		}
	} else if scan.Code(err) == "NoSuchPublicAccessBlockConfiguration" {
		pab = "none"
	}
	if pab == "none" || pab == "partial" {
		risks = append(risks, "public-access-block "+pab)
	}

	pol := "n/a"
	if o, err := c.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: b.Name}); err == nil {
		pol = "no"
		if o.PolicyStatus != nil && aws.ToBool(o.PolicyStatus.IsPublic) {
			pol = "PUBLIC"
			risks = append(risks, "public bucket policy")
		}
	} else if scan.Code(err) == "NoSuchBucketPolicy" {
		pol = "no policy"
	}

	enc := "n/a"
	if o, err := c.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: b.Name}); err == nil {
		enc = "unknown"
		if o.ServerSideEncryptionConfiguration != nil {
			for _, r := range o.ServerSideEncryptionConfiguration.Rules {
				if r.ApplyServerSideEncryptionByDefault != nil {
					enc = string(r.ApplyServerSideEncryptionByDefault.SSEAlgorithm)
					break
				}
			}
		}
	} else if scan.Code(err) == "ServerSideEncryptionConfigurationNotFoundError" {
		enc = "none"
		risks = append(risks, "no default encryption")
	}

	ver := "n/a"
	if o, err := c.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: b.Name}); err == nil {
		ver = string(o.Status)
		if ver == "" {
			ver = "off"
		}
	}

	logging := "n/a"
	if o, err := c.GetBucketLogging(ctx, &s3.GetBucketLoggingInput{Bucket: b.Name}); err == nil {
		logging = onOff(o.LoggingEnabled != nil)
	}

	risk := strings.Join(risks, "; ")
	if risk != "" {
		risk = "RISK: " + risk
	}
	return module.Row{
		Account: a,
		Cells:   []string{scan.Label(a), name, region, pab, pol, enc, ver, logging, fmtTime(b.CreationDate), risk},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Bucket: "+name,
			"Region: "+region,
			"Public access block: "+pab,
			"Bucket policy public: "+pol,
			"Default encryption: "+enc,
			"Versioning: "+ver,
			"Access logging: "+logging,
			"Created: "+fmtTime(b.CreationDate),
			"Risk: "+risk,
		),
	}, len(risks) > 0
}
