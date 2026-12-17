package finders

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

type s3API interface {
	ListBuckets(ctx context.Context, in *s3.ListBucketsInput, optFns ...func(*s3.Options)) (*s3.ListBucketsOutput, error)
	GetBucketLocation(ctx context.Context, in *s3.GetBucketLocationInput, optFns ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
}

type s3Finder struct {
	newS3 func(aws.Config) s3API
}

func newS3() *s3Finder {
	return &s3Finder{newS3: func(c aws.Config) s3API { return s3.NewFromConfig(c) }}
}

func (f *s3Finder) ID() string       { return "s3-bucket" }
func (f *s3Finder) Category() string { return category }
func (f *s3Finder) Name() string     { return "S3 bucket finder" }
func (f *s3Finder) Description() string {
	return "Find S3 buckets by name substring across all selected accounts (s3:ListBuckets, s3:GetBucketLocation)."
}
func (f *s3Finder) Columns() []string { return []string{"Account", "Bucket", "Region", "Created"} }
func (f *s3Finder) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Bucket name", Help: "case-insensitive substring", Required: true}}
}

type s3Hit struct {
	name, region, created, partition string
	regionErr                        error
}

func (f *s3Finder) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.ToLower(strings.TrimSpace(params["query"]))
	if q == "" {
		return nil, errors.New("query is required")
	}
	res := fanout.Run(ctx, env.Accounts, env.Concurrency, func(ctx context.Context, a awsx.Account) ([]s3Hit, error) {
		cfg, err := configFor(ctx, env, a)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		c := f.newS3(cfg)
		var hits []s3Hit
		var token *string
		for {
			out, err := c.ListBuckets(ctx, &s3.ListBucketsInput{ContinuationToken: token, MaxBuckets: aws.Int32(1000)})
			if err != nil {
				return hits, fmt.Errorf("s3:ListBuckets: %w", err)
			}
			for _, b := range out.Buckets {
				name := aws.ToString(b.Name)
				if !contains(name, q) {
					continue
				}
				h := s3Hit{name: name, created: fmtTime(b.CreationDate), partition: awsx.PartitionForRegion(cfg.Region)}
				if r := aws.ToString(b.BucketRegion); r != "" {
					h.region = r // ListBuckets already told us; no per-bucket call
				} else {
					loc, err := c.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: b.Name})
					if err != nil {
						if r := redirectRegion(err); r != "" {
							h.region = r
						} else {
							h.regionErr = err
						}
					} else {
						h.region = bucketRegion(string(loc.LocationConstraint))
					}
				}
				hits = append(hits, h)
			}
			if out.ContinuationToken == nil || *out.ContinuationToken == "" {
				return hits, nil
			}
			token = out.ContinuationToken
		}
	})
	return stream(ctx, 4, summary{accounts: len(env.Accounts)}, nil, res, func(r fanout.Result[s3Hit]) Row {
		h := r.Value
		region := h.region
		part := h.partition
		if part == "" {
			part = "aws"
		}
		detail := fmt.Sprintf("Account: %s (%s)\nBucket: arn:%s:s3:::%s\nCreated: %s", label(r.Account), r.Account.ID, part, h.name, h.created)
		if h.regionErr != nil {
			region = "?"
			detail += fmt.Sprintf("\nRegion lookup failed: %v", h.regionErr)
		} else {
			detail += "\nRegion: " + region
		}
		return Row{Account: r.Account, Cells: []string{label(r.Account), h.name, region, h.created}, Detail: detail}
	}), nil
}

// bucketRegion maps a GetBucketLocation constraint to a region name.
func bucketRegion(c string) string {
	switch c {
	case "":
		return "us-east-1"
	case "EU":
		return "eu-west-1"
	}
	return c
}

// redirectRegion extracts the bucket's region from a 301/PermanentRedirect
// style error (x-amz-bucket-region response header), or "" if absent.
func redirectRegion(err error) string {
	var re *awshttp.ResponseError
	if errors.As(err, &re) && re.Response != nil && re.Response.Response != nil {
		return re.Response.Header.Get("X-Amz-Bucket-Region")
	}
	return ""
}
