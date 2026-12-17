package awsx

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// WithRegion returns a copy of cfg pointed at region.
func WithRegion(cfg aws.Config, region string) aws.Config {
	cfg.Region = region
	return cfg
}

// ResolveRegions returns env.Regions if set; otherwise every region enabled
// for the account (ec2:DescribeRegions via env.Base, cached for regionsTTL).
// If the call fails it returns a static list for the base region's partition
// together with an error wrapping ErrRegionsFallback.
func ResolveRegions(ctx context.Context, env Env) ([]string, error) {
	if len(env.Regions) > 0 {
		return env.Regions, nil
	}
	br := baseRegion(env.Base)
	return defaultRegionCache.resolve(ctx, br, func(ctx context.Context) ([]string, error) {
		return describeRegions(ctx, ec2.NewFromConfig(WithRegion(env.Base, br)))
	})
}

// ErrRegionsFallback is wrapped by the error ResolveRegions returns when it
// could not look up the enabled regions and is handing back a built-in
// partition-appropriate fallback list instead. Callers MUST NOT hide this:
// continue with the returned list but surface a visible warning, because the
// search may skip regions.
var ErrRegionsFallback = errors.New("could not list enabled regions; using fallback list")
