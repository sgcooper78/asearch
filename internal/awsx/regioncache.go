package awsx

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

const regionsTTL = time.Hour

// fallbackRegions is the commercial-partition list used when DescribeRegions fails.
var fallbackRegions = []string{
	"us-east-1", "us-east-2", "us-west-1", "us-west-2",
	"eu-west-1", "eu-west-2", "eu-central-1",
	"ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
}

// fallbackRegionsFor returns the static fallback list for the partition of region.
func fallbackRegionsFor(region string) []string {
	switch PartitionForRegion(region) {
	case "aws-us-gov":
		return []string{"us-gov-east-1", "us-gov-west-1"}
	case "aws-cn":
		return []string{"cn-north-1", "cn-northwest-1"}
	}
	return append([]string(nil), fallbackRegions...)
}

// regionDescriber is the slice of the EC2 client used here.
type regionDescriber interface {
	DescribeRegions(ctx context.Context, in *ec2.DescribeRegionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
}

func describeRegions(ctx context.Context, c regionDescriber) ([]string, error) {
	out, err := c.DescribeRegions(ctx, &ec2.DescribeRegionsInput{AllRegions: aws.Bool(false)})
	if err != nil {
		return nil, err
	}
	var rs []string
	for _, r := range out.Regions {
		if r.RegionName != nil {
			rs = append(rs, *r.RegionName)
		}
	}
	sort.Strings(rs)
	return rs, nil
}

func baseRegion(cfg aws.Config) string {
	return DefaultRegionFor(cfg.Region)
}

type regionEntry struct {
	regions []string
	expires time.Time
}

type regionFlight struct {
	done chan struct{}
	rs   []string
	err  error
}

type regionCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	now      func() time.Time
	entries  map[string]regionEntry
	inflight map[string]*regionFlight
	gen      int
}

var defaultRegionCache = &regionCache{ttl: regionsTTL, now: time.Now}

// ResetRegionCache drops every cached region list. Call it whenever a new
// session (different profile/identity/partition) is built.
func ResetRegionCache() { defaultRegionCache.reset() }

func (c *regionCache) reset() {
	c.mu.Lock()
	c.entries = nil
	c.gen++
	c.mu.Unlock()
}

// resolve returns cached regions for key or calls fetch (without holding the
// lock; concurrent callers for the same key share one fetch). On failure or
// an empty result it returns the partition-appropriate fallback list,
// uncached, with an error wrapping ErrRegionsFallback and the cause.
func (c *regionCache) resolve(ctx context.Context, key string, fetch func(context.Context) ([]string, error)) ([]string, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && c.now().Before(e.expires) {
		c.mu.Unlock()
		return append([]string(nil), e.regions...), nil
	}
	fl, ok := c.inflight[key]
	if !ok {
		fl = &regionFlight{done: make(chan struct{})}
		if c.inflight == nil {
			c.inflight = map[string]*regionFlight{}
		}
		c.inflight[key] = fl
		gen := c.gen
		go func() {
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			rs, err := fetch(fctx)
			if err == nil && len(rs) == 0 {
				err = errors.New("DescribeRegions returned no regions")
			}
			c.mu.Lock()
			fl.rs, fl.err = rs, err
			delete(c.inflight, key)
			if err == nil && gen == c.gen {
				if c.entries == nil {
					c.entries = map[string]regionEntry{}
				}
				c.entries[key] = regionEntry{regions: rs, expires: c.now().Add(c.ttl)}
			}
			c.mu.Unlock()
			close(fl.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-fl.done:
	case <-ctx.Done():
		return fallbackRegionsFor(key), fmt.Errorf("%w: %v", ErrRegionsFallback, ctx.Err())
	}
	if fl.err != nil {
		return fallbackRegionsFor(key), fmt.Errorf("%w: %w", ErrRegionsFallback, fl.err)
	}
	return append([]string(nil), fl.rs...), nil
}
