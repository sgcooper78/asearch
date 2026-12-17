package awsx

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ListProfiles returns the shared-config profile names (sorted) in path
// (empty = $AWS_CONFIG_FILE or ~/.aws/config).
func ListProfiles(path string) ([]string, error) {
	accts, err := NewProfileSource(path).allProfiles()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(accts))
	for i, a := range accts {
		names[i] = a.Name
	}
	return names, nil
}

// Identity is the result of sts:GetCallerIdentity.
type Identity struct {
	Account string
	ARN     string
	UserID  string
}

// callerIdentityAPI is the slice of the STS client used here.
type callerIdentityAPI interface {
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// CallerIdentity returns who cfg's credentials resolve to.
func CallerIdentity(ctx context.Context, cfg aws.Config) (Identity, error) {
	return callerIdentity(ctx, sts.NewFromConfig(cfg))
}

func callerIdentity(ctx context.Context, api callerIdentityAPI) (Identity, error) {
	out, err := api.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return Identity{}, fmt.Errorf("sts get-caller-identity: %w", err)
	}
	return Identity{Account: aws.ToString(out.Account), ARN: aws.ToString(out.Arn), UserID: aws.ToString(out.UserId)}, nil
}

// RefreshableSource is a Source whose cached accounts can be dropped.
type RefreshableSource interface {
	Source
	Refresh()
}

type cachedSource struct {
	src Source
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	accts   []Account
	valid   bool
	expires time.Time
}

// NewCachedSource wraps src, caching a successful Accounts() result for ttl.
// The returned Source also implements RefreshableSource (Refresh forces the
// next Accounts call to hit src). Errors are not cached.
func NewCachedSource(src Source, ttl time.Duration) RefreshableSource {
	return &cachedSource{src: src, ttl: ttl, now: time.Now}
}

func (c *cachedSource) Accounts(ctx context.Context) ([]Account, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && c.now().Before(c.expires) {
		return append([]Account(nil), c.accts...), nil
	}
	a, err := c.src.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	c.accts, c.valid, c.expires = a, true, c.now().Add(c.ttl)
	return append([]Account(nil), a...), nil
}

// Refresh invalidates the cache.
func (c *cachedSource) Refresh() {
	c.mu.Lock()
	c.valid = false
	c.mu.Unlock()
}
