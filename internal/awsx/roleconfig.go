package awsx

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// DefaultRoleName is the role assumed in member accounts by default.
const DefaultRoleName = "OrganizationAccountAccessRole"

// RoleConfigFactory builds per-account configs by assuming a role in the
// account, or by loading Account.Profile when the account has one. Results
// are cached per account; it is safe for concurrent use.
type RoleConfigFactory struct {
	base      aws.Config
	roleName  string
	partition string // optional override, e.g. read from the caller's own ARN
	self      string // account ID that uses base directly (no role assumption)

	// seams for tests
	loadProfile func(ctx context.Context, profile string) (aws.Config, error)
	assume      func(base aws.Config, roleARN, sessionName string) aws.Config

	mu    sync.Mutex
	cache map[string]*cfgEntry
}

// NewRoleConfigFactory returns a factory using base credentials to assume
// roleName (DefaultRoleName if empty) in each account.
func NewRoleConfigFactory(base aws.Config, roleName string) *RoleConfigFactory {
	if roleName == "" {
		roleName = DefaultRoleName
	}
	return &RoleConfigFactory{
		base:     base,
		roleName: roleName,
		loadProfile: func(ctx context.Context, profile string) (aws.Config, error) {
			return config.LoadDefaultConfig(ctx, config.WithSharedConfigProfile(profile))
		},
		assume: func(base aws.Config, roleARN, sessionName string) aws.Config {
			p := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(base), roleARN, func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = sessionName
			})
			cfg := base.Copy()
			cfg.Credentials = aws.NewCredentialsCache(p)
			return cfg
		},
		cache: map[string]*cfgEntry{},
	}
}

type cfgEntry struct {
	done chan struct{}
	cfg  aws.Config
	err  error
}

// ConfigFor returns the (cached) config for acct. Failures are not cached.
// The factory lock is never held across profile loading; concurrent callers
// for the same key share one load.
func (f *RoleConfigFactory) ConfigFor(ctx context.Context, acct Account) (aws.Config, error) {
	if f.self != "" && acct.ID == f.self && acct.Profile == "" {
		return f.base, nil
	}
	var key string
	switch {
	case acct.Profile != "":
		key = "profile:" + acct.Profile + "|" + f.roleName
	case acct.ID != "":
		key = "acct:" + acct.ID + "|" + f.roleName
	default:
		return aws.Config{}, errors.New("account has neither profile nor ID")
	}

	f.mu.Lock()
	e, ok := f.cache[key]
	if !ok {
		e = &cfgEntry{done: make(chan struct{})}
		f.cache[key] = e
	}
	f.mu.Unlock()

	if !ok {
		e.cfg, e.err = f.build(ctx, acct)
		if e.err != nil {
			f.mu.Lock()
			delete(f.cache, key)
			f.mu.Unlock()
		}
		close(e.done)
		return e.cfg, e.err
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		return aws.Config{}, ctx.Err()
	}
	return e.cfg, e.err
}

func (f *RoleConfigFactory) build(ctx context.Context, acct Account) (cfg aws.Config, err error) {
	if acct.Profile != "" {
		c, err := f.loadProfile(ctx, acct.Profile)
		if err != nil {
			return aws.Config{}, fmt.Errorf("load profile %q: %w", acct.Profile, err)
		}
		if c.Region == "" {
			c.Region = f.base.Region
		}
		return c, nil
	}
	arn := f.roleARN(acct.ID)
	return f.assume(f.base, arn, "asearch-"+acct.ID), nil
}

var _ ConfigFactory = (*RoleConfigFactory)(nil)

// RoleName returns the role this factory assumes in member accounts.
func (f *RoleConfigFactory) RoleName() string { return f.roleName }

// Partition returns the AWS partition (aws, aws-us-gov, aws-cn, ...) implied
// by the base config's region; role ARNs are built in this partition.
func (f *RoleConfigFactory) Partition() string {
	if f.partition != "" {
		return f.partition
	}
	return PartitionForRegion(f.base.Region)
}

// WithPartition overrides the partition used to build role ARNs. Call it
// before the factory is shared (the caller's own ARN is the authoritative source).
func (f *RoleConfigFactory) WithPartition(p string) *RoleConfigFactory {
	f.partition = p
	return f
}

// WithSelf marks accountID as the caller's own account: ConfigFor returns the
// base config for it without assuming a role (the management account has no
// OrganizationAccountAccessRole). Call before the factory is shared.
func (f *RoleConfigFactory) WithSelf(accountID string) *RoleConfigFactory {
	f.self = accountID
	return f
}

func (f *RoleConfigFactory) roleARN(accountID string) string {
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", f.Partition(), accountID, f.roleName)
}
