// Package awsx handles AWS identity: discovering accounts and building
// per-account SDK configs. It knows nothing about the TUI or modules.
package awsx

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// Account is one AWS account we can operate on.
type Account struct {
	ID      string // 12-digit account ID (may be empty if only a profile is known)
	Name    string
	Email   string
	Profile string // AWS shared-config profile to use, if the source is profiles
}

// Source discovers accounts. Implementations: Organizations (from the
// management account) and Profiles (from ~/.aws/config).
type Source interface {
	Accounts(ctx context.Context) ([]Account, error)
}

// ConfigFactory returns an aws.Config scoped to a given account
// (e.g. by assuming OrganizationAccountAccessRole, or by loading Account.Profile).
type ConfigFactory interface {
	ConfigFor(ctx context.Context, acct Account) (aws.Config, error)
}

// Env bundles what a module needs to talk to AWS.
type Env struct {
	Base        aws.Config // caller's own config (the mgmt/base identity)
	Accounts    []Account  // currently selected accounts
	Regions     []string   // regions to search; empty means "all enabled regions" (see ResolveRegions)
	Concurrency int        // max parallel (account,region) targets; 0 = default
	Configs     ConfigFactory
}
