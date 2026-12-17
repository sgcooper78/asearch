package awsx

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// aliasAPI is the slice of IAM used to look up the account alias.
type aliasAPI interface {
	ListAccountAliases(ctx context.Context, in *iam.ListAccountAliasesInput, opts ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error)
}

type selfSource struct {
	id    Identity
	alias aliasAPI
}

// NewSelfSource returns a Source with exactly one account: the caller's own.
// Its name is the IAM account alias when readable (denial is tolerated),
// otherwise "this account".
func NewSelfSource(base aws.Config, id Identity) Source {
	return &selfSource{id: id, alias: iam.NewFromConfig(base)}
}

func (s *selfSource) Accounts(ctx context.Context) ([]Account, error) {
	name := "this account"
	if s.alias != nil {
		actx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if out, err := s.alias.ListAccountAliases(actx, &iam.ListAccountAliasesInput{}); err == nil && len(out.AccountAliases) > 0 {
			name = out.AccountAliases[0]
		}
	}
	return []Account{{ID: s.id.Account, Name: name}}, nil
}

// SelfConfigFactory returns the base config for the caller's own account and
// an error for any other account.
type SelfConfigFactory struct {
	base      aws.Config
	accountID string
}

// NewSelfConfigFactory builds a SelfConfigFactory for the identity's account.
func NewSelfConfigFactory(base aws.Config, id Identity) *SelfConfigFactory {
	return &SelfConfigFactory{base: base, accountID: id.Account}
}

// ConfigFor implements ConfigFactory.
func (f *SelfConfigFactory) ConfigFor(_ context.Context, acct Account) (aws.Config, error) {
	if acct.ID != f.accountID {
		return aws.Config{}, fmt.Errorf("account %s is not the signed-in account (%s); single-account mode cannot reach it", acct.ID, f.accountID)
	}
	return f.base, nil
}

var (
	_ Source        = (*selfSource)(nil)
	_ ConfigFactory = (*SelfConfigFactory)(nil)
)
