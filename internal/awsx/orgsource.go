package awsx

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
)

// OrgLister is the subset of the Organizations client OrgSource needs.
type OrgLister interface {
	ListAccounts(ctx context.Context, in *organizations.ListAccountsInput, opts ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error)
}

// OrgSource discovers ACTIVE accounts via organizations:ListAccounts.
type OrgSource struct {
	client  OrgLister
	skipped atomic.Int64
}

// Skipped reports how many non-ACTIVE accounts the most recent Accounts call
// left out (suspended, pending closure, ...).
func (s *OrgSource) Skipped() int { return int(s.skipped.Load()) }

// NewOrgSource builds an OrgSource from the management-account config.
func NewOrgSource(cfg aws.Config) *OrgSource {
	return &OrgSource{client: organizations.NewFromConfig(cfg)}
}

// NewOrgSourceWithClient builds an OrgSource from any OrgLister (tests).
func NewOrgSourceWithClient(c OrgLister) *OrgSource { return &OrgSource{client: c} }

// Accounts returns all ACTIVE accounts, following pagination.
func (s *OrgSource) Accounts(ctx context.Context) ([]Account, error) {
	var out []Account
	skipped := 0
	var token *string
	for {
		page, err := s.client.ListAccounts(ctx, &organizations.ListAccountsInput{NextToken: token})
		if err != nil {
			return nil, fmt.Errorf("organizations ListAccounts: %w", err)
		}
		for _, a := range page.Accounts {
			// Status is retired (2026-09-09) in favour of State; accept either so
			// we never drop every account if AWS stops returning Status.
			if a.State != orgtypes.AccountStateActive && a.Status != orgtypes.AccountStatusActive {
				skipped++
				continue
			}
			out = append(out, Account{
				ID:    aws.ToString(a.Id),
				Name:  aws.ToString(a.Name),
				Email: aws.ToString(a.Email),
			})
		}
		if page.NextToken == nil || *page.NextToken == "" {
			s.skipped.Store(int64(skipped))
			return out, nil
		}
		token = page.NextToken
	}
}

var _ Source = (*OrgSource)(nil)
