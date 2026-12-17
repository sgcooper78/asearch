package awsx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/smithy-go"
)

// ScopeKind says what the current credentials can see.
type ScopeKind string

const (
	ScopeManagement     ScopeKind = "management"      // the organization's management account
	ScopeDelegatedAdmin ScopeKind = "delegated-admin" // member account that may list the organization's accounts
	ScopeMember         ScopeKind = "member"          // in an organization but cannot list accounts
	ScopeStandalone     ScopeKind = "standalone"      // not in any organization
)

// Scope is the result of DetectScope.
type Scope struct {
	Kind                ScopeKind
	CallerAccountID     string
	ManagementAccountID string // "" when unknown / standalone
	OrgID               string // "" when unknown / standalone
	CanListAccounts     bool
	Reason              string // short human explanation for member/standalone outcomes
}

// scopeOrgAPI is the slice of the Organizations client DetectScope uses.
type scopeOrgAPI interface {
	DescribeOrganization(ctx context.Context, in *organizations.DescribeOrganizationInput, opts ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListAccounts(ctx context.Context, in *organizations.ListAccountsInput, opts ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error)
}

const scopeTimeout = 5 * time.Second

// DetectScope works out whether the credentials belong to an organization's
// management account, a delegated administrator, a plain member, or a
// standalone account. Lack of Organizations access is NOT an error (it just
// means a narrower scope); only context cancellation is returned as one.
func DetectScope(ctx context.Context, base aws.Config, id Identity) (Scope, error) {
	return detectScope(ctx, organizations.NewFromConfig(base), id)
}

func detectScope(ctx context.Context, api scopeOrgAPI, id Identity) (Scope, error) {
	sc := Scope{CallerAccountID: id.Account}
	if err := ctx.Err(); err != nil {
		return sc, err
	}
	tctx, cancel := context.WithTimeout(ctx, scopeTimeout)
	defer cancel()

	finish := func(sc Scope) (Scope, error) {
		if err := ctx.Err(); err != nil { // parent cancelled (not just our timeout)
			return sc, err
		}
		return sc, nil
	}

	out, err := api.DescribeOrganization(tctx, &organizations.DescribeOrganizationInput{})
	if err != nil {
		var nu *orgtypes.AWSOrganizationsNotInUseException
		if errors.As(err, &nu) {
			sc.Kind, sc.Reason = ScopeStandalone, "account is not part of an AWS Organization"
			return finish(sc)
		}
		sc.Kind = ScopeMember
		sc.Reason = "AWS Organizations not accessible: " + shortErr(err)
		return finish(sc)
	}
	if o := out.Organization; o != nil {
		sc.OrgID = aws.ToString(o.Id)
		sc.ManagementAccountID = aws.ToString(o.MasterAccountId)
		if sc.ManagementAccountID == "" { // fall back to the ARN's account field
			if parts := strings.Split(aws.ToString(o.MasterAccountArn), ":"); len(parts) > 4 {
				sc.ManagementAccountID = parts[4]
			}
		}
	}
	if sc.ManagementAccountID != "" && sc.ManagementAccountID == id.Account {
		sc.Kind, sc.CanListAccounts = ScopeManagement, true
		return finish(sc)
	}
	one := int32(1)
	if _, err := api.ListAccounts(tctx, &organizations.ListAccountsInput{MaxResults: &one}); err != nil {
		sc.Kind = ScopeMember
		sc.Reason = "member account without permission to list organization accounts: " + shortErr(err)
		return finish(sc)
	}
	sc.Kind, sc.CanListAccounts = ScopeDelegatedAdmin, true
	return finish(sc)
}

// shortErr returns a compact single-line reason for err.
func shortErr(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}

// String is a compact description for logs.
func (s Scope) String() string {
	return fmt.Sprintf("%s account %s", s.Kind, s.CallerAccountID)
}
