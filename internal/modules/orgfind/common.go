// Package orgfind holds read-only AWS Organizations / IAM Identity Center
// search modules. They are meant for the organization's management account (or
// a delegated administrator) and call the SDK once with env.Base instead of
// fanning out across member accounts. Everything here only lists/describes.
package orgfind

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

const category = "Organization"

const needsMgmtMsg = "this needs the AWS Organizations management (or delegated admin) account; you are in single-account mode"

var errNeedsMgmt = errors.New(needsMgmtMsg)

// isNotOrg reports errors that mean "not in an organization / no access to it".
func isNotOrg(err error) bool {
	switch scan.Code(err) {
	case "AWSOrganizationsNotInUseException", "AccessDenied", "AccessDeniedException",
		"UnauthorizedOperation", "UnauthorizedAccess":
		return true
	}
	return false
}

// wrapOrgErr turns not-in-org / denied errors into the standard explanation.
func wrapOrgErr(err error) error {
	if err == nil {
		return nil
	}
	if isNotOrg(err) {
		return fmt.Errorf("%w (%s)", errNeedsMgmt, scan.Code(err))
	}
	return err
}

// stream runs fn once and emits its rows, an error row if it fails, and a
// final Summary row. The channel is closed when done.
func stream(ctx context.Context, cols int, fn func(ctx context.Context) ([]module.Row, error)) <-chan module.Row {
	out := make(chan module.Row, 32)
	go func() {
		defer close(out)
		send := func(r module.Row) bool {
			if len(r.Cells) < cols {
				c := make([]string, cols)
				copy(c, r.Cells)
				r.Cells = c
			}
			select {
			case out <- r:
				return true
			case <-ctx.Done():
				return false
			}
		}
		rows, err := fn(ctx)
		n := 0
		for _, r := range rows {
			if r.Err == nil && !r.Summary {
				n++
			}
			if !send(r) {
				return
			}
		}
		txt := fmt.Sprintf("%d matches", n)
		if err != nil {
			reason, fix := scan.Diagnose(err)
			detail := fmt.Sprintf("Error: %v", err)
			if errors.Is(err, errNeedsMgmt) {
				detail += "\nFix: run this from the management account (or a delegated administrator) profile."
			} else {
				detail += fmt.Sprintf("\nWhat it means: %s\nFix: %s", reason, fix)
			}
			if !send(module.Row{Cells: []string{"ERROR", err.Error()}, Err: err, Detail: detail}) {
				return
			}
			txt = "failed: " + err.Error()
		}
		if ctx.Err() != nil {
			txt += " (CANCELLED - results incomplete)"
		}
		send(module.Row{Cells: []string{"SUMMARY", txt}, Detail: txt, Summary: true})
	}()
	return out
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func lines(l ...string) string { return strings.Join(l, "\n") }

func optBool(params map[string]string, key string) (bool, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false, got %q", key, v)
	}
	return b, nil
}

// oneOf validates an optional enum param (case-insensitive); returns upper-case value.
func oneOf(params map[string]string, key string, allowed ...string) (string, error) {
	v := strings.ToUpper(strings.TrimSpace(params[key]))
	if v == "" {
		return "", nil
	}
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s must be one of %s, got %q", key, strings.Join(allowed, "|"), params[key])
}

// forEach runs fn for every index with at most n concurrent calls.
func forEach(ctx context.Context, n, count int, fn func(i int)) {
	if n < 1 {
		n = 1
	}
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// orgAPI is the read-only slice of the Organizations client used here.
type orgAPI interface {
	DescribeOrganization(ctx context.Context, in *organizations.DescribeOrganizationInput, opts ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListAccounts(ctx context.Context, in *organizations.ListAccountsInput, opts ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error)
	ListRoots(ctx context.Context, in *organizations.ListRootsInput, opts ...func(*organizations.Options)) (*organizations.ListRootsOutput, error)
	ListOrganizationalUnitsForParent(ctx context.Context, in *organizations.ListOrganizationalUnitsForParentInput, opts ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error)
	ListAccountsForParent(ctx context.Context, in *organizations.ListAccountsForParentInput, opts ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error)
	ListPolicies(ctx context.Context, in *organizations.ListPoliciesInput, opts ...func(*organizations.Options)) (*organizations.ListPoliciesOutput, error)
	DescribePolicy(ctx context.Context, in *organizations.DescribePolicyInput, opts ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
	ListTargetsForPolicy(ctx context.Context, in *organizations.ListTargetsForPolicyInput, opts ...func(*organizations.Options)) (*organizations.ListTargetsForPolicyOutput, error)
	ListDelegatedAdministrators(ctx context.Context, in *organizations.ListDelegatedAdministratorsInput, opts ...func(*organizations.Options)) (*organizations.ListDelegatedAdministratorsOutput, error)
	ListDelegatedServicesForAccount(ctx context.Context, in *organizations.ListDelegatedServicesForAccountInput, opts ...func(*organizations.Options)) (*organizations.ListDelegatedServicesForAccountOutput, error)
	ListAWSServiceAccessForOrganization(ctx context.Context, in *organizations.ListAWSServiceAccessForOrganizationInput, opts ...func(*organizations.Options)) (*organizations.ListAWSServiceAccessForOrganizationOutput, error)
}

type orgFactory func(env awsx.Env) orgAPI

func defaultOrg(env awsx.Env) orgAPI { return organizations.NewFromConfig(env.Base) }
