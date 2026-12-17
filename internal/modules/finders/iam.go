package finders

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

type iamAPI interface {
	ListUsers(ctx context.Context, in *iam.ListUsersInput, optFns ...func(*iam.Options)) (*iam.ListUsersOutput, error)
	ListRoles(ctx context.Context, in *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
	GetRole(ctx context.Context, in *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
}

type iamFinder struct {
	newIAM func(aws.Config) iamAPI
}

func newIAM() *iamFinder {
	return &iamFinder{newIAM: func(c aws.Config) iamAPI { return iam.NewFromConfig(c) }}
}

func (f *iamFinder) ID() string       { return "iam-principal" }
func (f *iamFinder) Category() string { return category }
func (f *iamFinder) Name() string     { return "IAM user/role finder" }
func (f *iamFinder) Description() string {
	return "Find IAM users and roles by name substring across all selected accounts (iam:ListUsers, iam:ListRoles)."
}
func (f *iamFinder) Columns() []string {
	return []string{"Account", "Kind", "Name", "ARN", "Created", "LastUsed"} // users: console password last used; roles: n/a unless detail=true
}
func (f *iamFinder) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "User or role name", Help: "case-insensitive substring", Required: true},
		{Key: "detail", Label: "Role last-used (detail)", Help: "true = call iam:GetRole for each matching role to get LastUsed (ListRoles does not return it); default false", Default: "false"},
	}
}

type iamHit struct{ kind, name, arn, created, lastUsed string }

func (f *iamFinder) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.ToLower(strings.TrimSpace(params["query"]))
	if q == "" {
		return nil, errors.New("query is required")
	}
	detail := strings.EqualFold(strings.TrimSpace(params["detail"]), "true")
	res := fanout.Run(ctx, env.Accounts, env.Concurrency, func(ctx context.Context, a awsx.Account) ([]iamHit, error) {
		cfg, err := configFor(ctx, env, a)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		c := f.newIAM(cfg)
		var hits []iamHit
		var errs []error
		var marker *string
		for {
			out, err := c.ListUsers(ctx, &iam.ListUsersInput{Marker: marker})
			if err != nil {
				errs = append(errs, fmt.Errorf("iam:ListUsers: %w", err))
				break
			}
			for _, u := range out.Users {
				if contains(aws.ToString(u.UserName), q) {
					pw := "console: never"
					if u.PasswordLastUsed != nil && !u.PasswordLastUsed.IsZero() {
						pw = "console: " + fmtTime(u.PasswordLastUsed)
					}
					hits = append(hits, iamHit{"user", aws.ToString(u.UserName), aws.ToString(u.Arn), fmtTime(u.CreateDate), pw})
				}
			}
			if !out.IsTruncated || out.Marker == nil {
				break
			}
			marker = out.Marker
		}
		marker = nil
		for {
			out, err := c.ListRoles(ctx, &iam.ListRolesInput{Marker: marker})
			if err != nil {
				errs = append(errs, fmt.Errorf("iam:ListRoles: %w", err))
				break
			}
			for _, r := range out.Roles {
				if contains(aws.ToString(r.RoleName), q) {
					// ListRoles never returns RoleLastUsed; only GetRole does.
					hits = append(hits, iamHit{"role", aws.ToString(r.RoleName), aws.ToString(r.Arn), fmtTime(r.CreateDate), "n/a"})
				}
			}
			if !out.IsTruncated || out.Marker == nil {
				break
			}
			marker = out.Marker
		}
		if detail {
			errs = append(errs, roleLastUsed(ctx, c, hits)...)
		}
		return hits, errors.Join(errs...)
	})
	return stream(ctx, 6, summary{accounts: len(env.Accounts)}, nil, res, func(r fanout.Result[iamHit]) Row {
		h := r.Value
		lu := h.lastUsed
		detail := fmt.Sprintf("Account: %s (%s)\nKind: %s\nName: %s\nARN: %s\nCreated: %s\nLast used: %s", label(r.Account), r.Account.ID, h.kind, h.name, h.arn, h.created, lu)
		return Row{Account: r.Account, Cells: []string{label(r.Account), h.kind, h.name, h.arn, h.created, lu}, Detail: detail}
	}), nil
}

// roleLastUsed fills lastUsed for matching roles via iam:GetRole with bounded
// concurrency (4). Only matches are looked up.
func roleLastUsed(ctx context.Context, c iamAPI, hits []iamHit) []error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		sem  = make(chan struct{}, 4)
	)
	for i := range hits {
		if hits[i].kind != "role" {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(h *iamHit) {
			defer wg.Done()
			defer func() { <-sem }()
			out, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(h.name)})
			if err != nil {
				h.lastUsed = "?"
				mu.Lock()
				errs = append(errs, fmt.Errorf("iam:GetRole %s: %w", h.name, err))
				mu.Unlock()
				return
			}
			h.lastUsed = "never"
			if out.Role != nil && out.Role.RoleLastUsed != nil && out.Role.RoleLastUsed.LastUsedDate != nil {
				h.lastUsed = fmtTime(out.Role.RoleLastUsed.LastUsedDate)
			}
		}(&hits[i])
	}
	wg.Wait()
	return errs
}
