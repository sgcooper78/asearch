package inventory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

// iamAPI is the subset of the IAM client this module needs (read-only).
type iamAPI interface {
	ListUsers(ctx context.Context, in *iam.ListUsersInput, opts ...func(*iam.Options)) (*iam.ListUsersOutput, error)
	ListMFADevices(ctx context.Context, in *iam.ListMFADevicesInput, opts ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error)
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, opts ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
}

type iamFactory func(ctx context.Context, env awsx.Env, acct awsx.Account) (iamAPI, error)

func realIAMFactory(ctx context.Context, env awsx.Env, acct awsx.Account) (iamAPI, error) {
	cfg, err := env.Configs.ConfigFor(ctx, acct)
	if err != nil {
		return nil, err
	}
	cfg.Region = awsx.DefaultRegionFor(cfg.Region) // region-less profiles must not fail IAM
	return iam.NewFromConfig(cfg), nil
}

type iamUsers struct {
	factory iamFactory
	now     func() time.Time
}

func newIAMUsers(f iamFactory) *iamUsers { return &iamUsers{factory: f, now: time.Now} }

func (*iamUsers) ID() string       { return "iam-users" }
func (*iamUsers) Category() string { return "Inventory" }
func (*iamUsers) Name() string     { return "IAM users" }
func (*iamUsers) Description() string {
	return "List IAM users per account with MFA status and access key age."
}
func (*iamUsers) Params() []module.Param { return nil }
func (*iamUsers) Columns() []string {
	return []string{"Account", "User", "MFA", "Keys", "OldestKeyAge"}
}

func (m *iamUsers) Run(ctx context.Context, env awsx.Env, _ map[string]string) (<-chan module.Row, error) {
	fn := func(ctx context.Context, a awsx.Account) ([]module.Row, error) {
		api, err := m.factory(ctx, env, a)
		if err != nil {
			return nil, err
		}
		return m.account(ctx, api, a)
	}
	return runAccounts(ctx, env.Accounts, defaultConcurrency, len(m.Columns()), fn), nil
}

func (m *iamUsers) account(ctx context.Context, api iamAPI, a awsx.Account) ([]module.Row, error) {
	var users []iamtypes.User
	var marker *string
	for {
		out, err := api.ListUsers(ctx, &iam.ListUsersInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListUsers: %w", err)
		}
		users = append(users, out.Users...)
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	label := label(a)
	var rows []module.Row
	for _, u := range users {
		name := deref(u.UserName)
		row := module.Row{Account: a}
		mfa, err := api.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: u.UserName})
		if err != nil {
			row.Err = fmt.Errorf("user %s: ListMFADevices: %w", name, err)
			row = errorRowFor(row, a, name)
			rows = append(rows, row)
			continue
		}
		keys, err := api.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: u.UserName})
		if err != nil {
			row.Err = fmt.Errorf("user %s: ListAccessKeys: %w", name, err)
			row = errorRowFor(row, a, name)
			rows = append(rows, row)
			continue
		}
		mfaStr := "no"
		if len(mfa.MFADevices) > 0 {
			mfaStr = "yes"
		}
		var oldest time.Time
		var detail strings.Builder
		fmt.Fprintf(&detail, "User:     %s\nAccount:  %s (%s)\nARN:      %s\nCreated:  %s\nMFA:      %s (%d device(s))\nKeys:     %d\n",
			name, label, a.ID, deref(u.Arn), fmtTime(u.CreateDate), mfaStr, len(mfa.MFADevices), len(keys.AccessKeyMetadata))
		for _, k := range keys.AccessKeyMetadata {
			fmt.Fprintf(&detail, "  %s  %s  created %s\n", deref(k.AccessKeyId), k.Status, fmtTime(k.CreateDate))
			if k.CreateDate != nil && (oldest.IsZero() || k.CreateDate.Before(oldest)) {
				oldest = *k.CreateDate
			}
		}
		age := "-"
		if !oldest.IsZero() {
			age = fmt.Sprintf("%dd", int(m.now().Sub(oldest).Hours()/24))
		}
		row.Cells = []string{label, name, mfaStr, fmt.Sprint(len(keys.AccessKeyMetadata)), age}
		row.Detail = detail.String()
		rows = append(rows, row)
	}
	return rows, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02")
}

// errorRowFor pads a per-user error row (cells aligned with Columns) and sets Detail.
func errorRowFor(row module.Row, a awsx.Account, user string) module.Row {
	r := errorRow(a, 5, row.Err)
	r.Cells[1] = user
	return r
}
