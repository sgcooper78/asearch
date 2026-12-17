package iamdeep

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type usersModule struct {
	newIAM factory
	now    func() time.Time
}

func init() { module.Register(&usersModule{newIAM: realFactory, now: time.Now}) }

func (*usersModule) ID() string       { return "iam-users-deep" }
func (*usersModule) Category() string { return category }
func (*usersModule) Name() string     { return "IAM users: login, MFA & access keys" }
func (*usersModule) Description() string {
	return "Console login, MFA and access-key age/usage per IAM user; find inactive users and stale keys."
}
func (m *usersModule) Columns() []string { return m.cols("users") }
func (*usersModule) cols(view string) []string {
	if view == "keys" {
		return []string{"Account", "User", "KeyID", "Status", "Created", "AgeDays", "LastUsed", "LastService", "LastRegion"}
	}
	return []string{"Account", "User", "Console", "PasswordLastUsed", "MFA", "Keys(active/total)", "OldestActiveKeyAgeDays", "KeyLastUsed", "LastActivity", "Created"}
}
func (*usersModule) Params() []module.Param {
	return []module.Param{
		{Key: "view", Label: "View", Help: "users (default) or keys (one row per access key)", Default: "users"},
		{Key: "query", Label: "User name contains", Help: "case-insensitive substring"},
		{Key: "console", Label: "Console password", Help: "yes | no"},
		{Key: "mfa", Label: "MFA", Help: "missing = console users without an MFA device"},
		{Key: "inactive_days", Label: "Inactive N days", Help: "no console login and no key use in N days (never-active users count; users younger than N days excluded)"},
		{Key: "key_age_days", Label: "Active key older than N days", Help: "any ACTIVE access key older than N days"},
		{Key: "key_status", Label: "Key status", Help: "active | inactive"},
	}
}

type userParams struct {
	keysView               bool
	query, console, mfa    string
	keyStatus              string
	inactive, keyAge       int
	hasInactive, hasKeyAge bool
}

// Run's column count depends on the view, so scan is configured per run.
func (m *usersModule) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	p := userParams{
		query:     strings.TrimSpace(params["query"]),
		console:   strings.ToLower(strings.TrimSpace(params["console"])),
		mfa:       strings.ToLower(strings.TrimSpace(params["mfa"])),
		keyStatus: strings.ToLower(strings.TrimSpace(params["key_status"])),
		keysView:  strings.EqualFold(strings.TrimSpace(params["view"]), "keys"),
	}
	switch p.console {
	case "", "yes", "no":
	default:
		return nil, fmt.Errorf("console must be yes or no, got %q", p.console)
	}
	switch p.mfa {
	case "", "missing":
	default:
		return nil, fmt.Errorf("mfa must be 'missing', got %q", p.mfa)
	}
	switch p.keyStatus {
	case "", "active", "inactive":
	default:
		return nil, fmt.Errorf("key_status must be active or inactive, got %q", p.keyStatus)
	}
	var err error
	if p.inactive, p.hasInactive, err = intParam(params, "inactive_days"); err != nil {
		return nil, err
	}
	if p.keyAge, p.hasKeyAge, err = intParam(params, "key_age_days"); err != nil {
		return nil, err
	}
	view := "users"
	if p.keysView {
		view = "keys"
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.cols(view)), Global: true},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
			return m.account(ctx, m.newIAM(cfg), a, p)
		})
}

type keyInfo struct {
	id, status      string
	created         *time.Time
	lastUsed        *time.Time
	service, region string
	lastErr         string
}

type userInfo struct {
	u       iamtypes.User
	console string // yes | no | n/a
	mfa     string // yes | no | n/a
	mfaN    int
	keys    []keyInfo
	skip    bool
	notes   []string
}

func (k keyInfo) active() bool { return strings.EqualFold(k.status, "Active") }

func (m *usersModule) account(ctx context.Context, api iamAPI, a awsx.Account, p userParams) ([]module.Row, error) {
	var users []iamtypes.User
	var marker *string
	for {
		out, err := api.ListUsers(ctx, &iam.ListUsersInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListUsers: %w", err)
		}
		for _, u := range out.Users {
			if scan.Contains(aws.ToString(u.UserName), p.query) {
				users = append(users, u)
			}
		}
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	now := m.now()
	infos := make([]*userInfo, len(users))
	parallelFor(len(users), concurrency, func(i int) {
		infos[i] = m.inspect(ctx, api, users[i])
	})

	label := scan.Label(a)
	var rows []module.Row
	for _, ui := range infos {
		if !m.userMatches(ui, p, now) {
			continue
		}
		if p.keysView {
			for _, k := range ui.keys {
				if p.keyStatus != "" && !strings.EqualFold(k.status, p.keyStatus) {
					continue
				}
				if p.hasKeyAge && !(k.active() && k.created != nil && daysSince(now, *k.created) > p.keyAge) {
					continue
				}
				rows = append(rows, m.keyRow(ctx, api, a, label, ui, k, now))
			}
			continue
		}
		if p.keyStatus != "" {
			found := false
			for _, k := range ui.keys {
				found = found || strings.EqualFold(k.status, p.keyStatus)
			}
			if !found {
				continue
			}
		}
		rows = append(rows, m.userRow(ctx, api, a, label, ui, now))
	}
	return rows, nil
}

// inspect gathers login profile, MFA and keys; sub-call failures are tolerated.
func (m *usersModule) inspect(ctx context.Context, api iamAPI, u iamtypes.User) *userInfo {
	ui := &userInfo{u: u, console: "n/a", mfa: "n/a"}
	name := u.UserName
	if _, err := api.GetLoginProfile(ctx, &iam.GetLoginProfileInput{UserName: name}); err == nil {
		ui.console = "yes"
	} else if scan.Code(err) == "NoSuchEntity" {
		ui.console = "no"
	} else {
		ui.notes = append(ui.notes, "GetLoginProfile: "+errText(err))
	}
	if out, err := api.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: name}); err == nil {
		ui.mfaN = len(out.MFADevices)
		ui.mfa = yesno(ui.mfaN > 0)
	} else {
		ui.notes = append(ui.notes, "ListMFADevices: "+errText(err))
	}
	var marker *string
	for {
		out, err := api.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: name, Marker: marker})
		if err != nil {
			ui.notes = append(ui.notes, "ListAccessKeys: "+errText(err))
			break
		}
		for _, k := range out.AccessKeyMetadata {
			ki := keyInfo{id: aws.ToString(k.AccessKeyId), status: string(k.Status), created: k.CreateDate}
			if lu, err := api.GetAccessKeyLastUsed(ctx, &iam.GetAccessKeyLastUsedInput{AccessKeyId: k.AccessKeyId}); err != nil {
				ki.lastErr = errText(err)
			} else if lu.AccessKeyLastUsed != nil {
				ki.lastUsed = lu.AccessKeyLastUsed.LastUsedDate
				ki.service = aws.ToString(lu.AccessKeyLastUsed.ServiceName)
				ki.region = aws.ToString(lu.AccessKeyLastUsed.Region)
			}
			ui.keys = append(ui.keys, ki)
		}
		if !out.IsTruncated || out.Marker == nil {
			break
		}
		marker = out.Marker
	}
	return ui
}

func errText(err error) string {
	if c := scan.Code(err); c != "" {
		return c
	}
	return err.Error()
}

func (ui *userInfo) hasConsole() bool {
	return ui.console == "yes" || (ui.console == "n/a" && ui.u.PasswordLastUsed != nil)
}

func (ui *userInfo) keyLastUsed() *time.Time {
	var best *time.Time
	for i := range ui.keys {
		if t := ui.keys[i].lastUsed; t != nil && (best == nil || t.After(*best)) {
			best = t
		}
	}
	return best
}

func (ui *userInfo) lastActivity() *time.Time {
	best := ui.keyLastUsed()
	if t := ui.u.PasswordLastUsed; t != nil && (best == nil || t.After(*best)) {
		best = t
	}
	return best
}

func (ui *userInfo) oldestActiveKeyAge(now time.Time) (int, bool) {
	var oldest *time.Time
	for _, k := range ui.keys {
		if k.active() && k.created != nil && (oldest == nil || k.created.Before(*oldest)) {
			oldest = k.created
		}
	}
	if oldest == nil {
		return 0, false
	}
	return daysSince(now, *oldest), true
}

func (m *usersModule) userMatches(ui *userInfo, p userParams, now time.Time) bool {
	if p.console != "" && ui.console != p.console {
		return false
	}
	if p.mfa == "missing" && !(ui.hasConsole() && ui.mfa == "no") {
		return false
	}
	if p.hasInactive {
		if ui.u.CreateDate != nil && daysSince(now, *ui.u.CreateDate) < p.inactive {
			return false
		}
		if la := ui.lastActivity(); la != nil && daysSince(now, *la) <= p.inactive {
			return false
		}
	}
	if p.hasKeyAge && !p.keysView {
		found := false
		for _, k := range ui.keys {
			if k.active() && k.created != nil && daysSince(now, *k.created) > p.keyAge {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (m *usersModule) keyRow(ctx context.Context, api iamAPI, a awsx.Account, label string, ui *userInfo, k keyInfo, now time.Time) module.Row {
	age := "-"
	if k.created != nil {
		age = fmt.Sprint(daysSince(now, *k.created))
	}
	svc, reg := orDash(k.service), orDash(k.region)
	last := date(k.lastUsed)
	if k.lastErr != "" {
		last = "n/a"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "User: %s\nKey: %s (%s)\nCreated: %s (age %s days)\nLast used: %s\nLast service: %s\nLast region: %s\n",
		aws.ToString(ui.u.UserName), k.id, k.status, date(k.created), age, last, svc, reg)
	if k.lastErr != "" {
		b.WriteString("GetAccessKeyLastUsed unavailable: " + k.lastErr + "\n")
	}
	b.WriteString("\n" + m.userDetail(ctx, api, ui))
	return module.Row{Account: a, Detail: b.String(),
		Cells: []string{label, aws.ToString(ui.u.UserName), k.id, k.status, date(k.created), age, last, svc, reg}}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (m *usersModule) userRow(ctx context.Context, api iamAPI, a awsx.Account, label string, ui *userInfo, now time.Time) module.Row {
	active := 0
	for _, k := range ui.keys {
		if k.active() {
			active++
		}
	}
	oldest := "-"
	if d, ok := ui.oldestActiveKeyAge(now); ok {
		oldest = fmt.Sprint(d)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "User: %s\nARN: %s\nCreated: %s\nConsole password: %s\nPassword last used: %s\nMFA: %s (%d device(s))\nKeys: %d active / %d total\n",
		aws.ToString(ui.u.UserName), aws.ToString(ui.u.Arn), date(ui.u.CreateDate), ui.console, date(ui.u.PasswordLastUsed), ui.mfa, ui.mfaN, active, len(ui.keys))
	for _, k := range ui.keys {
		fmt.Fprintf(&b, "  %s  %s  created %s  last used %s  %s %s\n", k.id, k.status, date(k.created), date(k.lastUsed), k.service, k.region)
	}
	b.WriteString("\n" + m.userDetail(ctx, api, ui))
	return module.Row{Account: a, Detail: b.String(), Cells: []string{
		label, aws.ToString(ui.u.UserName), ui.console, date(ui.u.PasswordLastUsed), ui.mfa,
		fmt.Sprintf("%d/%d", active, len(ui.keys)), oldest, date(ui.keyLastUsed()), date(ui.lastActivity()), date(ui.u.CreateDate)}}
}

// userDetail adds groups, attached policies, tags and tolerated-failure notes.
func (m *usersModule) userDetail(ctx context.Context, api iamAPI, ui *userInfo) string {
	var b strings.Builder
	name := ui.u.UserName
	var groups, pols []string
	if out, err := api.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: name}); err != nil {
		ui.notes = append(ui.notes, "ListGroupsForUser: "+errText(err))
	} else {
		for _, g := range out.Groups {
			groups = append(groups, aws.ToString(g.GroupName))
		}
	}
	if out, err := api.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: name}); err != nil {
		ui.notes = append(ui.notes, "ListAttachedUserPolicies: "+errText(err))
	} else {
		for _, pl := range out.AttachedPolicies {
			pols = append(pols, aws.ToString(pl.PolicyName))
		}
	}
	var tags []string
	for _, t := range ui.u.Tags {
		tags = append(tags, aws.ToString(t.Key)+"="+aws.ToString(t.Value))
	}
	fmt.Fprintf(&b, "Groups: %s\nAttached policies: %s\nTags: %s\n", joinOr(groups, "none"), joinOr(pols, "none"), joinOr(tags, "none"))
	if len(ui.notes) > 0 {
		b.WriteString("Unavailable (shown as n/a): " + strings.Join(ui.notes, "; ") + "\n")
	}
	return b.String()
}
