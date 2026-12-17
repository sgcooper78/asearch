// Package keyfinder finds which AWS account owns an access key ID.
package keyfinder

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

// stsAPI is the subset of the STS client used here.
type stsAPI interface {
	GetAccessKeyInfo(ctx context.Context, in *sts.GetAccessKeyInfoInput, optFns ...func(*sts.Options)) (*sts.GetAccessKeyInfoOutput, error)
}

// iamAPI is the subset of the IAM client used here (read-only).
type iamAPI interface {
	GetAccessKeyLastUsed(ctx context.Context, in *iam.GetAccessKeyLastUsedInput, optFns ...func(*iam.Options)) (*iam.GetAccessKeyLastUsedOutput, error)
	ListAccessKeys(ctx context.Context, in *iam.ListAccessKeysInput, optFns ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
}

// runFunc runs fn for each account with bounded concurrency and returns
// when all are done.
type runFunc func(ctx context.Context, accts []awsx.Account, concurrency int, fn func(ctx context.Context, a awsx.Account))

// fanoutRun adapts fanout.Run to runFunc: it runs fn per account with bounded
// concurrency and returns once all accounts are done or ctx is cancelled.
func fanoutRun(ctx context.Context, accts []awsx.Account, concurrency int, fn func(ctx context.Context, a awsx.Account)) {
	results := fanout.Run(ctx, accts, concurrency, func(ctx context.Context, a awsx.Account) ([]struct{}, error) {
		fn(ctx, a)
		return nil, nil
	})
	for range results {
	}
}

const defaultConcurrency = 10

// Row is shorthand for module.Row.
type Row = module.Row

type finder struct {
	newSTS func(aws.Config) stsAPI
	newIAM func(aws.Config) iamAPI
	run    runFunc
}

func init() {
	module.Register(&finder{
		newSTS: func(c aws.Config) stsAPI { return sts.NewFromConfig(c) },
		newIAM: func(c aws.Config) iamAPI { return iam.NewFromConfig(c) },
		run:    fanoutRun,
	})
}

func (f *finder) ID() string       { return "keyfinder" }
func (f *finder) Category() string { return "Security" }
func (f *finder) Name() string     { return "Access key finder" }
func (f *finder) Description() string {
	return "Find which AWS account owns an access key ID (sts:GetAccessKeyInfo, optional deep search across accounts)."
}
func (f *finder) Columns() []string { return []string{"Account", "ID", "User", "Status", "LastUsed"} }
func (f *finder) Params() []module.Param {
	return []module.Param{
		{Key: "key", Label: "Access key ID", Help: "e.g. AKIAIOSFODNN7EXAMPLE", Required: true},
		{Key: "deep", Label: "Deep search", Help: "true = also search selected accounts via iam:GetAccessKeyLastUsed", Default: "false"},
	}
}

func (f *finder) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	key := strings.TrimSpace(params["key"])
	if key == "" {
		return nil, errors.New("access key ID is required")
	}
	deep := false
	if v := strings.TrimSpace(params["deep"]); v != "" {
		switch strings.ToLower(v) {
		case "true", "yes", "y", "1":
			deep = true
		case "false", "no", "n", "0":
		default:
			return nil, fmt.Errorf("deep must be true or false, got %q", v)
		}
	}
	out := make(chan module.Row, 16)
	go func() {
		defer close(out)
		f.search(ctx, env, key, deep, out)
	}()
	return out, nil
}

func send(ctx context.Context, out chan<- Row, r Row) bool {
	select {
	case out <- r:
		return true
	case <-ctx.Done():
		return false
	}
}

func (f *finder) search(ctx context.Context, env awsx.Env, key string, deep bool, out chan<- Row) {
	if !deep {
		// Step 1: fast path, needs no cross-account access.
		owner, err := f.fastPath(ctx, env, key)
		if err == nil {
			f.reportOwner(ctx, env, key, owner, out)
			return
		}
		if !send(ctx, out, Row{
			Cells:  []string{"", "", "", "", ""},
			Err:    fmt.Errorf("sts:GetAccessKeyInfo failed: %w", err),
			Detail: "The fast path failed; searching selected accounts with iam:GetAccessKeyLastUsed.",
		}) {
			return
		}
	}
	// Step 2: deep fan-out.
	f.deepSearch(ctx, env, key, out)
}

// reportOwner emits the row for the owning account found by the fast path,
// enriched with IAM details when that account is among the selected ones.
func (f *finder) reportOwner(ctx context.Context, env awsx.Env, key, owner string, out chan<- Row) {
	acct, selected := lookupAccount(env.Accounts, owner)
	row := Row{
		Account: acct,
		Cells:   []string{label(acct), owner, "", "", ""},
		Detail:  fmt.Sprintf("sts:GetAccessKeyInfo says key %s belongs to account %s.", key, owner),
	}
	if !selected {
		row.Detail += "\n(That account was not among your selected accounts; looked it up anyway.)"
	}
	// The owner is known exactly, so always try to read the key's details,
	// whether or not the account was selected.
	hit, err := f.inspect(ctx, env, acct, key)
	switch {
	case err != nil:
		reason, fix := diagnose(err, owner)
		row.Cells = []string{label(acct), owner, "?", "lookup failed", reason}
		row.Detail += fmt.Sprintf("\n\nCould not read the key's details in account %s.\nError: %v\nFix: %s", owner, err, fix)
	case hit == nil:
		note := "key not in this account's IAM"
		if strings.HasPrefix(key, "ASIA") {
			note = "temporary (ASIA) key: no IAM user"
		}
		row.Cells = []string{label(acct), owner, "-", "not found in IAM", note}
		row.Detail += "\n\nThe account owns this key ID, but IAM has no user key with that ID. " +
			"Likely causes: the key was already deleted, it is a temporary session key (ASIA...) issued from a role or SSO login, " +
			"or it belongs to the account root user."
	default:
		row = *hit
		row.Detail = "Found via sts:GetAccessKeyInfo, then IAM in the owning account.\n" + row.Detail
	}
	send(ctx, out, row)
}

// diagnose turns an IAM-lookup error into a short reason and a fix.
func diagnose(err error, acct string) (reason, fix string) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "ExpiredToken") || strings.Contains(msg, "expired"):
		return "credentials expired", "Sign in again (e.g. aws sso login) and re-run."
	case strings.Contains(msg, "config:") || strings.Contains(msg, "AssumeRole") || strings.Contains(msg, "not authorized to perform: sts"):
		return "cannot access account", fmt.Sprintf("Your role cannot be assumed in %s. Run Diagnostics > Access check on that account, or Find the right role.", acct)
	case strings.Contains(msg, "AccessDenied") || strings.Contains(msg, "UnauthorizedOperation"):
		return "no IAM read access", "The role can be assumed but lacks iam:GetAccessKeyLastUsed / iam:ListAccessKeys. Use a role with IAM read access."
	}
	return "lookup error", "See the error above."
}

func (f *finder) fastPath(ctx context.Context, env awsx.Env, key string) (string, error) {
	res, err := f.newSTS(env.Base).GetAccessKeyInfo(ctx, &sts.GetAccessKeyInfoInput{AccessKeyId: aws.String(key)})
	if err != nil {
		return "", err
	}
	if aws.ToString(res.Account) == "" {
		return "", errors.New("empty account in response")
	}
	return aws.ToString(res.Account), nil
}

func (f *finder) deepSearch(ctx context.Context, env awsx.Env, key string, out chan<- Row) {
	if env.Configs == nil || len(env.Accounts) == 0 {
		send(ctx, out, Row{Cells: []string{"", "", "", "", ""}, Err: errors.New("no accounts selected for deep search")})
		return
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	found := false
	checked, cutoff := 0, 0
	var failed []string // "label (id): reason"
	f.run(ctx, env.Accounts, defaultConcurrency, func(ctx context.Context, a awsx.Account) {
		hit, err := f.inspect(ctx, env, a, key)
		if ctx.Err() != nil {
			// Cut off (after a hit elsewhere, or the run was cancelled): not
			// a verdict about this account, but remember it was not checked.
			mu.Lock()
			cutoff++
			mu.Unlock()
			return
		}
		switch {
		case err != nil:
			mu.Lock()
			failed = append(failed, fmt.Sprintf("%s (%s): %v", label(a), a.ID, err))
			mu.Unlock()
			send(ctx, out, Row{Account: a, Cells: []string{label(a), a.ID, "", "", ""}, Err: err})
		case hit != nil:
			mu.Lock()
			found = true
			mu.Unlock()
			send(ctx, out, *hit)
			cancel() // key IDs are globally unique; stop searching
		default:
			mu.Lock()
			checked++
			mu.Unlock()
		}
	})
	mu.Lock()
	defer mu.Unlock()
	total := len(env.Accounts)
	if found {
		if cutoff > 0 {
			send(parent, out, Row{
				Cells:  []string{"(search stopped)", "", "", "", ""},
				Detail: fmt.Sprintf("Key %s was found; stopped searching %d other account(s) that had not finished. %d account(s) had already failed:\n%s", key, cutoff, len(failed), strings.Join(failed, "\n")),
			})
		}
		return
	}
	sort.Strings(failed)
	nf := len(failed)
	unchecked := nf + cutoff
	var row Row
	switch {
	case parent.Err() != nil:
		row = Row{
			Cells: []string{"(cancelled)", "", "", "", ""},
			Detail: fmt.Sprintf("Search cancelled: key %s not found in %d of %d account(s) checked; %d account(s) could not be checked or were not reached.",
				key, checked, total, unchecked),
		}
	case unchecked == 0:
		row = Row{
			Cells:  []string{"(not found)", "", "", "", ""},
			Detail: fmt.Sprintf("Key %s was not found in %d searched account(s).", key, total),
		}
	case checked == 0:
		row = Row{
			Cells:  []string{"(could not search)", "", "", "", ""},
			Err:    fmt.Errorf("key %s not located: none of the %d accounts could be checked", key, total),
			Detail: "No account could be searched, so the key may well exist.\nFailed accounts:\n" + strings.Join(failed, "\n"),
		}
	default:
		row = Row{
			Cells:  []string{fmt.Sprintf("NOT FOUND in %d accounts, but %d accounts could not be checked", checked, unchecked), "", "", "", ""},
			Err:    fmt.Errorf("key %s not found in %d accounts, but %d accounts could not be checked", key, checked, unchecked),
			Detail: "The key may live in an account that could not be checked.\nFailed accounts:\n" + strings.Join(failed, "\n"),
		}
	}
	send(parent, out, row)
}

// inspect looks for the key in one account. It returns (nil, nil) when the
// key does not live there, and a populated Row on a hit.
func (f *finder) inspect(ctx context.Context, env awsx.Env, a awsx.Account, key string) (*Row, error) {
	if env.Configs == nil {
		return nil, errors.New("no config factory")
	}
	cfg, err := env.Configs.ConfigFor(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c := f.newIAM(cfg)
	lu, err := c.GetAccessKeyLastUsed(ctx, &iam.GetAccessKeyLastUsedInput{AccessKeyId: aws.String(key)})
	if err != nil {
		if isNoSuchEntity(err) {
			return nil, nil
		}
		return nil, err
	}
	user := aws.ToString(lu.UserName)
	if user == "" {
		user = "(root or unknown)"
	}
	status, created, lastUsed := "", "", "never"
	var detail strings.Builder
	if t := lu.AccessKeyLastUsed; t != nil && t.LastUsedDate != nil && !t.LastUsedDate.IsZero() {
		lastUsed = t.LastUsedDate.UTC().Format(time.RFC3339)
		fmt.Fprintf(&detail, "Last used: %s\nService: %s\nRegion: %s\n", lastUsed, aws.ToString(t.ServiceName), aws.ToString(t.Region))
	} else {
		detail.WriteString("Last used: never\n")
	}
	if aws.ToString(lu.UserName) != "" {
		ks, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: aws.String(user)})
		if err != nil {
			if isDenied(err) {
				status = "unknown: ListAccessKeys denied"
			} else {
				status = "unknown: ListAccessKeys failed"
			}
			fmt.Fprintf(&detail, "ListAccessKeys failed: %v\n", err)
		} else {
			status = "key not listed"
			for _, k := range ks.AccessKeyMetadata {
				if aws.ToString(k.AccessKeyId) == key {
					status = string(k.Status)
					if k.CreateDate != nil {
						created = k.CreateDate.UTC().Format(time.RFC3339)
					}
				}
			}
		}
	} else {
		status = "unknown: no user for key"
	}
	head := fmt.Sprintf("Account: %s (%s)\nUser: %s\nKey: %s\nStatus: %s\nCreated: %s\n", label(a), a.ID, user, key, status, created)
	return &Row{
		Account: a,
		Cells:   []string{label(a), a.ID, user, status, lastUsed},
		Detail:  head + detail.String(),
	}, nil
}

func isNoSuchEntity(err error) bool {
	var ae smithy.APIError
	return errors.As(err, &ae) && ae.ErrorCode() == "NoSuchEntity"
}

// lookupAccount finds the selected account that owns id: first by account ID,
// then (for profile-only accounts that have no ID) by name or profile.
func lookupAccount(accts []awsx.Account, id string) (awsx.Account, bool) {
	for _, a := range accts {
		if a.ID != "" && a.ID == id {
			return a, true
		}
	}
	for _, a := range accts {
		if a.ID == "" && (a.Name == id || a.Profile == id) {
			return a, true
		}
	}
	return awsx.Account{ID: id}, false
}

func isDenied(err error) bool {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess":
			return true
		}
	}
	return false
}

func label(a awsx.Account) string {
	if a.Name != "" {
		return a.Name
	}
	if a.Profile != "" {
		return a.Profile
	}
	return a.ID
}
