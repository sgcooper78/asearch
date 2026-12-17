package tui

import (
	"errors"
	"regexp"
	"strings"

	"github.com/aws/smithy-go"
)

const (
	bExpired = iota + 1
	bBadCreds
	bDenied
	bRegion
	bThrottle
)

// codeBuckets maps lower-cased AWS error codes to a bucket.
var codeBuckets = map[string]int{
	"expiredtoken": bExpired, "expiredtokenexception": bExpired, "tokenrefreshrequired": bExpired,
	"invalidclienttokenid": bBadCreds, "signaturedoesnotmatch": bBadCreds, "invalidaccesskeyid": bBadCreds,
	"unrecognizedclientexception": bBadCreds, "authfailure": bBadCreds, "incompletesignature": bBadCreds,
	"accessdenied": bDenied, "accessdeniedexception": bDenied, "unauthorizedoperation": bDenied,
	"unauthorizedaccess": bDenied, "authorizationerror": bDenied,
	"optinrequired": bRegion, "regiondisabledexception": bRegion,
	"throttling": bThrottle, "throttlingexception": bThrottle, "requestlimitexceeded": bThrottle,
	"toomanyrequestsexception": bThrottle, "slowdown": bThrottle, "provisionedthroughputexceededexception": bThrottle,
}

var (
	apiErrRe = regexp.MustCompile(`api error ([A-Za-z0-9_.]+)`)
	wordRe   = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_.]*`)
)

// errCode returns the AWS error code for err: smithy API error first, then
// the "api error <Code>" text, then any known code appearing as a whole word.
func errCode(err error, raw string) string {
	var ae smithy.APIError
	if errors.As(err, &ae) && ae.ErrorCode() != "" {
		return ae.ErrorCode()
	}
	if m := apiErrRe.FindStringSubmatch(raw); m != nil {
		return m[1]
	}
	for _, w := range wordRe.FindAllString(raw, -1) {
		if _, ok := codeBuckets[strings.ToLower(w)]; ok {
			return w
		}
	}
	return ""
}

// friendlyErr turns a raw AWS error into a short code plus a plain-language
// explanation of what it means and how to fix it. The AWS error code is
// consulted before the message text.
func friendlyErr(err error) (short, explain string) {
	if err == nil {
		return "", ""
	}
	raw := err.Error()
	l := strings.ToLower(raw)
	has := func(s ...string) bool {
		for _, x := range s {
			if strings.Contains(l, x) {
				return true
			}
		}
		return false
	}
	assume := has("assumerole", "assume role")
	bucket := codeBuckets[strings.ToLower(errCode(err, raw))]
	if bucket == bDenied && assume {
		bucket = 0
	}
	switch {
	case bucket == bExpired:
		return expiredErr()
	case bucket == bBadCreds:
		return badCredsErr()
	case bucket == bDenied:
		return deniedErr()
	case bucket == bRegion:
		return regionErr()
	case bucket == bThrottle:
		return throttleErr()
	case assume:
		return "CannotAssumeRole", "Could not assume the member-account role. Check the role name with :role <name> (default OrganizationAccountAccessRole) and that the account trusts this identity."
	case has("expiredtoken", "token has expired", "token is expired", "session has expired", "credentials have expired", "refresh cached sso", "sso session", "sso token"):
		return expiredErr()
	case has("failed to retrieve credentials", "nocredentialproviders", "no valid credential", "unable to locate credentials"):
		return "NoCredentials", "No AWS credentials found. Pick a profile with :profile <name> or log in (aws sso login), then press ctrl+r."
	case has("not authorized", "is not authorized"):
		return deniedErr()
	case has("not subscribed", "region is disabled"):
		return regionErr()
	case has("throttl", "rate exceeded"):
		return throttleErr()
	case has("x509", "certificate"):
		return "TLSError", "A TLS certificate problem stopped the request (proxy, clock skew or an invalid certificate). Check your network/proxy and system clock."
	case has("deadline exceeded", "timeout", "timed out", "dial tcp", "no such host", "connection refused", "i/o timeout"):
		return "NetworkError", "Could not reach AWS (network or VPN issue). Check connectivity and run again with r."
	}
	s := []rune(clean(raw))
	if len(s) > 48 {
		return string(s[:47]) + "…", ""
	}
	return string(s), ""
}

func expiredErr() (string, string) {
	return "ExpiredCredentials", "Your credentials have expired. Run `aws sso login --profile <profile>` (or refresh your keys) in another terminal, then press ctrl+r."
}

func badCredsErr() (string, string) {
	return "BadCredentials", "AWS rejected these credentials (wrong or revoked keys). Switch profile with :profile <name>."
}

func deniedErr() (string, string) {
	return "AccessDenied", "This identity may not read here (missing permission or blocked by an SCP). Try another role with :role <name>; other accounts are unaffected."
}

func regionErr() (string, string) {
	return "RegionDisabled", "That region is not enabled for this account. Narrow the search with :region <list>."
}

func throttleErr() (string, string) {
	return "Throttled", "AWS is rate limiting requests. Lower concurrency in settings (ctrl+s) and run again."
}
