// Package securityfind holds read-only security and storage posture modules:
// KMS keys, security-service status, S3 bucket posture, ECR repositories and
// EFS file systems. Everything here only lists/describes/gets configuration;
// it never reads object data or secrets.
package securityfind

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/sgcooper78/asearch/internal/scan"
)

const (
	catSecurity = "Security"
	catStorage  = "Storage"
)

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04Z")
}

func lines(l ...string) string { return strings.Join(l, "\n") }

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// isDenied reports permission failures that are tolerated per sub-call.
func isDenied(err error) bool {
	switch scan.Code(err) {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess",
		"AuthorizationError", "UnauthorizedException", "Forbidden":
		return true
	}
	return false
}

// isNoEndpoint reports a DNS "no such host": the service is not offered here.
func isNoEndpoint(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

// parseBool parses an optional boolean parameter (empty = def).
func parseBool(params map[string]string, key string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(params[key])) {
	case "":
		return def, nil
	case "true", "yes", "y", "1", "on":
		return true, nil
	case "false", "no", "n", "0", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false, got %q", key, params[key])
}
