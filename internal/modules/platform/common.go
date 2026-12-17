// Package platform holds read-only "platform plumbing" search modules: Route 53
// records, ACM certificate expiry, CloudFormation stacks, Secrets Manager
// metadata and SQS/SNS inventory. Everything here only lists/describes.
package platform

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const category = "Platform"

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04Z")
}

func trunc(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// optInt parses an optional non-negative integer parameter (empty = def).
func optInt(params map[string]string, key string, def int) (int, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative whole number, got %q", key, v)
	}
	return n, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func lines(l ...string) string { return strings.Join(l, "\n") }
