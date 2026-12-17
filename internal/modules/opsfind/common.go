// Package opsfind holds read-only operational finders: CloudWatch alarms, log
// groups (cost cleanup), Auto Scaling groups, snapshots/AMIs, OpenSearch and
// Redshift, and CodeBuild/CodePipeline. Only List/Describe calls are made and
// only metadata is read (never log events or metric datapoints).
package opsfind

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sgcooper78/asearch/internal/scan"
)

func p(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

func fmtTimeFull(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func ageDaysOf(t *time.Time) int {
	if t == nil || t.IsZero() {
		return -1
	}
	return int(time.Since(*t).Hours() / 24)
}

func trunc(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func boolParam(params map[string]string, key string) (bool, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("param %q must be true or false, got %q", key, v)
	}
	return b, nil
}

func floatParam(params map[string]string, key string) (float64, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("param %q must be a non-negative number, got %q", key, v)
	}
	return f, nil
}

func intParam(params map[string]string, key string) (int, error) {
	v := strings.TrimSpace(params[key])
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("param %q must be a non-negative integer, got %q", key, v)
	}
	return n, nil
}

// enumParam lower-cases the value, defaults empty to def and checks membership.
func enumParam(params map[string]string, key, def string, allowed ...string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(params[key]))
	if v == "" {
		return def, nil
	}
	for _, a := range allowed {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("param %q must be one of %s, got %q", key, strings.Join(allowed, ", "), v)
}

// denied reports permission failures that a module tolerates for secondary or
// optional sub-calls (the row is kept with n/a cells).
func denied(err error) bool {
	switch scan.Code(err) {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess", "AuthorizationError":
		return true
	}
	return false
}

func na(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}
