// Package appfind holds read-only application-layer finders: API Gateway, Step
// Functions, EventBridge, Kinesis, Cognito, CloudFront and SSM parameter names.
// Everything here only lists/describes metadata; no payloads or values are read.
package appfind

import (
	"strings"
	"time"
)

const category = "Apps"

const na = "n/a"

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

func orNA(s string) string {
	if s == "" {
		return na
	}
	return s
}
