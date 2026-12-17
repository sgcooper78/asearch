// Package datastores finds Lambda functions, DynamoDB tables, RDS
// instances/Aurora clusters and ElastiCache clusters across all selected
// accounts and regions. Everything here is strictly read-only: only
// List*/Describe* calls are made, no table data or secret values are read.
package datastores

import (
	"fmt"
	"strings"
	"time"
)

// dash renders an empty string as "-".
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// truthy parses a bool-ish parameter value.
func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "y", "on":
		return true
	}
	return false
}

func yesNo(b *bool) string {
	if b == nil {
		return "n/a"
	}
	if *b {
		return "yes"
	}
	return "no"
}

func num32(p *int32) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprint(*p)
}

func num64(p *int64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprint(*p)
}

func mb(bytes int64) string { return fmt.Sprintf("%.1f", float64(bytes)/(1024*1024)) }

func tstr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func joinOr(ss []string, sep string) string { return dash(strings.Join(ss, sep)) }

// anyContains is true if q is empty or is a substring of any of ss.
func anyContains(q string, ss ...string) bool {
	if q == "" {
		return true
	}
	for _, s := range ss {
		if strings.Contains(strings.ToLower(s), strings.ToLower(q)) {
			return true
		}
	}
	return false
}
