// Package ec2fleet holds read-only fleet inventory modules: EC2 instances by
// type/state, EBS volumes, and v2 load balancers (ALB/NLB/GWLB). Classic ELBs
// are not covered (v2 only).
package ec2fleet

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func nameTag(tags []ec2types.Tag) string {
	for _, t := range tags {
		if p(t.Key) == "Name" {
			return p(t.Value)
		}
	}
	return ""
}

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

func ageDays(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return strconv.Itoa(int(time.Since(*t).Hours() / 24))
}

func tagLines(tags []ec2types.Tag) string {
	if len(tags) == 0 {
		return "  (none)"
	}
	ls := make([]string, 0, len(tags))
	for _, t := range tags {
		ls = append(ls, fmt.Sprintf("  %s = %s", p(t.Key), p(t.Value)))
	}
	sort.Strings(ls)
	return strings.Join(ls, "\n")
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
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
