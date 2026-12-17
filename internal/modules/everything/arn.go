// Package everything holds broad "find anything" modules: tag/ARN search across
// every tagged resource type, and EKS/ECS cluster discovery. Read-only.
package everything

import (
	"fmt"
	"strings"
)

// ARN is a parsed Amazon Resource Name.
type ARN struct {
	Raw          string
	Partition    string
	Service      string
	Region       string
	Account      string
	Resource     string // everything after the account field
	ResourceType string // e.g. instance, role, function, bucket ("" if the ARN has none)
	ResourceID   string
}

// ParseARN parses arn:partition:service:region:account:resource. The resource
// may be "type/id", "type:id" or a bare id. S3 ARNs (arn:aws:s3:::bucket[/key])
// are typed bucket/object. Region and account may be empty (S3, IAM).
func ParseARN(s string) (ARN, error) {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[1] == "" || parts[2] == "" || parts[5] == "" {
		return ARN{}, fmt.Errorf("%q is not a valid ARN (want arn:partition:service:region:account:resource)", s)
	}
	a := ARN{Raw: s, Partition: parts[1], Service: parts[2], Region: parts[3], Account: parts[4], Resource: parts[5]}
	if a.Service == "s3" {
		a.ResourceID = a.Resource
		a.ResourceType = "bucket"
		if strings.Contains(a.Resource, "/") {
			a.ResourceType = "object"
		}
		return a, nil
	}
	if i := strings.IndexAny(a.Resource, "/:"); i > 0 {
		a.ResourceType, a.ResourceID = a.Resource[:i], a.Resource[i+1:]
	} else {
		a.ResourceID = a.Resource
	}
	return a, nil
}

// Tail is the last path/colon segment of the resource (a friendly name fallback).
func (a ARN) Tail() string {
	if i := strings.LastIndexAny(a.Resource, "/:"); i >= 0 && i < len(a.Resource)-1 {
		return a.Resource[i+1:]
	}
	return a.Resource
}

// arnTail returns the tail of any ARN string (or the string itself if unparsable).
func arnTail(s string) string {
	if a, err := ParseARN(s); err == nil {
		return a.Tail()
	}
	return s
}

// defaultRegionFor picks a region to query for region-less (global) ARNs.
func defaultRegionFor(partition string) string {
	switch partition {
	case "aws-cn":
		return "cn-north-1"
	case "aws-us-gov":
		return "us-gov-west-1"
	}
	return "us-east-1"
}
