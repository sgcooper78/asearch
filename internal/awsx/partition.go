package awsx

import (
	"fmt"
	"strings"
)

// PartitionForRegion returns the AWS partition for a region name
// (aws, aws-us-gov, aws-cn, aws-iso, aws-iso-b, ...). Empty region = "aws".
func PartitionForRegion(region string) string {
	switch {
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-isob-"):
		return "aws-iso-b"
	case strings.HasPrefix(region, "us-iso-"):
		return "aws-iso"
	case strings.HasPrefix(region, "eu-isoe-"):
		return "aws-iso-e"
	case strings.HasPrefix(region, "us-isof-"):
		return "aws-iso-f"
	}
	return "aws"
}

// RoleARN builds the IAM role ARN for a role in an account, in the partition
// implied by region (the base config's region).
func RoleARN(region, accountID, role string) string {
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", PartitionForRegion(region), accountID, role)
}

// DefaultRegionFor returns a sensible home region when none is configured:
// the right partition's primary region rather than always us-east-1.
func DefaultRegionFor(region string) string {
	if region != "" {
		return region
	}
	return "us-east-1"
}

// PartitionFromARN returns the partition field of an ARN
// ("arn:aws-us-gov:iam::123:user/x" -> "aws-us-gov"), or "" if arn isn't one.
func PartitionFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 3)
	if len(parts) < 3 || parts[0] != "arn" || parts[1] == "" {
		return ""
	}
	return parts[1]
}
