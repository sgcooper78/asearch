// Package setup deploys the asearch read-only role to member accounts through
// a service-managed CloudFormation StackSet.
//
// This is the ONLY package (with cmd/awsmgmt-setup) allowed to write to AWS.
// The main asearch tool never imports it; guard_test.go enforces both that and
// a tight allow-list of write operations. Everything defaults to a dry run.
package setup

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

// TemplateBody is deploy/readonly-role.yaml (kept in sync by a test).
//
//go:embed readonly-role.yaml
var TemplateBody string

// TemplateName is how the embedded template is shown to the user.
const TemplateName = "internal/setup/readonly-role.yaml (embedded copy of deploy/readonly-role.yaml)"

// TemplateHash returns the hex SHA-256 of the embedded template.
func TemplateHash() string {
	h := sha256.Sum256([]byte(TemplateBody))
	return hex.EncodeToString(h[:])
}

// Defaults and well-known names.
const (
	DefaultStackSetName = "AwsMgmtTuiReadOnly"
	DefaultRegion       = "us-east-1"
	TrustedAccessPrinc  = "member.org.stacksets.cloudformation.amazonaws.com"
	OwnerTagKey         = "ManagedBy"
	OwnerTagValue       = "awsmgmt-setup"
	DefaultTrustPattern = "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_AWSAdministratorAccess_*"
)

// EnableTrustedAccessCommand is printed (never run) when trusted access is off.
const EnableTrustedAccessCommand = "aws organizations enable-aws-service-access --service-principal " + TrustedAccessPrinc
