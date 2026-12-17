package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/setup"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

type cliCFN struct {
	setup.CFN // unimplemented methods panic: any unexpected call fails the test
	writes    []string
}

func (c *cliCFN) ValidateTemplate(context.Context, *cloudformation.ValidateTemplateInput, ...func(*cloudformation.Options)) (*cloudformation.ValidateTemplateOutput, error) {
	return &cloudformation.ValidateTemplateOutput{}, nil
}
func (c *cliCFN) DescribeStackSet(context.Context, *cloudformation.DescribeStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOutput, error) {
	return nil, &cftypes.StackSetNotFoundException{}
}
func (c *cliCFN) CreateStackSet(context.Context, *cloudformation.CreateStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.CreateStackSetOutput, error) {
	c.writes = append(c.writes, "CreateStackSet")
	return &cloudformation.CreateStackSetOutput{}, nil
}
func (c *cliCFN) CreateStackInstances(context.Context, *cloudformation.CreateStackInstancesInput, ...func(*cloudformation.Options)) (*cloudformation.CreateStackInstancesOutput, error) {
	c.writes = append(c.writes, "CreateStackInstances")
	return &cloudformation.CreateStackInstancesOutput{OperationId: aws.String("o")}, nil
}
func (c *cliCFN) DescribeStackSetOperation(context.Context, *cloudformation.DescribeStackSetOperationInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOperationOutput, error) {
	return &cloudformation.DescribeStackSetOperationOutput{StackSetOperation: &cftypes.StackSetOperation{Status: cftypes.StackSetOperationStatusSucceeded}}, nil
}
func (c *cliCFN) ListStackInstances(context.Context, *cloudformation.ListStackInstancesInput, ...func(*cloudformation.Options)) (*cloudformation.ListStackInstancesOutput, error) {
	return &cloudformation.ListStackInstancesOutput{}, nil
}

type cliOrg struct{ setup.Org }

func (cliOrg) ListAWSServiceAccessForOrganization(context.Context, *organizations.ListAWSServiceAccessForOrganizationInput, ...func(*organizations.Options)) (*organizations.ListAWSServiceAccessForOrganizationOutput, error) {
	return &organizations.ListAWSServiceAccessForOrganizationOutput{EnabledServicePrincipals: []orgtypes.EnabledServicePrincipal{{ServicePrincipal: aws.String(setup.TrustedAccessPrinc)}}}, nil
}
func (cliOrg) ListAccounts(context.Context, *organizations.ListAccountsInput, ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	return &organizations.ListAccountsOutput{Accounts: []orgtypes.Account{
		{Id: aws.String("111111111111"), Name: aws.String("m"), State: orgtypes.AccountStateActive},
		{Id: aws.String("222222222222"), Name: aws.String("a"), State: orgtypes.AccountStateActive}}}, nil
}
func (cliOrg) ListRoots(context.Context, *organizations.ListRootsInput, ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	return &organizations.ListRootsOutput{Roots: []orgtypes.Root{{Id: aws.String("r-abcd")}}}, nil
}

func cliRunner(cf *cliCFN) *setup.Runner {
	return &setup.Runner{CFN: cf, Org: cliOrg{}, Lock: &setupapi.Lock{}, Scope: func(context.Context) (awsx.Scope, error) {
		return awsx.Scope{Kind: awsx.ScopeManagement, CallerAccountID: "111111111111", ManagementAccountID: "111111111111"}, nil
	}}
}

func TestSetupCLIGates(t *testing.T) {
	t.Cleanup(setupapi.Session.Relock)
	run := func(cf *cliCFN, stdin string, args ...string) (string, error) {
		var out bytes.Buffer
		err := runSetupWith(context.Background(), cliRunner(cf), args, strings.NewReader(stdin), &out, &out)
		return out.String(), err
	}
	cf := &cliCFN{}
	if out, err := run(cf, "", "plan"); err != nil || !strings.Contains(out, "DRY RUN") || len(cf.writes) != 0 {
		t.Fatalf("plan: %v %s", err, out)
	}
	// apply without --allow-setup: shows the plan, refuses, writes nothing (even with --yes).
	if _, err := run(cf, "1\n", "apply", "--yes"); !errors.Is(err, setup.ErrLocked) || len(cf.writes) != 0 {
		t.Fatalf("locked: %v", err)
	}
	// unlocked but wrong typed confirmation.
	if _, err := run(cf, "nope\n", "apply", "--allow-setup"); !errors.Is(err, setup.ErrNotConfirmed) || len(cf.writes) != 0 {
		t.Fatalf("confirm: %v", err)
	}
	setupapi.Session.Relock()
	// unlocked and confirmed by typing the number of target accounts (1).
	if _, err := run(cf, "1\n", "apply", "--allow-setup"); err != nil || len(cf.writes) != 2 {
		t.Fatalf("apply: %v %v", err, cf.writes)
	}
	setupapi.Session.Relock()
	cf = &cliCFN{}
	if _, err := run(cf, "", "apply", "--allow-setup", "--yes"); err != nil || len(cf.writes) != 2 {
		t.Fatalf("--yes: %v", err)
	}
}

func TestReportCannotRunSetup(t *testing.T) {
	err := runReport(overrides{}, []string{"-module", "setup", "-param", "action=apply"})
	if err == nil || !strings.Contains(err.Error(), "not available to report") {
		t.Fatalf("report must refuse the setup module, got %v", err)
	}
}
