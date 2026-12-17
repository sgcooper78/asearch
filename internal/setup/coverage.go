package setup

import (
	"context"
	"fmt"
	"sort"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

// Coverage states reported per account.
const (
	CoverDeployed   = "DEPLOYED"    // StackSet instance (or management stack) is CURRENT
	CoverInProgress = "IN PROGRESS" // instance exists, not finished
	CoverFailed     = "FAILED"      // instance exists but OUTDATED/INOPERABLE
	CoverMissing    = "MISSING"     // no instance: `apply` would extend to this account
)

// Coverage lists every ACTIVE organization account with whether this tool's
// role is deployed to it. It is read-only. "Deployed" means a StackSet
// instance (or, for the management account, the management stack) managed by
// this tool; a role created some other way (AFT, by hand) shows as MISSING, so
// confirm with the access-check module before extending.
func (r *Runner) Coverage(ctx context.Context, o Options) ([]setupapi.CoverRow, error) {
	if o.StackSetName == "" {
		o.StackSetName = DefaultStackSetName
	}
	if o.Region == "" {
		o.Region = DefaultRegion
	}
	sc, err := r.Scope(ctx)
	if err != nil {
		return nil, fmt.Errorf("detect caller scope: %w", err)
	}
	if sc.Kind != awsx.ScopeManagement {
		return nil, fmt.Errorf("caller is %s, not the organization management account; coverage needs the management account", sc)
	}
	accts, err := r.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	exists, owned, err := r.describeSet(ctx, o.StackSetName)
	if err != nil {
		return nil, err
	}
	have := map[string]instance{}
	if exists {
		if have, err = r.listInstances(ctx, o.StackSetName, o.Region); err != nil {
			return nil, err
		}
	}
	var rows []setupapi.CoverRow
	for _, a := range accts {
		row := setupapi.CoverRow{ID: a.ID, Name: a.Name}
		if a.ID == sc.ManagementAccountID {
			row.Detail = "management account: StackSets skip it; use action=mgmt (setup apply --mgmt-stack)"
			row.State = CoverMissing
			if st, err := r.CFN.DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: aws.String(o.StackSetName + "-management")}); err == nil && len(st.Stacks) > 0 {
				switch s := string(st.Stacks[0].StackStatus); s {
				case "CREATE_COMPLETE", "UPDATE_COMPLETE":
					row.State, row.Detail = CoverDeployed, "management stack "+s
				}
			}
			rows = append(rows, row)
			continue
		}
		in, ok := have[a.ID]
		switch {
		case !ok:
			row.State = CoverMissing
			if !exists {
				row.Detail = "StackSet " + o.StackSetName + " does not exist yet"
			} else if !owned {
				row.Detail = "StackSet exists but was not created by this tool"
			}
		default:
			switch normStatus(in) {
			case "SUCCEEDED":
				row.State = CoverDeployed
			case "FAILED":
				row.State, row.Detail = CoverFailed, in.Reason
			default:
				row.State = CoverInProgress
			}
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}
