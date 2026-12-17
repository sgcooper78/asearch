package setup

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// Errors returned instead of writing.
var (
	ErrLocked       = errors.New("setup writes are LOCKED: unlock for this session first (:unlock-setup in the TUI, --allow-setup on the CLI)")
	ErrBlocked      = errors.New("plan has blockers; nothing was written")
	ErrNotConfirmed = errors.New("not confirmed: type the confirmation phrase (or pass --yes); nothing was written")
)

// InstanceStatus is one account's live state during an operation.
type InstanceStatus struct {
	Account awsx.Account
	Status  string // PENDING, RUNNING, SUCCEEDED, FAILED, ...
	Reason  string
}

// Progress is a snapshot emitted while polling.
type Progress struct {
	Op        string // what is happening
	OpID      string
	OpStatus  string
	Instances []InstanceStatus
	Done      bool
}

// Render formats a snapshot.
func (g Progress) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  operation %s  status %s\n", g.Op, g.OpID, g.OpStatus)
	for _, i := range g.Instances {
		fmt.Fprintf(&b, "  %-12s %-24s %-10s %s\n", i.Account.ID, i.Account.Name, i.Status, i.Reason)
	}
	return b.String()
}

func (r *Runner) check(p *Plan, c Confirmation) error {
	if !r.Unlocked() {
		return ErrLocked
	}
	if len(p.Blockers) > 0 {
		return ErrBlocked
	}
	if !c.OK(p) {
		return ErrNotConfirmed
	}
	return nil
}

func params(p *Plan) []cftypes.Parameter {
	var out []cftypes.Parameter
	for _, kv := range p.Params {
		out = append(out, cftypes.Parameter{ParameterKey: aws.String(kv[0]), ParameterValue: aws.String(kv[1])})
	}
	return out
}

func (p *Plan) accountIDs() []string {
	ids := make([]string, len(p.Targets))
	for i, t := range p.Targets {
		ids[i] = t.ID
	}
	return ids
}

func (p *Plan) deploymentTargets() *cftypes.DeploymentTargets {
	return &cftypes.DeploymentTargets{
		OrganizationalUnitIds: []string{p.TargetOU},
		Accounts:              p.accountIDs(),
		AccountFilterType:     cftypes.AccountFilterTypeIntersection,
	}
}

// Apply performs the plan's writes. It is the only function that writes, and
// it refuses unless the runner is unlocked, the plan has no blockers, and the
// confirmation matches. progress may be nil.
func (r *Runner) Apply(ctx context.Context, p *Plan, c Confirmation, progress func(Progress)) error {
	if err := r.check(p, c); err != nil {
		return err
	}
	if !p.Writes() {
		return nil
	}
	if progress == nil {
		progress = func(Progress) {}
	}
	o := p.Opts
	switch o.Action {
	case ActionMgmtStack:
		_, err := r.CFN.CreateStack(ctx, &cloudformation.CreateStackInput{
			StackName:    aws.String(p.StackName()),
			TemplateBody: aws.String(TemplateBody),
			Parameters:   params(p),
			Capabilities: []cftypes.Capability{cftypes.CapabilityCapabilityNamedIam},
			Tags:         []cftypes.Tag{{Key: aws.String(OwnerTagKey), Value: aws.String(OwnerTagValue)}},
		})
		if err != nil {
			return fmt.Errorf("CreateStack: %w", err)
		}
		progress(Progress{Op: "CreateStack " + p.StackName(), OpStatus: "SUBMITTED", Done: true,
			Instances: []InstanceStatus{{Account: p.Targets[0], Status: "RUNNING", Reason: "stack creation started; check the CloudFormation console"}}})
		return nil
	case ActionApply:
		if !p.StackSetExists {
			_, err := r.CFN.CreateStackSet(ctx, &cloudformation.CreateStackSetInput{
				StackSetName:    aws.String(o.StackSetName),
				Description:     aws.String("asearch read-only role (created by asearch setup)"),
				TemplateBody:    aws.String(TemplateBody),
				Parameters:      params(p),
				Capabilities:    []cftypes.Capability{cftypes.CapabilityCapabilityNamedIam},
				PermissionModel: cftypes.PermissionModelsServiceManaged,
				AutoDeployment:  &cftypes.AutoDeployment{Enabled: aws.Bool(false)},
				Tags:            []cftypes.Tag{{Key: aws.String(OwnerTagKey), Value: aws.String(OwnerTagValue)}},
			})
			if err != nil {
				return fmt.Errorf("CreateStackSet: %w", err)
			}
		}
		out, err := r.CFN.CreateStackInstances(ctx, &cloudformation.CreateStackInstancesInput{
			StackSetName:         aws.String(o.StackSetName),
			Regions:              []string{o.Region},
			DeploymentTargets:    p.deploymentTargets(),
			OperationPreferences: prefs(len(p.Targets)),
		})
		if err != nil {
			return fmt.Errorf("CreateStackInstances: %w", err)
		}
		return r.poll(ctx, p, aws.ToString(out.OperationId), "create instances", false, progress)
	case ActionRemove:
		if len(p.Targets) > 0 {
			out, err := r.CFN.DeleteStackInstances(ctx, &cloudformation.DeleteStackInstancesInput{
				StackSetName:         aws.String(o.StackSetName),
				Regions:              []string{o.Region},
				DeploymentTargets:    p.deploymentTargets(),
				RetainStacks:         aws.Bool(false),
				OperationPreferences: prefs(len(p.Targets)),
			})
			if err != nil {
				return fmt.Errorf("DeleteStackInstances: %w", err)
			}
			if err := r.poll(ctx, p, aws.ToString(out.OperationId), "delete instances", true, progress); err != nil {
				return err
			}
		}
		if p.DeleteStackSet {
			left, err := r.listInstances(ctx, o.StackSetName, "")
			if err != nil {
				return err
			}
			if len(left) > 0 {
				return fmt.Errorf("StackSet %s still has %d instance(s); not deleting it", o.StackSetName, len(left))
			}
			if _, err := r.CFN.DeleteStackSet(ctx, &cloudformation.DeleteStackSetInput{StackSetName: aws.String(o.StackSetName)}); err != nil {
				return fmt.Errorf("DeleteStackSet: %w", err)
			}
		}
		return nil
	}
	return fmt.Errorf("unknown action %q", o.Action)
}

func prefs(n int) *cftypes.StackSetOperationPreferences {
	conc := int32(10)
	if int32(n) < conc {
		conc = int32(n)
	}
	if conc < 1 {
		conc = 1
	}
	return &cftypes.StackSetOperationPreferences{FailureToleranceCount: aws.Int32(0), MaxConcurrentCount: aws.Int32(conc)}
}

func terminal(s string) bool {
	switch s {
	case "SUCCEEDED", "FAILED", "STOPPED":
		return true
	}
	return false
}

// poll watches an operation, emitting per-account status, until it ends.
func (r *Runner) poll(ctx context.Context, p *Plan, opID, label string, deleting bool, progress func(Progress)) error {
	o := p.Opts
	seen := map[string]InstanceStatus{}
	for {
		op, err := r.CFN.DescribeStackSetOperation(ctx, &cloudformation.DescribeStackSetOperationInput{StackSetName: aws.String(o.StackSetName), OperationId: aws.String(opID)})
		if err != nil {
			return fmt.Errorf("DescribeStackSetOperation: %w", err)
		}
		st := ""
		reason := ""
		if op.StackSetOperation != nil {
			st = string(op.StackSetOperation.Status)
			reason = aws.ToString(op.StackSetOperation.StatusReason)
		}
		cur, err := r.listInstances(ctx, o.StackSetName, o.Region)
		if err != nil {
			return err
		}
		done := terminal(st)
		snap := Progress{Op: label, OpID: opID, OpStatus: st, Done: done}
		for _, t := range p.Targets {
			is := InstanceStatus{Account: t, Status: "PENDING"}
			if prev, ok := seen[t.ID]; ok {
				is = prev
			}
			if in, ok := cur[t.ID]; ok {
				is.Status, is.Reason = normStatus(in), in.Reason
			} else if deleting && (done && st == "SUCCEEDED" || is.Status != "PENDING") {
				is.Status, is.Reason = "SUCCEEDED", "deleted"
			}
			if done && st != "SUCCEEDED" && (is.Status == "PENDING" || is.Status == "RUNNING") {
				is.Status, is.Reason = "FAILED", orStr(reason, "operation "+st)
			}
			seen[t.ID] = is
			snap.Instances = append(snap.Instances, is)
		}
		sort.Slice(snap.Instances, func(i, j int) bool { return snap.Instances[i].Account.ID < snap.Instances[j].Account.ID })
		progress(snap)
		if done {
			if st != "SUCCEEDED" {
				return fmt.Errorf("operation %s ended %s: %s", opID, st, reason)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.PollEvery):
		}
	}
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func normStatus(in instance) string {
	switch in.Detail {
	case "PENDING", "RUNNING", "SUCCEEDED", "FAILED":
		return in.Detail
	case "":
	default:
		return in.Detail
	}
	switch in.Status {
	case "CURRENT":
		return "SUCCEEDED"
	case "OUTDATED", "INOPERABLE":
		return "FAILED"
	}
	return "RUNNING"
}

// Status lists this tool's StackSet instances (read-only).
func (r *Runner) Status(ctx context.Context, o Options) (string, error) {
	if o.StackSetName == "" {
		o.StackSetName = DefaultStackSetName
	}
	if o.Region == "" {
		o.Region = DefaultRegion
	}
	exists, owned, err := r.describeSet(ctx, o.StackSetName)
	if err != nil {
		return "", err
	}
	if !exists {
		return fmt.Sprintf("StackSet %s does not exist.\n", o.StackSetName), nil
	}
	have, err := r.listInstances(ctx, o.StackSetName, o.Region)
	if err != nil {
		return "", err
	}
	names := map[string]string{}
	if accts, err := r.ListAccounts(ctx); err == nil {
		for _, a := range accts {
			names[a.ID] = a.Name
		}
	}
	ids := make([]string, 0, len(have))
	for id := range have {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	fmt.Fprintf(&b, "StackSet %s (owned by this tool: %v), region %s, %d instance(s)\n", o.StackSetName, owned, o.Region, len(ids))
	for _, id := range ids {
		in := have[id]
		fmt.Fprintf(&b, "  %-12s %-24s %-10s %-10s %s\n", id, names[id], normStatus(in), in.Status, in.Reason)
	}
	return b.String(), nil
}
