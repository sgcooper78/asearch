package setup

import (
	"fmt"
	"strings"
)

// Render formats the plan as the preview shown before any confirmation.
func (p *Plan) Render() string {
	var b strings.Builder
	o := p.Opts
	b.WriteString("DRY RUN / PREVIEW: nothing has been written\n\n")
	fmt.Fprintf(&b, "Action        %s\n", o.Action)
	fmt.Fprintf(&b, "Template      %s\n", TemplateName)
	fmt.Fprintf(&b, "Template hash sha256:%s\n", p.TemplateHash)
	if o.Action == ActionMgmtStack {
		fmt.Fprintf(&b, "Stack name    %s\n", p.StackName())
	} else {
		fmt.Fprintf(&b, "StackSet      %s (SERVICE_MANAGED)\n", o.StackSetName)
	}
	fmt.Fprintf(&b, "Region        %s (IAM is global; one region is enough)\n", o.Region)
	if p.Scope.CallerAccountID != "" {
		fmt.Fprintf(&b, "Caller        %s\n", p.Scope)
	}
	if len(p.Params) > 0 {
		b.WriteString("Parameters\n")
		for _, kv := range p.Params {
			fmt.Fprintf(&b, "  %s = %s\n", kv[0], kv[1])
		}
	}
	if p.TargetOU != "" {
		fmt.Fprintf(&b, "Target scope  %s (intersected with the account list below)\n", p.TargetOU)
	}
	fmt.Fprintf(&b, "\nTarget accounts (%d)\n", len(p.Targets))
	for _, a := range p.Targets {
		fmt.Fprintf(&b, "  %s  %s\n", a.ID, a.Name)
	}
	if len(p.Skipped) > 0 {
		fmt.Fprintf(&b, "\nSkipped (%d)\n", len(p.Skipped))
		for _, s := range p.Skipped {
			fmt.Fprintf(&b, "  %s  %s  - %s\n", s.Account.ID, s.Account.Name, s.Reason)
		}
	}
	b.WriteString("\nAWS write calls that WOULD be made\n")
	if len(p.WriteCalls) == 0 {
		b.WriteString("  none (nothing to do)\n")
	}
	for _, c := range p.WriteCalls {
		fmt.Fprintf(&b, "  %s\n", c)
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(&b, "\nWARNING: %s\n", w)
	}
	for _, bl := range p.Blockers {
		fmt.Fprintf(&b, "\nBLOCKED: %s\n", bl)
	}
	if len(p.Blockers) == 0 && p.Writes() {
		fmt.Fprintf(&b, "\nWrites are locked until unlocked (:unlock-setup / --allow-setup).\nTo proceed type %q at the prompt, or pass --yes.\n", p.ConfirmPhrase())
	}
	return b.String()
}
