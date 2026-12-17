# Read-only role for asearch

Template: `readonly-role.yaml` creates `AwsMgmtTuiReadOnly` in an account.
Search in asearch stays read-only. The only write feature is `asearch setup`
(or `:setup` in the TUI), which can deploy this template as a StackSet; it is
locked by default (`--allow-setup` / `:unlock-setup`), previews first and needs a
typed confirmation. See "Deploying the role" in the top-level README. The embedded
copy lives in `internal/setup/readonly-role.yaml` and a test keeps it identical to
this file, so edit both together. You can also deploy it yourself as below.

Prerequisite (once, from the management account): enable trusted access for
service-managed StackSets:
  aws organizations enable-aws-service-access --service-principal member.org.stacksets.cloudformation.amazonaws.com
(or use "Enable trusted access" on the StackSets page). Try one account or OU first.

If your org uses AFT, prefer adding this template to the AFT global account
customizations so it stays in code and applies to new accounts. Use the StackSet
for a quick first rollout or accounts AFT does not manage.

Deploy to all member accounts (from the management account):
  aws cloudformation create-stack-set --stack-set-name AwsMgmtTuiReadOnly \
    --template-body file://readonly-role.yaml --capabilities CAPABILITY_NAMED_IAM \
    --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
    --parameters ParameterKey=ManagementAccountId,ParameterValue=<mgmt-account-id>
  aws cloudformation create-stack-instances --stack-set-name AwsMgmtTuiReadOnly \
    --deployment-targets OrganizationalUnitIds=<root-ou-id> --regions us-east-1

Service-managed StackSets skip the management account itself; create a normal
stack from the same template there.

Then in the TUI: `:role AwsMgmtTuiReadOnly`, run Access check with sample=5.
