# asearch

Bubble Tea TUI for running read-mostly operations across many AWS accounts.
First use case: "which of my ~70 accounts owns access key AKIA…?"

## Decision: TUI, not an agent
Cross-account lookups are deterministic; keep them fast and auditable. Claude
agents are used to *build* this (see work packages), not to run it.

## Goal: open-ended platform
The TUI is a generic shell for "pick accounts → pick a module → fill params → see
streaming results → drill down / act". It must contain ZERO knowledge of any specific
module. keyfinder is just the first plugin; `inventory` (IAM users report) exists to prove
the shell is generic. New features = a new package under `internal/modules/` + one import.

## Layout
- `internal/awsx`    — account discovery + per-account aws.Config (contract in types.go)
- `internal/fanout`  — bounded-concurrency per-account runner, streams results
- `internal/module`  — Module contract + registry (contract in module.go)
- `internal/modules/keyfinder` — first module
- `internal/tui`     — Bubble Tea app; renders ANY Module from its contract
- `internal/setup`   — the ONLY write-capable package (StackSet deploy of the read-only role); locked by default
- `internal/setupapi` — AWS-free contract (interface + session lock) between search/TUI code and `internal/setup`
- `internal/modules/setupmod` — the "Setup" screen (`:setup`), talks to `setupapi.Service` only
- `cmd/asearch`      — main (`setup` and `report` subcommands); flags `--profile`, `--role` (default OrganizationAccountAccessRole)

## Rules
- Contracts in `awsx/types.go` and `module/module.go` are FROZEN. If you need a
  change, stop and report instead of editing them.
- Each agent edits only its own package. No cross-package edits.
- Search is read-only: every package except `internal/setup` may only make List/Describe/Get calls
  (`internal/readonly` guard; it skips exactly `internal/setup`, asserted by `exempt_test.go`, which also
  checks that no other package references the CloudFormation write operations or imports `internal/setup`
  except `cmd/asearch/setup_cmd.go`).
- The only write feature is Setup (`asearch setup ...` / `:setup`), which deploys `deploy/readonly-role.yaml`
  through a service-managed StackSet. `internal/setup/guard_test.go` allows only CloudFormation
  CreateStackSet, UpdateStackSet, CreateStackInstances, DeleteStackInstances, DeleteStackSet, CreateStack,
  UpdateStack, DeleteStack, ValidateTemplate plus List/Describe/Get, Organizations List/Describe only
  (no EnableAWSServiceAccess: the tool prints that command), and no other AWS service import.
- Setup is LOCKED by default: plan/status are read-only; apply/remove refuse until the in-memory session
  lock is opened (`:unlock-setup` in the TUI, `--allow-setup` on the CLI; header shows a red WRITE UNLOCKED
  badge). The lock is never persisted. Even unlocked: preview, then a typed confirmation (number of target
  accounts) unless `--yes`. `report` refuses the Setup category and cannot reach the write path.
- Never log or persist credentials. Errors per account must not abort a run.
- Tests: use small interfaces/fakes for AWS clients; `go build ./... && go vet ./... && go test ./...` must pass.

## Work packages (parallel)
1. **awsx**: `OrgSource` (organizations:ListAccounts, paginated, ACTIVE only), `ProfileSource`
   (parse ~/.aws/config profiles), `RoleConfigFactory` (assume `arn:aws:iam::<id>:role/<role>` via
   stscreds, cache per account). Plus `fanout.Run(ctx, accounts, concurrency, fn)` in `internal/fanout`.
2. **keyfinder**: Module. Step 1: `sts:GetAccessKeyInfo` → owning account ID (fast path, needs no
   cross-account access). Step 2 (option `deep=true` or fast path fails): fan-out
   `iam:GetAccessKeyLastUsed` per account; NoSuchEntity = not here. On hit, also ListUsers/
   ListAccessKeys to report user name, status, created, last used. Columns: Account, ID, User, Status, LastUsed.
3. **tui**: Bubble Tea app: account picker (multi-select, filter) → module list → param form →
   streaming results table with per-account errors and progress count. Generic over Module.
   Keys: `/` filter, space select, enter run, esc back, q quit. Use a fake Module to develop against.
4. **inventory + accounts modules** (`internal/modules/inventory`): two small read-only modules unrelated
   to keys: `iam-users` (users, MFA enabled?, key count, oldest key age) and `accounts` (list selected
   accounts). Purpose: validate the Module contract is generic. Include Detail text on rows.
5. **main + integration** (after 1–3): wire cmd/asearch, flags, blank-import modules, smoke test.

## v2: stay-in-the-TUI platform (current work)
- `internal/settings`: persistent prefs (profile, role, source, regions, concurrency, selected accounts,
  last params per module, recents, favorites). Frozen contract; file is ~/.config/asearch/settings.json.
- `awsx.Env` now has `Regions` and `Concurrency`. Multi-region modules use `awsx.ResolveRegions(ctx, env)`
  then `fanout.RunRegional(ctx, accounts, regions, concurrency, fn)`; set the region on the config with
  `awsx.WithRegion(cfg, region)`. Put Region in a result column.
- The TUI must let the user change EVERYTHING without restarting: profile, role, account source, regions,
  concurrency, refresh accounts; changes persist via settings.Store and rebuild the session.
- Search modules auto-detect input type (e.g. i-xxxx = instance ID, dotted quad = IP, otherwise name substring).

## v2 work packages
A. awsx: real ResolveRegions (cache), ListProfiles, CallerIdentity, Source caching.
B. tui: settings screen, command palette, remembered params/selection, export, status bar, session rebuild.
C. ec2search module (instance ID / Name tag / IP incl. public, private, EIP, ENI) across accounts x regions.
D. finders: s3 bucket search, IAM user/role search (all accounts).

## Writing a module (the rules every module follows)
1. Build on `internal/scan` (`scan.Run`). It resolves regions, assumes roles (`env.Configs`), skips regions
   an account hasn't enabled, turns failures into visible error rows, warns when the region lookup fell
   back, handles cancellation and ALWAYS ends with a Summary row. Set `Options.Global` for global services
   (IAM, S3 listing, Route 53, CloudFront, Organizations). Modules that need no per-account fan-out
   (Organizations calls against the management account) may call the SDK once with `env.Base`.
2. Columns: regional modules use column 0 = Account, column 1 = Region (scan fills them if left empty);
   global modules column 0 = Account. Column count is fixed per module, never per param.
3. Tiny AWS client interface per service (only the read calls used) + an injectable constructor field so
   tests use fakes. No real AWS calls in tests.
4. READ-ONLY: only List*/Describe*/Get* SDK calls. Never read data or secrets (no GetSecretValue,
   GetParameter, S3 GetObject, DynamoDB Scan/Query, SQS ReceiveMessage). The AST guard in
   `internal/readonly` enforces this; don't write the literals Actioner, Destructive or `.Do(`.
5. Follow ALL pagination. Tolerate denied sub-calls (show `n/a` and keep the row) rather than dropping rows.
6. Every row gets a multi-line `Detail`. Use `scan.Contains` for case-insensitive substring matches.
7. Params: optional `query` substring where it makes sense; invalid param values make `Run` return an error.
8. Register with `module.Register` in `init()`; the wiring import in cmd/asearch is done by the maintainer.
9. Never run `go mod tidy`; SDK service modules are pre-fetched in go.mod.
