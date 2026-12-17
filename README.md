# asearch

A read-only terminal UI (and headless `report` command) for searching AWS
accounts: find an EC2 instance by IP, who owns an access key, which buckets
or roles match a name, and so on, across every account you can reach.

## Two scopes, auto-detected

| Scope | When | What is searched |
|-------|------|------------------|
| **org** | Credentials of the organization's management account, or a delegated administrator that may call `organizations:ListAccounts` | All ACTIVE member accounts. Each is reached by assuming `--role` (default `OrganizationAccountAccessRole`); the caller's own account uses your credentials directly. |
| **account** | Anything else: a member account, a standalone account, or no Organizations permissions | Only the account you are signed into, using your credentials as-is. |

With the default `--source auto`, asearch calls `sts:GetCallerIdentity`, then
`organizations:DescribeOrganization` (and `ListAccounts` with a page size of 1
if you are not the management account). Management account or a successful
`ListAccounts` selects **org**; "not in an organization", access denied or any
other error selects **account**. Missing Organizations access never fails
startup. The header shows the resolved mode.

## Install

Pick your platform, copy the commands, and you're done. The binaries are on the
[releases page](https://github.com/sgcooper78/asearch/releases/latest).

You also need AWS credentials in your environment, for example
`aws sso login --profile prod` or exported `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.

### macOS

```bash
# Apple Silicon (M1/M2/M3/M4). On an Intel Mac, use asearch-darwin-amd64 instead.
curl -L -o asearch https://github.com/sgcooper78/asearch/releases/latest/download/asearch-darwin-arm64
chmod +x asearch
xattr -d com.apple.quarantine asearch 2>/dev/null   # the binary is unsigned
sudo mv asearch /usr/local/bin/
asearch
```

### Linux

```bash
# x86-64. On ARM (Raspberry Pi, Graviton), use asearch-linux-arm64 instead.
curl -L -o asearch https://github.com/sgcooper78/asearch/releases/latest/download/asearch-linux-amd64
chmod +x asearch
sudo mv asearch /usr/local/bin/
asearch
```

### Windows (PowerShell)

```powershell
# x86-64. On ARM, use asearch-windows-arm64.exe instead.
Invoke-WebRequest -Uri https://github.com/sgcooper78/asearch/releases/latest/download/asearch-windows-amd64.exe -OutFile asearch.exe
.\asearch.exe
```

Move `asearch.exe` to a folder on your `PATH` to run it from anywhere.

### With Go

```bash
go install github.com/sgcooper78/asearch/cmd/asearch@latest
```

Each release also has a `checksums.txt` (SHA-256) if you want to verify the download.

## Quick start

```
go run ./cmd/asearch                      # TUI, auto-detect scope
go run ./cmd/asearch --account            # force the signed-in account only
go run ./cmd/asearch --profile prod --org # use a profile, require org scope
go run ./cmd/asearch report -list         # list modules
go run ./cmd/asearch report -module ec2-inventory -out ./out
```

`report` uses the same scope resolution, prints the resolved mode on stderr and
writes CSV files to `-out`. Other `report` flags: `-accounts id,name,...|all`,
`-param key=value` (repeatable).

## Flags

- `--profile NAME` base AWS profile (default credential chain if omitted)
- `--role NAME` role assumed in member accounts
- `--source auto|org|account|profiles` where accounts come from
  (`profiles` lists the profiles in `~/.aws/config`)
- `--account` shorthand for `--source account`; `--org` shorthand for `--source org`
- `--save` persist the above to the settings file (otherwise they apply to this run only)

`--source org` with credentials that cannot list accounts is an error that
suggests `--account`.

## Settings

`~/.config/asearch/settings.json` (or `$XDG_CONFIG_HOME/asearch/settings.json`),
mode 0600. It stores preferences only (profile, role, source, regions,
concurrency, selected accounts, last parameters, favorites), never credentials.
Fresh installs default to `source: auto`; an unknown value is treated as `auto`
with a warning. Everything can also be changed inside the TUI.

## Read-only guarantee

Search is read-only: modules, the TUI, `report`, fan-out and scanning only call
`List*`, `Describe*` and `Get*` APIs and never read data or secrets. An AST guard
test (`go test ./internal/readonly`) fails the build if any package other than
`internal/setup` calls anything else. The single write feature is Setup (below),
which is locked by default.

## Deploying the role

`asearch` can deploy its read-only role (`AwsMgmtTuiReadOnly`, template in
`deploy/readonly-role.yaml`) to member accounts with a service-managed StackSet.
This is the only feature that writes to AWS and it is **locked by default**.

```
asearch setup coverage                              # every org account: DEPLOYED / MISSING / FAILED (read-only)
asearch setup plan   [--accounts a,b | --ou ou-xxxx-xxxxxxxx] [--exclude a,b] [--pilot N] [--region us-east-1]
asearch setup status
asearch setup apply  --allow-setup [--yes] ...      # preview, then type the number of target accounts
asearch setup remove --allow-setup [--yes] [--delete-stackset] ...
asearch setup plan --mgmt-stack                     # separate plain stack for the management account
```

In the TUI use `:setup` (category "Setup" on Home); it opens on **coverage**, which lists every account and whether it has the role, then you extend to the MISSING ones with `action=apply` (try `pilot=N` first). plan/status are always
read-only. To apply or remove, type `:unlock-setup` (in memory only, shown as a red
WRITE UNLOCKED badge, gone when the app exits), run once to see the preview, then
enter the shown account count in "Confirm" and run again. Preflight checks that you
are in the management account, that StackSets trusted access is enabled (if not it
stops and prints the `aws organizations enable-aws-service-access` command, it never
runs it), and that the template validates; accounts that already have an instance
are skipped. Warnings cover GovCloud (use `--trust-pattern`
with an `arn:aws-us-gov:` pattern). `remove` only deletes stack instances of the
StackSet this tool created (tagged `ManagedBy=awsmgmt-setup`).

## Adding a module

Modules live under `internal/modules/` and register themselves in `init()`; the
TUI knows nothing about specific modules. See the "Writing a module" section of
[ARCHITECTURE.md](ARCHITECTURE.md) for the rules, then add a blank import in
`cmd/asearch/main.go`.

## Development

```
gofmt -l . && go build ./... && go vet ./... && go test -race ./...
```
