# Using Ladyshell

Ladyshell prepares and executes tasks in OpenShell sandboxes. It checks source
selection, runtime identity, ownership, provider and effective policy before
execution. Ladybom's static inventory grants no network or installation rights.
Git credentials, signing keys and publication authority stay on the host.

Use `ladyshell help COMMAND [SUBCOMMAND]` for exact syntax, or add `--help`
to a command. Help does not load configuration, credentials or sandbox state.
`--version` prints the installed version. The retired `artifact` command provides
local help through `ladyshell help artifact`, `ladyshell artifact --help` or
`ladyshell artifact -h`. Other invocations exit with status 2 and guidance to use
`ladyboot` directly; they never start an external executable.

## First run

1. Prepare the [native tools and trusted resources](#prerequisites).
2. [Create an offline environment](#create-an-environment) for your project
   using private state and an existing OpenShell gateway and workspace.
   Review the network grants between `plan` and `apply`.
3. [Run and retain work](#run-inspect-and-recover-work) using that same state
   directory. Start with `status`, then a configured `check` or explicit `run`.

The [glossary](#glossary) explains the configuration terms. For an inventory
without a sandbox, start with [Ladybom](../crates/ladybom-cli/README.md).

## Prerequisites

Use the [build instructions](development.md) from the Lady repository root.
The native environment requires Linux, Nix, Bubblewrap (`bwrap`), `prlimit`,
OpenShell and a configured gateway. Only online missions need a model provider.
The current CS backend requires a local Docker daemon with a Unix socket.
Remote gateways, other Docker transports and WASI need separate qualification.
Keep the host Docker socket, Nix daemon and raw credentials out of the sandbox.

```sh
cargo build -p ladyshell-cli --locked
export PATH="$PWD/target/debug:$PATH"
nix --extra-experimental-features 'nix-command flakes' build \
  path:./nix#nickel --no-link --no-update-lock-file --no-write-lock-file
ladyshell help
ladyshell help apply
```

`--resources` selects trusted distribution inputs, normally the Lady root.
Keep `config/`, `nix/` and `crates/ladyshell/resources/audit/` together. Native auditing also
requires the runtime workspace sources, manifests, license and `Cargo.lock`.
Installing the CLI alone does not install this complete resource tree.
The audit bundle now resides inside the Ladyshell crate. Upgrading an older
resource tree changes its recorded paths: run `lock → plan → apply` explicitly
with the selected new resources. Existing receipts and retained states are not
automatically migrated; preserve the old resource tree for their reproduction.
`lock` resolves the prepared evaluator offline; it does not build the evaluator
or an image automatically. Refused isolation never falls back to host execution.

## Create an environment

Choose absolute paths without symlink components. Keep private state outside
the project. Set the actual gateway and workspace names in the config.
The Python check below runs offline. Both Codex executables are still required
to build the native image. This mission has no provider or network grants.

For a Python project with a `src/` directory, save this configuration as
`.sandbox/sandbox.ncl`.

```nickel
{
  schema_version = 1,
  name = "example-dev",
  sources = { include = ["src"], exclude = [] },
  tools = { python = { version = "3.12.16" } },
  missions.dev = {
    tools = ["python"], include = [], depends_on = [],
    checks = [["python", "-m", "compileall", "src"]],
  },
  sandbox = {
    gateway = "openshell", workspace = "default", mode = "offline",
  },
}
```

Only `.ncl` files beneath the config directory are exposed to the confined
Nickel evaluator. Absolute host imports, symlink inputs and omitted cache paths
are refused. Tool versions must exist in the selected recipes. The current Rust
selection is 1.99.1 (Cargo 1.99.1); adding a tool does not
allow downloading its dependencies. See [dependency preparation](dependencies.md).

`lock`, `plan` and `apply` share these options:

| Option | Meaning |
| --- | --- |
| `--config FILE` | Required Nickel configuration; its directory bounds evaluator imports. |
| `--project DIR` | Required host checkout from which the configured sources are selected. |
| `--state DIR` | Required private directory for this environment's state, exports and recovery records. Reuse it for later commands. |
| `--resources DIR` | Required trusted Lady resource tree described above. |
| `--codex FILE`, `--codex-code-mode-host FILE` | Both required; native executables whose identities enter the lock. |
| `--mission NAME` | Select a configured mission; defaults to `dev`. |
| `--lock FILE` | Override the lock location. Otherwise `sandbox.ncl` with mission `dev` uses sibling `sandbox.dev.lock.json`. `lock` writes it; `plan` and `apply` verify it. |
| `--ladybom FILE` | Optional Ladybom JSON inventory, verified against the independently selected sources and bound into the lock. Use the same input throughout preparation. |

Set the two Codex paths to actual native ELF files, not wrapper scripts or links:

```sh
LADY_ROOT="$PWD"
PROJECT_DIR=/absolute/project
STATE_DIR=/absolute/private/project-state
CODEX_BINARY=/absolute/tools/codex
CODEX_HOST_BINARY=/absolute/tools/codex-code-mode-host
CONFIG="$PROJECT_DIR/.sandbox/sandbox.ncl"
LOCK=/absolute/private/project.dev.lock.json

ladyshell lock --config "$CONFIG" --project "$PROJECT_DIR" \
  --state "$STATE_DIR" --resources "$LADY_ROOT" --mission dev \
  --codex "$CODEX_BINARY" --codex-code-mode-host "$CODEX_HOST_BINARY" --lock "$LOCK"
ladyshell plan --explain --config "$CONFIG" --project "$PROJECT_DIR" \
  --state "$STATE_DIR" --resources "$LADY_ROOT" --mission dev \
  --codex "$CODEX_BINARY" --codex-code-mode-host "$CODEX_HOST_BINARY" --lock "$LOCK"
```

Check that the plan shows `offline` and `No network grants`. Resolve any
blockers before applying the plan. To use Codex online, first review
[mission network access](#mission-network-access).

```sh
ladyshell apply --config "$CONFIG" --project "$PROJECT_DIR" \
  --state "$STATE_DIR" --resources "$LADY_ROOT" --mission dev \
  --codex "$CODEX_BINARY" --codex-code-mode-host "$CODEX_HOST_BINARY" --lock "$LOCK"
```

`lock` binds configuration, recipes and binary identities. It grants no
permission to execute. With `--ladybom`, Ladyshell also reads the project
to verify the supplied report against an independent source snapshot.
`apply` requires a valid plan, builds the image, creates the sandbox and verifies
its effective policy before publishing state. Changed inputs require explicit
reconciliation; existing states are never silently migrated.

### Review planned access

Ladyshell 0.4.0 introduced `plan --explain`, the plain text view used above.

Read the status and actions first. A blocked plan still exits with status
2. The view shows explicit requests and their justifications, followed by
the network rules for the selected profile. A narrower route replaces
part of a previous wildcard rule. If the previous scope is unknown, review
each requested route. The plan cannot tell you which requests were sent.

For an inference-only mission, check the files reserved for offline tests
and the configured request limit. This limit describes a new sandbox.
It does not tell you how many requests remain on an existing one.

Planning still checks current inputs and writes the usual JSON files,
including `plan.json`. Omit `--explain` for JSON on standard output.
Keep both views on the host. They can include private file names.

<a id="mission-network-access-checkout-only"></a>

### Mission network access

**Ladyshell 0.5.0 requires `sandbox.mode` in every configuration.** Choose
`offline` for local checks or `inference-only` for the three model routes below.
Choose `provider` only if you intend to give Codex and its descendants full
REST access to all three listed hosts. Supplying a provider name alone fails.

The 0.4.0 CLI defaults to broad access if you supply a provider and
omit both network selectors. Before upgrading, use the matching old CLI and
resources to export any work you need with `sync`. Preserve the old state and
lock. Select a mode and run `lock`, `plan --explain` and `apply` with a fresh
state directory and lock path. Old provider states lack an explicit mode and
cannot be used for execution with 0.5.0.

For an inference-only mission, replace both the `sandbox` and `missions.dev`
entries in the first example with the following fields. Select your static
provider and keep `src` in `sources.include`. The online project starts empty.
The host reserves one file for offline checks. The sample digest covers
exactly `VALUE = 42` and a trailing LF.
For your own file, review its contents before copying the lowercase digest
from `sha256sum src/value.py`. Set `executable` to true if any execute bit is set.

```nickel
sandbox = {
  gateway = "openshell", workspace = "default", mode = "inference-only",
  provider = "your-provider",
},
missions.dev = {
  network = "inference-only",
  inference = {
    files = {
      "src/value.py" = {
        sha256 = "09cbf5ae13a643a9b023da1035c60c5018731d5d9633a86d61b19b4e3f3aa7eb",
        executable = false,
      },
    },
    check_requests = 2,
  },
  tools = ["python"], include = [], depends_on = [], checks = [],
},
missions.verify = {
  network = "offline",
  tools = [], include = [], depends_on = ["dev"],
  checks = [["python", "-m", "unittest"]],
},
```

Every inference-only mission needs its own `inference` record. Keep the
configuration and lock under host control. Review changes to both. Use
`files = {}` to check just the online edits. Each entry must name a
regular file in the underlying source selection. Directories, symlinks,
excluded paths and mismatched contents or executable bits are refused.
Inherited source directories cannot add files to this list. In this example,
the separate offline `verify` mission still selects all of `src`.

The host checks the pins at build time and again for each live check. It
keeps those files out of the image and combines them with the online edits
only in a private, temporary directory for the offline verifier. Any edit
at a pinned path, including a file/directory conflict, stops verification.
For example, the model can propose a new module while the host keeps its
tests private. Use a separate offline mission to edit the pinned files.
Agent audits and continuous source refresh cannot use private check inputs.
Inference images cannot use source-based dependency preparation.

Keep secrets out of prompts, conversation history and online edits. The
model can send anything it sees through the approved routes. Keep offline
verdicts and completion times on the host. A model that can see them can
test guesses about private inputs. Set `check_requests = 0` to disable requests.

The selected mission sets the source workspace's network policy. For
`inference-only`, Ladyshell runs declared checks, including inherited checks,
in a [separate offline verifier](#offline-check-requests).
An offline mission drops the configured provider and refuses
network requests and agent audits. A mission cannot widen an offline dependency
or an offline sandbox. The fixed broker requires `mode = "offline"` and
forbids mission network overrides.

| Mission `network` | Effective scope |
|---|---|
| Omitted | Inherits the explicit sandbox mode. In `provider` mode, Codex and its descendants have full REST access to `api.openai.com`, `auth.openai.com` and `chatgpt.com` on port 443. |
| `offline` | Empty network grants and empty provider discovery. |
| `inference-only` | Codex can send `GET /backend-api/wham/accounts/check`, `GET /backend-api/codex/models` and `POST /backend-api/codex/responses` to `chatgpt.com:443`. |

The three inference routes are experimental. Use a host-managed static provider
with only the `CODEX_AUTH_ACCESS_TOKEN` credential, no configuration keys and
no additional endpoints. The policy binds the credential to the reviewed
endpoint. OpenShell can also grant access to **child processes** of the
listed binary. Workspace discovery can reveal account metadata. Approved
requests can carry source text. WebSocket upgrades, analytics, plugins and
login or refresh routes are outside this scope. Send project hooks to the
offline verifier.

`chat` and `resume` in inference-only workspaces require
an image-owned Linux launcher and the reviewed static x86-64 Codex ELF.
Image preparation checks that the launcher starts the exact Codex binary
without network access. Chat requests disable shell tools, hooks, plugins
and the code-mode host. Landlock allows execution of the selected Codex file only, including in
descendants. A seccomp filter also blocks descriptor-based execution,
anonymous executable files and process injection calls. If the launcher
cannot install these restrictions the session fails. Tools that depend on
running another program will be unavailable. Ladyshell refuses `shell`,
`run` and retained task execution in this mode. Keep OpenShell gateway
access with the host operator. Anyone who can invoke `openshell sandbox
exec` independently can start a separate, unguarded process.

To upgrade an existing inference-only workspace, preserve the old lock and
export edits with `sync`. Add the review record and run `lock` again. Check
`plan.inference.offline_files` for the private paths, `online_files` for an
empty list, and `check_requests` for the request limit. Verify hashes and
executable bits in `plan.desired.sources` and check for
`landlock-codex-only-v1` in `plan.network.requested.interactive`.
Replacement preserves the previous sandbox and its captured export. It
imports no edits. Earlier images may contain the pinned files. Old locks
cannot start guarded sessions, even when the previous pin list was empty.

The [repository canary test](../qualification/egress/README.md#check-project-code-against-an-approved-destination)
measures this distinction. The [real client test](../qualification/egress/CODEX.md)
uses synthetic HTTPS and credentials. It does not qualify a production
model account or a complete interactive session.

Regenerate older native locks with `lock`, inspect `plan.network` for the
provider, descendants, added and removed operations, then explicitly apply
the reviewed plan. An unknown previous scope requires review. A changed
environment retains the prior sandbox. Admission records the requested and
effective policy digests, runtime generation and observation interval.
Admission alone leaves traffic counts unknown.

<a id="offline-check-requests-checkout-only"></a>

### Offline check requests

For an inference-only workspace, `ladyshell check --state "$STATE_DIR"`
captures online edits, adds the pinned host inputs and runs the declared
commands in a fresh offline OpenShell sandbox with the same image. The verifier requires mandatory Landlock and empty network
and provider grants. It compares file contents and executable bits before
and after each check. Direct build output outside the project directory.
The host retains the export of online edits without updating `last_sync`,
changing the checkout or publishing. With private inputs, Ladyshell discards
the combined tree and its receipts after checking. They cannot authorize
publication of the online edits. Retained-export publication checks apply
only to the exported files. A verifier failure stops the check.

For agent requests, run a trusted controller with a fixed state directory.
Expose only the input and reply streams of this command.

```sh
printf 'check\n' | ladyshell check-request --state "$STATE_DIR"
```

The controller accepts exactly `check`, a newline and EOF within five
seconds. It records a signal and returns `SENT` plus a newline with exit
status 0. A refusal returns `FAIL` plus a newline with status 1. Treat any
other outcome as failure. The command never runs a verifier. Its reply
cannot tell the caller whether a test passed. The Rust interface is
[`ladyshell::check::request`](../crates/ladyshell/src/check.rs).

After the interactive session ends, claim one signal on the host. The
verifier checks the edits present **when the host claims the request**.
Use a host-owned checks-only policy outside the checkout. For example, a
prepared Python image can use this file.

```json
{"schema_version":1,"checks":{"commands":[["python","-B","-m","unittest"]],"timeout":60}}
```

```sh
ladyshell check-pending --state "$STATE_DIR" --policy "$CHECKS"
```

For a prepared [nested Firecracker image](../qualification/jailer/README.md#single-use-offline-checks),
use the independently reviewed manifest digest. This selects the check
built into that image. It cannot fall back to OpenShell.

```sh
ladyshell check-pending --state "$STATE_DIR" \
  --firecracker "$VM_MANIFEST" --sha256 "$REVIEWED_SHA256"
```

Only the host receives `PASS` or `FAIL` and status 0 or 1. Keep that command,
its completion time, logs, receipts, publication commands and gateway access
private. Schedule future sessions independently of results. An operator who
sends a verdict back or restarts sessions only on failures can disclose
private inputs. Ordinary dispatch leaves CPU and disk timing shared.
Ladyshell 0.3.0 offers [isolated dispatch](../qualification/timing/README.md).
Local mode stops the online workload and its network supervisor before
adding private files. Residual timing signals can survive the restart.
When inputs require protection against hardware timing attacks, keep
private checks off the source machine. Dedicated mode sends public edits
to a separately provisioned Firecracker verifier. It requires independently
verified physical placement and authenticated transport. Both modes require
explicit review before publishing the frozen export.

Choose `inference.check_requests` from 0 to 32. Malformed frames cost
nothing. Each accepted submission permanently uses one credit even if
the caller misses the reply. The host claims it before verification. An
interruption after claiming or a failed check consumes it. A busy session
prevents claiming. Direct `check` and `publication check-live` also require
the inference session to end. All verifier choices share the sandbox limit.
Restarting a client, changing policy or syncing cannot replenish it.

Keep both `check-budget.json` and `check-claimed.json` in the host build
directory. Only submissions advance the budget. Only the host reads and
advances the claim count. Missing or invalid counters prevent dispatch.
Restoring stale counts can replay work. Older checkouts used a single
counter and synchronous responses. Preserve those states separately and
provision a fresh inference sandbox to use the two-command protocol.

<a id="require-both-openshell-and-firecracker-checkout-only"></a>

### Require both OpenShell and Firecracker

To make publication depend on both jobs, add `checks.appliance` to a
host-owned policy. Replace the sample path and digest with a canonical
manifest outside the project and state, and its independently reviewed
SHA-256. A checks-only policy works with `check-pending --policy` too.

```json
{
  "schema_version": 1,
  "checks": {
    "commands": [["python", "-B", "-m", "unittest"]],
    "timeout": 90,
    "appliance": {
      "manifest": "/srv/lady/appliances/test/vm.json",
      "sha256": "<reviewed 64-character lowercase hex digest>"
    }
  }
}
```

OpenShell runs the listed commands offline. The pinned Firecracker image
runs its own verifier on the same captured bytes and executable bits.
Each job must pass and complete cleanup. The appliance timeout is the
shorter of the host policy timeout and the image limit. Keep the
generation-specific `checks-vm-*.json` beside `checks.json`. Revalidation
requires both records and binds the VM result to the OpenShell runtime,
command results, policy and export. A standalone `check-vm.json` never
authorizes publication. The paired setting cannot be combined with the
external `checks.firecracker` compute driver contract.

<a id="review-network-observations-checkout-only"></a>

### Review network observations

```sh
ladyshell network observe run.json
ladyshell network verify run.json --sha256 "$REPORT_SHA256"
ladyshell network compare before.json after.json
```

These commands read the [qualification report format](../qualification/egress/README.md)
locally. Each input is limited to 4 MiB and 4,096 observations. Compare runs
with matching missions and runtime versions. Check both image IDs, source
revisions, intervals and coverage gaps before interpreting the results.
Each probe name and canary digest must be unique. Comparison checks probe
order, identity, decision, credential use and volume before interpreting
route totals. It flags newly observed writes, destinations and fourfold
increases in known bytes. A missing measurement stays unknown.

For the OpenShell 0.1.10 Docker campaign, pass the SHA-256 printed at capture
time and retained independently of the input file. Only `verify` checks the
[ordered manifest](../crates/ladyshell/src/network/openshell-docker-v1.json),
the consistency of the sandbox generations and the captured bytes. A
`measure` probe may record either outcome. Review those outcomes separately.
Two partial reports can agree. Neither comparison nor a checksum proves
host authenticity. Reports never change an allowlist or a lock.

### Offline native workloads

For local checks and experiments that need no model, explicitly select
`sandbox.mode = "offline"` and omit `sandbox.provider`:

```nickel
sandbox = { gateway = "openshell", workspace = "default", mode = "offline" },
```

This mode uses the ordinary native image and `lock → plan → apply` flow. Its
policy contains no network allow rules and retains mandatory Landlock and the
native filesystem/process restrictions. Creation disables automatic providers
and attaches none; publication and execution verify that provider discovery is
complete and empty. Network permission requests, a configured provider and agent
audits are refused. `run`, `check` and `shell` work; `chat` and session `resume`
are refused before reading host model credentials. Online missions require a
provider. Mode changes require a new lock and reviewed plan.

The native image recipe still includes Codex executables, so its two ELF paths
remain required lock/build inputs even in offline mode. Their presence grants
no network or provider access. Dependency acquisition remains a separate explicit
host preparation step; the offline workload cannot download dependencies.

### Cold preparation and interrupted apply

Native sandbox creation allows up to 15 minutes for OpenShell's cold image/disk
preparation. After the create command returns or times out, readiness polling
allows up to another 15 minutes (plus a bounded in-flight observation). A command
timeout does not cancel gateway preparation. Repeat the same `apply` inputs to
observe the original journaled name and owner; once observed, the resource ID
must also remain identical. A foreign owner, replacement ID, rejected admission or terminal phase is
refused; Ready requires accepted configuration admission, and no environment is published before effective-policy validation.

Provider availability and local build/policy inputs are checked before creation
intent is written. A failure to start the CLI clears that intent because no
submission occurred. After an uncertain submission,
recovery observes that exact resource without submitting creation again, even
if it is temporarily absent. If the gateway never accepted the operation, inspect
its diagnostics and retain the original journal; use a separately selected new
state directory for a new operation. Do not delete journals to force a retry.
Existing journals without the new intent field keep their previous recovery
behavior and can adopt their original named resource.

## Run, inspect and recover work

```sh
ladyshell status --state "$STATE_DIR"
ladyshell run --state "$STATE_DIR" -- python -m compileall src
ladyshell check --state "$STATE_DIR"
ladyshell shell --state "$STATE_DIR"
ladyshell chat --state "$STATE_DIR"
ladyshell resume --state "$STATE_DIR"
ladyshell sync --state "$STATE_DIR" --dry-run
ladyshell sync --state "$STATE_DIR"
ladyshell sync --state "$STATE_DIR" --export
```

`check` uses the checks retained by `apply` and stops at the first failure.
An empty check list is refused. Offline and provider workspaces
preserve command output and exit status. An inference-only
workspace uses an offline verifier and suppresses command output.
Only offline and provider workspaces accept `shell` and `run`.
The latter passes arguments after `--` directly to OpenShell in
`/sandbox/workspace/project`. Its timeout is 300 seconds by default, with
`--timeout` accepting 1–86400 seconds. Sessions
hold a lease that blocks environment mutation. Provider credentials remain in
the gateway; the agent receives an opaque reference and account routing identity.

`status`, `check`, `run`, `shell`, `chat` and `resume` require `--state DIR`.
`shell` opens an interactive shell, `chat` starts Codex and `resume` opens its
session-resumption flow. The last three take no trailing program arguments.
Only `run` takes `--timeout`; `check` selects the retained mission checks without
a command argument.

`sync` applies nonconflicting changes to the host checkout by default. `--export`
only retains an export; `--json` selects machine output. `--dry-run` leaves the
checkout unchanged but writes an export and updates `last_sync`. Source changes
are compared against the common base; different concurrent edits refuse the
application rather than guessing a merge. Existing host modes are preserved.
For `sync` alone, omitting `--state` selects the sandbox associated with the
current project. `--dry-run` and `--export` are mutually exclusive.

Exports and pre-change backups remain in the private state. An interrupted
checkout application leaves `checkout-pending.json`; repeat `sync` to recover
it, even if the sandbox is unavailable. Do not remove journals to bypass refusal.
Publication is atomic per file, not across the entire checkout; avoid concurrent
host edits. Git metadata, excluded paths, links and special files are not
exported. Exclusions are not a complete secret detector: independently select
safe source contents. Limits are 5,000 files, 16 MiB per file and 256 MiB total.

```sh
ladyshell run --state "$STATE_DIR" --sync --timeout 600 -- python experiment.py
```

`--sync` also works with `shell`, `chat` and `resume`. Success exports and applies
changes; a failed command retains an export without applying it. The experiment
is never retried automatically. A pre-existing pending checkout operation needs
explicit recovery first. Manual sync never stages or commits Git changes.
`--cleanup` on `run`, `shell`, `chat` or `resume` requires `--sync` and requests
export and deletion of the owned sandbox after the session finishes, including
after a failed command. Retained state and exports remain available. Leave it
unset when you intend to continue using the environment.

For fixed host-approved commands with reconnectable history and output,
see [retained OpenShell execution](retained-execution.md).

## Continuous Sandboxing

CS replaces source while retaining a compatible environment and caches.
Processes and conversation memory do not survive checkpoints. Begin with the
current native `lock → plan → apply` flow, then enroll the state:

```sh
ladyshell cs init --state "$STATE_DIR" --task task-123
ladyshell cs checkpoint --state "$STATE_DIR" --attempt checkpoint-1 --epoch 0
ladyshell cs status --state "$STATE_DIR"
```

`cs init` requires the stable `--task` identifier. `checkpoint` requires a unique
`--attempt` for a new operation and the current `--epoch` from `cs status`;
reuse that attempt only to recover the same operation. `cs status`, `resume`
and `replace` all require `--state`; `resume` also requires the acknowledged
`--epoch`. These generation checks prevent a stale session from resuming work.

Finish managed sessions before checkpointing. The checkpoint retains exports
before and after stop/start, terminates old writers and fences execution.
Reconcile the retained export on the host. Keep `.git`, `.jj`, secrets and
host sockets outside the next source tree. Create a context file outside it:

```json
{
  "objective": "Continue after upstream changes",
  "upstream_commit": "host-selected-revision",
  "next_steps": ["Preserve both intended behaviors", "Run declared checks"]
}
```

Select the full candidate and reviewed lock with the same environment inputs:

```sh
ladyshell cs refresh --state "$STATE_DIR" --attempt refresh-1 \
  --config "$CONFIG" --project /absolute/candidate --resources "$LADY_ROOT" \
  --codex "$CODEX_BINARY" --codex-code-mode-host "$CODEX_HOST_BINARY" \
  --lock "$LOCK" --context /absolute/private/context.json
# If the returned phase is refreshed, use its acknowledged epoch:
ladyshell cs resume --state "$STATE_DIR" --epoch 1
# If it is replacement_required:
ladyshell cs replace --state "$STATE_DIR"
```

`cs refresh` uses all the preparation options in the table above, plus required
`--attempt` and `--context FILE`. Here `--project` selects the complete next
source tree. `reconcile-checkpoint` requires both `--before-tree` and
`--after-tree` hashes from the retained discrepancy, never guessed values.

Replacement creates and verifies a fresh owned sandbox, advances the epoch and
retires the recorded old instance. Interrupted retirement blocks execution;
repeat the same command to recover. Retry checkpoint/refresh with the same
attempt and exact inputs. If sources changed during stop/start, inspect both
exports before `cs reconcile-checkpoint --state STATE --before-tree HASH --after-tree HASH`.
That acknowledgement does not replace the separate candidate/context selection.

Context is bounded to 256 KiB and grants no authority. Agents read
`/sandbox/workspace/.ladyshell-cs/context.json`; chat/resume use this explicit
handoff. Incomplete dependency analysis refuses warm replacement. Current limits:
regular source files, no explicit source exclusions in this profile, at most
32 handoffs per incarnation. Native dependency preparation binds full sources,
so changed prepared projects conservatively require a fresh sandbox.

## Catalog and cleanup

```sh
ladyshell list --json
ladyshell manage refresh
ladyshell manage list --project "$PROJECT_DIR"
ladyshell manage show ID
ladyshell manage annotate ID --label team=core --note "Keep this work"
ladyshell manage history ID
ladyshell destroy --state "$STATE_DIR"
ladyshell destroy --all --dry-run
```

`list` reads registered local states without querying OpenShell. `manage` keeps
an explicit SQLite snapshot under `$XDG_STATE_HOME/ladyshell/management`
(or `~/.local/state/ladyshell/management`). Only `refresh` creates it; stale or
missing observations never establish deletion. Labels, notes and reversible
archiving are host metadata. `status` performs the separate provider observation.

All `manage` commands print JSON. `--database FILE` selects another SQLite file
in a private directory and can appear before or after its subcommand:

| Command | Options and selection |
| --- | --- |
| `manage refresh` | Import current local associations into the catalog. No filters. |
| `manage list` | Filter by `--project DIR`, `--status retained\|deletion-pending\|deleted`, or `--label KEY=VALUE`. `--include-archived` and `--include-deleted` reveal hidden entries; selecting `--status deleted` also reveals deleted entries. `--limit` defaults to 100 (range 1–1000); `--after ID` continues after a catalog identity. |
| `manage show ID` | Inspect one identity, including archived or deleted entries. |
| `manage annotate ID` | Set repeatable `--label KEY=VALUE`, remove repeatable `--remove-label KEY`, or replace `--note TEXT`. `--archive` and `--unarchive` are mutually exclusive and do not delete a sandbox. |
| `manage history ID` | Read changes after the numeric `--after` sequence (default 0), with `--limit` defaulting to 100 (range 1–1000). |

`destroy` exports work and deletes only the verified owned sandbox; state and
exports survive. `--discard-work` explicitly abandons export. `destroy --all`
affects registered current instances, refuses incomplete discovery and reports
per-instance failures. Historical retained instances lacking ownership/export
proof remain blocked. No unrelated sandbox is discovered or adopted for cleanup.
Select exactly one of `--state DIR` and `--all`. `--dry-run` is available only
with `--all` and makes no writes or OpenShell calls. `delete` is an alias for
`destroy`; `--discard-work` can be used for either selection and skips export.

## Host publication and recovery

For GitHub/Jujutsu setup and reviewed integration, use
[Ladyhost](../crates/ladyhost/README.md). Ladyshell also supports explicit Git
publication to a configured `knot` remote. Use a dedicated clean host checkout
on the selected branch, with host Git identity and credentials already prepared:

```sh
ladyshell run --state "$STATE_DIR" --sync \
  --publish knot --branch agent/experiment --message "Publish experiment" \
  --policy /absolute/private/publish.json -- python experiment.py
```

`--publish REMOTE` requires `--sync`, `--branch NAME` and `--message TEXT` on
`run`, `shell`, `chat` and `resume`. The branch must be the existing selected
checkout branch; the message becomes the commit message. Optional `--policy FILE`
requires `--publish`. This host policy outside exported sources can select
signing and independent checks; neither is inferred from agent reports.
Example policy:

```json
{
  "schema_version": 1,
  "signing": {
    "key": "/host/keys/signer", "allowed_signers": "/host/keys/allowed_signers",
    "principal": "selected-principal", "program": "/usr/bin/ssh-keygen"
  },
  "checks": {"commands": [["python", "-m", "compileall", "src"]], "timeout": 60}
}
```

Select trusted assertions on the host. The agent can edit tests in the project.
Publication checks run in a fresh **offline** verifier.
The default uses the local OpenShell Docker driver, even for an online
source. An experimental [Firecracker gateway client](../qualification/egress/compute.md)
uses a dedicated compute service and a privileged host observer.
The [private VM runtime](../qualification/firecracker/README.md) exercises
this path on local nested KVM. Prepare all
dependencies in the image. The verifier checks the owned runtime, mandatory
Landlock, effective policy and empty provider list before handling the export.
The version 2 receipt binds the frozen files and modes, host checks, verifier
generation and policy. Acceptance requires successful cleanup. Rechecking
archives the previous receipt as `checks-<sha256>.json`. A version 1 receipt
requires a fresh check.
Publication binds exact changed bytes/modes, disables hooks/content filters and
pushes the exact commit with the original remote-ref lease. It cannot transfer
Git LFS objects. Keep LFS files out of the selected edits and use a trusted
LFS client for them. **Ladyshell 0.4.0 can commit the full file in place of
its pointer.** Ladyshell 0.5.0 refuses new publications that write a path
marked `filter=lfs` in the base index, working tree or candidate index.
Review existing publication receipts before retrying an older commit.

The publication policy determines whether signing is required. If a required
signature fails, publication stops.
For SSH signing, provision a fresh P-384 key outside the project with
`ssh-keygen -t ecdsa -b 384 -f /host/keys/signer`. For a passphrase-protected
key, load it in the host agent and set `key` to the public file. Pin the
independently verified public key for the intended principal in
`allowed_signers`. Use an OpenSSH program with `-Y verify -O print-pubkey`.
Preflight and commit verification check the actual signing key against
the selected key. Remove retired keys from the signer file and start a
new publication attempt after rotation. Keep prior receipts for review.
This Git signature is classical and provides no post-quantum component.
A signature proves neither correctness nor human review. No PR or merge is implied.

```sh
ladyshell publication status --state "$STATE_DIR"
ladyshell publication reconcile --state "$STATE_DIR"
ladyshell publication reconcile --state "$STATE_DIR" --retry
ladyshell publication check --state "$STATE_DIR" --export "$EXPORT" --policy "$POLICY"
ladyshell publication check-live --state "$STATE_DIR" --policy "$POLICY"
ladyshell publication publish --state "$STATE_DIR" --export "$EXPORT" \
  --policy "$POLICY" --remote knot --branch agent/experiment --message "Publish checked work"
```

Uncertain pushes retain receipts and block new automatic publication. Observe
before retrying; retry retains the same object and lease. `reconcile --abandon`
archives an attempt without undoing remote effects or discarding evidence.
Changed signing trust requires a new explicit policy/attempt, not edited receipts.
Every `publication` command requires `--state`. `check` requires both a retained
`--export DIR` and `--policy FILE`. `publish` requires `--export`, `--remote`,
`--branch` and `--message`; its `--policy` is optional. `reconcile` without flags
observes the retained attempt; `--retry` and `--abandon` are mutually exclusive.

The `check-live` command checks a snapshot of the current
native workspace. End an inference-only session before running it. Keep
both arguments under host control. The command leaves `last_sync`, the
checkout and publication state unchanged. On success the CLI returns the
pass result and check count. On failure it returns a fixed diagnostic.
Keep all results and completion times on the host. For agent requests use
[the submission command](#offline-check-requests). A later
change needs a fresh check.

## Managed tasks and review

`task prepare --repository REPO --directory TASK --branch agent/task --base main`
creates an isolated worktree in `TASK/project`, with state in `TASK/state`.
The repository, directory and new branch are required; `--base` defaults to
`HEAD`. Keep `TASK` outside the source checkout. `task start` takes the same
options plus required `--config`, `--resources`, `--codex` and
`--codex-code-mode-host`, and optional `--mission` (default `dev`), `--lock`
and `--ladybom`. It prepares the worktree and provisions its environment using
an existing lock.

Other task commands require `--state TASK/state`. `status` reads retained task
and recovery state. `inspect --export EXPORT` selects verified retained files;
without `--export`, it uses `last_sync`. Its mutually exclusive `--live` mode
requires the worker's preview capability and provides metadata only.
`salvage --export EXPORT` applies selected retained work to the host checkout;
`refresh --upstream REVISION` explicitly selects an upstream revision.
`complete` exports and removes the owned sandbox.

`stack record`, `stack status` and `stack restack` retain parent identities.
Changed parents block descendant publication. Restack creates a separate candidate
requiring new checks, signatures and review; it preserves earlier work.
`task refresh` supports independent tasks only, not retained stack membership.
Each `stack` command requires `--directory DIR` for its manifest. `record` also
requires `--state DIR`, whose checkpoint must have a confirmed publication;
optional `--parent STATE` selects an already recorded parent. `restack` requires
`--state` and uses its recorded parent unless `--onto PARENT_STATE` selects another
recorded checkpoint. `status` needs only the stack directory.

Tangled review uses an explicitly trusted host configuration. Schema 2 requires
an external compatible AT host connector; Lady does not install or authorize
that service. Credentials and its configuration remain outside exported sources.
Use `review submit`, `status`, `feedback`, and `reconcile` for immutable rounds.
Resubmission selects both `--resubmit` and the actual `--ticket`; an old approval
cannot authorize a new head. Feedback is untrusted data, never host instructions.

Select `require_owner_review: true` before submitting to require an explicit
local `review owner-decision` for the exact head/base/patch. These decisions are
host metadata, not native provider approvals. Keep the command outside agent
capabilities. Without this policy, human review remains unknown/unsupported.
`review merge-check` observes current readiness; `review merge` is a separate
explicit host operation that rechecks signatures, checks, review and exact refs.
Unknown outcomes require readback. Never replay uncertain ticket/patch writes
or edit recovery journals.

All `review` commands except `merge-reconcile` require `--state DIR` and
`--config FILE` for the host-owned review JSON configuration:

| Command | Additional inputs and behavior |
| --- | --- |
| `submit` | Requires `--created-at YYYY-MM-DDTHH:MM:SSZ`, `--target-base COMMIT` and `--title TEXT`. `--target-branch` defaults to `main`; `--body` defaults to empty. `--resubmit` and `--ticket KEY` require each other. |
| `status`, `reconcile` | Observe a retained round or recover an uncertain operation. No additional options. |
| `feedback` | Collect feedback; optional `--deliver` also sends it into the task. |
| `owner-decision` | Requires `--decision approved\|changes_requested\|withdrawn` and exact `--head`, `--base`, `--patch-uri`, `--patch-cid`; optional `--explanation TEXT` records the reason. |
| `handoff` | Reserve a successor using required `--from-state`, `--from-attempt`, `--head`, `--base` and `--policy`; does not publish it. |
| `select-ticket` | Resolve uncertain ticket creation with required `--ticket-uri` and `--ticket-cid`. |
| `abandon-ticket` | Retain an uncertain creation intent with required `--explanation`; does not claim remote rollback. |
| `rebind-credentials` | Explicitly bind retained intents to newer credentials for the same owner. |
| `merge-check`, `merge` | Require `--policy`, `--remote`, `--head` and `--expected-target` to bind exact commits and host acceptance policy. `--branch` is required for `merge-check`, but defaults to `main` for `merge`. |
| `merge-reconcile` | Requires only `--state`; optional `--retry` retries the retained merge attempt. |

## Dependency validation and system images

`deps prune validate --state DIR --plan FILE` runs the declared checks inside a
verified sandbox against a Ladybom removal plan. It prints the validation receipt
to stdout unless `--output FILE` selects a new receipt file. Exit status is 0 for
passed checks and 2 for a completed validation whose checks failed.
Inference-only validation verifies the removal plan
against a frozen export and runs the checks offline. A successful receipt
identifies the disposable verifier and omits output digests and diagnostics.
An offline verification error stops validation without a success receipt. Use
[dependency graphs](dependency-graphs.md) to analyze and plan removals first;
[dependency preparation](dependencies.md) explains how inputs reach the sandbox.

```sh
ladyshell deps prune validate --state "$STATE_DIR" \
  --plan /absolute/private/prune-plan.json --output /absolute/private/prune-receipt.json
```

Use `ladyboot` directly for profiles, locks and bootc image construction; see its
[command guide](../crates/ladyboot/README.md). `ladyshell artifact` no longer
forwards commands or reads `LADYSHELL_BOOTC_BIN`. Update existing scripts to invoke
the trusted Ladyboot executable directly. Ladyboot builds system images;
Ladyshell's `apply` prepares OpenShell sandboxes.

## Audits and development checks

[Native audit usage](audits/usage.md) distinguishes document validation from
confined execution and explains recovery. [The run contract](audits/run-format.md)
defines retained evidence; successful verification is not proof of authenticity.

`audit plan --state DIR` previews scope and missing capabilities; `audit run`
uses the same state and executes the audit. Both accept `--profile quick|targeted`
to override the profile retained in the audit configuration. Other audit commands
use positional paths: `verify RUN`, `recover RUN`, `compare OLD NEW`,
`export RUN --destination NEW_DIR`, and `validate findings|coverage FILE`.
`recover` resumes cleanup without replaying the target. `validate` checks the
document format; `verify` checks a native run's evidence. Export destinations
must be new directories. See the audit guide for configuration and result limits.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

Native Nickel tests require Nix and Bubblewrap; missing prerequisites are failures,
not passing skips. Fixture tests do not establish a live gateway qualification.

## Glossary

| Term | Meaning here |
| --- | --- |
| Mission | A named selection of tools, source additions, dependencies on other missions and checks in the Nickel configuration. |
| State | The private host directory retaining an environment's identities, operation journals and exports. Reuse it for later commands. |
| Resources | The trusted Lady configuration, Nix recipes and runtime inputs selected by `--resources`. |
| Lock | A receipt binding configuration, recipes and binary identities. It records inputs; it does not authorize execution. |
| Gateway / workspace | The explicitly selected OpenShell context in which Ladyshell manages the sandbox. |
| Provider | The configured OpenShell provider supplying access to the model service; its credentials stay on the host/gateway. |
| Export | Retained sandbox changes for inspection or application to the host checkout. An export alone does not change that checkout. |
