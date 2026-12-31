# Ladyshell library

A coding agent proposes a change to `src/lib.rs`. You want to test the change
without giving the agent your private regression tests or the credentials
to publish it.

**Ladyshell controls what Codex can access in OpenShell.** Your Rust
application selects the files, tools and network access for each task.
Before execution, Ladyshell checks the OpenShell sandbox's identity, owner,
provider settings and effective policy against the approved plan. The host
can inspect the edits, run private checks offline and decide whether to publish.

For the `ladyshell` and `audit-validator` commands, see the
[CLI guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/ladyshell-cli.md).

## Why use Ladyshell with OpenShell?

OpenShell can be enough when one sandbox policy covers the whole task.
It enforces limits on file access, system calls and network connections.
But if the agent can read a private test and contact a remote model,
it can include the test in an [approved request](https://docs.nvidia.com/openshell/v0.1.10/security/best-practices).
In our [local experiment](#what-the-network-policy-allowed), even with
network access limited to inference, all three attempts to send a fake
secret to the permitted model API succeeded.

Ladyshell separates those steps. The agent edits `src/lib.rs` online.
The host adds the private tests only to an [offline copy](#keep-private-checks-offline).
For publication, the host can require [checks on the exact exported files](#verify-the-exact-edits-before-publication).

## Check an export path

On Linux, use stable Rust and a C compiler. Cargo may download dependencies.
This example runs locally without OpenShell, Nix or a model account.

```sh
cargo new --bin --vcs none path-review
cd path-review
```

Add this line under the existing `[dependencies]` heading in `Cargo.toml`.

```toml
ladyshell = "=0.5.0"
```

Replace the new application's `src/main.rs` with this code.

```rust
use ladyshell::snapshot::validate_path;

fn main() {
    for path in ["src/lib.rs", "../secret"] {
        let result = if validate_path(path).is_ok() {
            "valid"
        } else {
            "rejected"
        };
        println!("{path}: {result}");
    }
}
```

Run `cargo run --quiet` from `path-review`. You should see both decisions.

```text
src/lib.rs: valid
../secret: rejected
```

The second path would leave the export directory. This check examines
the name without opening either file. A valid name can still refer to
a file outside the host's approved selection.

## Verify the inputs and the plan

A dependency report might omit a project. When you supply a Ladybom report,
Ladyshell scans the host's selected files independently and compares the
entire report, including the projects and diagnostics. In the
[report verification test](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/tests/lock_cli.rs#L92-L163),
removing the projects causes `lock`, `plan` and `apply` to refuse the report.
The original lock stays intact and no sandbox state is created.

For a real run, follow the [native prerequisites](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#prerequisites)
for the checkout. The crate includes its compile-time audit assets.
Supply the matching trusted Nickel and Nix recipes, runtime workspace and
provider configuration separately. Keep credentials and publication
authority on the host.

To show the operator the [planned access](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#review-planned-access),
pass the result of `app::make_plan` to `presentation::plan(&plan, &mut writer)`.
The renderer writes a summary to the supplied writer. It cannot tell which
requests reached the model. Keep the output on the host because it can
include private file names.

Before requesting approval, retain a `state::Selection`. It records the
directory's device and inode and a digest of the selected record. The
host still decides whether to authorize the operation.

| What the host reviews | Capture with | Use the selection with |
| --- | --- | --- |
| Saved plan | `app::select_plan` | `app::apply_expected` or `app::apply_broker_expected` |
| Existing sandbox generation | `state::select_generation` | `execution::install_pinned` or `destroy::run_pinned` |
| Interrupted broker provisioning | `destroy::select_cancellation` | `destroy::cancel_broker_pinned` |

Ladyshell checks the selected plan under the lifecycle locks and records it
in the operation journal. Retrying a completed operation verifies the
original result and runtime. A generation selection covers every state field
except `last_sync`, so recording export progress preserves the selection.
Changing the sandbox, policy, source configuration, storage binding or
continuous session invalidates it.

## Keep private checks offline

In an [inference-only mission](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#mission-network-access),
you can reserve private tests on the host by recording their paths, hashes
and executable bits. When the host runs a check, Ladyshell combines those
tests with the edited `src/lib.rs` in a fresh offline OpenShell sandbox.
The agent can [request a check](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#offline-check-requests)
and receive an acknowledgment. The host keeps the verdict and logs.

Local stop and restart can still expose timing information. Sensitive
checks require [independently verified physical separation](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/qualification/timing/README.md).

### What the network policy allowed

In a [controlled experiment](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/qualification/egress/README.md#check-project-code-against-an-approved-destination),
a build hook, a unit test and a subprocess each tried to send a fake secret
to three destinations. We counted what the local servers received.

| Where project code ran | Model API path | Another path on the same server | Second server | Total delivered |
| --- | ---: | ---: | ---: | ---: |
| Online, full REST access to the first server | 3 | 3 | 0 | 6 of 9 |
| Online, three inference operations allowed | 3 | 0 | 0 | 3 of 9 |
| Separate offline verifier | 0 | 0 | 0 | 0 of 9 |

Restricting the paths blocked requests to the neighboring endpoint.
Moving the project code offline also stopped delivery to the approved
endpoint. The online client could still reach it before and after the checks.

We ran this on 2026-12-26 at Lady revision `375cf4cd41f1` with OpenShell
0.1.10 on Linux using Docker. To isolate network policy, we ran project code
under a permitted parent without Ladyshell's guarded chat launcher. The
client and credentials were synthetic. No real model received a request.

## Verify the exact edits before publication

Passing private tests does not authorize publication. The host can require
[both OpenShell and Firecracker checks](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#require-both-openshell-and-firecracker)
on the same exported files and executable bits. OpenShell runs the commands
in the host policy. A pinned Firecracker image runs its own verifier.
Both jobs must pass and finish cleanup. Ladyshell checks both records
against the export before publication.

## Recover interrupted broker work

An interrupted broker call can leave a remote result and a local block on
further execution. After explicit `execution::recover`, the host can
separately authorize `execution::observe_broker` to retrieve the raw
observation for verification. `destroy::run_recovering` seals and exports
the exact blocked generation before deletion. Both operations preserve
the record of uncertainty. Neither authorizes further worker execution or
retirement of the application.

See the [bounded storage guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/broker-storage.md)
for host obligations. The optional [worker contract](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/sandbox-worker.md)
keeps application adapters and task schemas outside Ladyshell.

## Upgrading from 0.4

Set `sandbox.mode` to `offline`, `inference-only` or `provider`. Only the last
choice enables full REST access on the three approved hosts. The fixed broker
requires `offline`. Pass the resolved `SandboxMode` to `policy::review`.
Provider locks and plans now record the profile as `provider`.

Before upgrading from 0.4.0, export pending edits with the matching CLI and
resources. Retain the old state and lock. Create a new lock and review the plan
in a fresh state directory. Ladyshell 0.5.0 rejects missing modes and
`SandboxMode` no longer implements `Default`.

## Upgrading from 0.2

If you construct `config::Mission` directly, set `network` and `inference`.
Use `MissionNetwork::SandboxDefault` and `None` to inherit the sandbox's network
settings. For `config::ResolvedConfig`, use the resolver to derive `inference`
and `offline_check_inputs` from the mission.

## Version 0.5.0 guides

[Usage](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md) ·
[Audits](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/audits/usage.md) ·
[Development](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/development.md) ·
[Published 0.5.0 source](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.5.0) ·
[Archive checksum](https://crates.io/api/v1/crates/ladyshell/0.5.0)

## Licenses

Lady's own code uses [Apache-2.0](LICENSE). The imported
[audit validator](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/crates/ladyshell/src/audit/validator/LICENSE-MIT) and
[audit methods](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/crates/ladyshell/resources/audit/security-audit/LICENSE) retain their MIT notices.
[Provenance](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/crates/ladyshell/resources/audit/provenance.json) records their sources and adaptations.

[Architecture](ARCHITECTURE.md)
