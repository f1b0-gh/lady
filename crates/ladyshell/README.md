# Ladyshell library

A coding agent proposes a change to `src/lib.rs`. Your application needs to
decide which files the agent may work on, which commands it may run and
whether the sandbox still matches the plan you approved.

With Ladyshell, your Rust application selects the source files and reviews
an OpenShell plan. Before execution, Ladyshell checks the sandbox's identity,
owner, provider settings and effective policy. You can inspect the resulting
edits before applying or publishing them.

For the `ladyshell` and `audit-validator` commands, see the
[CLI guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/ladyshell-cli.md).

## Check an export path

On Linux, use stable Rust and a C compiler. Cargo may download dependencies.
This example runs locally without OpenShell, Nix or a model account.

```sh
cargo new --bin --vcs none path-review
cd path-review
```

Add this line under the existing `[dependencies]` heading in `Cargo.toml`.

```toml
ladyshell = "=0.3.0"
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
[report verification test](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/tests/lock_cli.rs#L87-L158),
removing the projects causes `lock`, `plan` and `apply` to refuse the report.
The original lock stays intact and no sandbox state is created.

For a real run, follow the [native prerequisites](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/usage.md#prerequisites)
for the checkout. The crate includes its compile-time audit assets.
Supply the matching trusted Nickel and Nix recipes, runtime workspace and
provider configuration separately. Keep credentials and publication
authority on the host.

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

An approved model request can carry any text the agent sees. Keep private
test files on the host and add them only to the
offline verifier's copy of the edits. Keep the verdict and logs on the host
too. See the [mission network settings](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/usage.md#mission-network-access)
and [isolated verification guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/qualification/timing/README.md).

Local stop and restart can still expose timing information. Sensitive
checks require independently verified physical separation.

## Recover interrupted broker work

An interrupted broker call can leave a remote result and a local block on
further execution. After explicit `execution::recover`, the host can
separately authorize `execution::observe_broker` to retrieve the raw
observation for verification. `destroy::run_recovering` seals and exports
the exact blocked generation before deletion. Both operations preserve
the record of uncertainty. Neither authorizes further worker execution or
retirement of the application.

See the [bounded storage guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/broker-storage.md)
for host obligations. The optional [worker contract](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/sandbox-worker.md)
keeps application adapters and task schemas outside Ladyshell.

## Upgrading from 0.2

If you construct `config::Mission` directly, set `network` and `inference`.
Use `MissionNetwork::SandboxDefault` and `None` to inherit the sandbox's network
settings. For `config::ResolvedConfig`, use the resolver to derive `inference`
and `offline_check_inputs` from the mission.

## Version 0.3.0 guides

[Usage](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/usage.md) ·
[Audits](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/audits/usage.md) ·
[Development](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/development.md) ·
[Published 0.3.0 source](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.3.0) ·
[Archive checksum](https://crates.io/api/v1/crates/ladyshell/0.3.0)

## Licenses

Lady's own code uses [Apache-2.0](LICENSE). The imported
[audit validator](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/crates/ladyshell/src/audit/validator/LICENSE-MIT) and
[audit methods](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/crates/ladyshell/resources/audit/security-audit/LICENSE) retain their MIT notices.
[Provenance](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/crates/ladyshell/resources/audit/provenance.json) records their sources and adaptations.
