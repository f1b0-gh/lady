# Ladyshell CLI

When you return to a coding task, which sandbox belongs to your project?
Does it still have the permissions you approved?

Ladyshell lets you choose which files and tools a coding agent can use and
where it can connect. It records the project, sandbox identity and configuration
on your Linux host. Before running a command, Ladyshell checks the live
OpenShell sandbox against the recorded identity and policy. You can
[run private tests offline](#run-private-tests-offline) and review the edits
before bringing them back into your checkout.

## Find a sandbox

On Linux, use stable Rust, a C compiler and Git. Put Cargo's installation
directory on your `PATH`. Cargo may download dependencies and installs
both `ladyshell` and `audit-validator`.

Use `--locked` to build with the dependency versions in the release archive.

```sh
cargo install --registry crates-io ladyshell-cli --version 0.5.0 --locked
ladyshell list --json
```

Listing works without OpenShell or provider credentials. On a new account,
look for these fields in the output.

```json
{
  "scope": "registered_local_states",
  "complete": true,
  "instances": [],
  "provider_checked": false
}
```

The local registry has no entries to show. The command never contacts
OpenShell, so the result says nothing about other sandboxes on the gateway.
If `complete` is false, read `diagnostics` before relying on the list.

For an existing project, find the entry with the matching `project` and
`"kind": "current"`. Set `STATE_DIR` to its `directory` value. With the
OpenShell gateway configured, inspect the live status.

```sh
ladyshell status --state "$STATE_DIR"
```

## Start a new environment

Follow the [0.5.0 first-run guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#first-run)
to prepare the native tools and gateway. Use the trusted
[ladyshell-v0.5.0 source tree](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.5.0)
for `--resources`. Cargo installs the binaries separately from the Nickel
and Nix recipes. Keep the state directory outside the project.

For the guide's Python check, start [offline](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#offline-native-workloads).
The example sets `sandbox.mode` to `"offline"`. Both Codex binaries are still
required. For model access, review the [network options](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#mission-network-access).
Only `provider` grants full REST access to the three listed OpenAI hosts.

1. Use `lock` to record the selected inputs. If you supply a Ladybom
   inventory, Ladyshell checks it against the files you selected. A report
   grants no installation or network permissions.
2. Run [`plan --explain`](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#review-planned-access)
   to review blockers, network routes and files reserved for offline tests.
   Omit `--explain` for JSON. Both forms save the same plan for `apply`.
3. Run `status` with the same state directory. Use `check` for the
   project's configured checks or `run` for an explicit command.

Use `ladyshell help COMMAND` for syntax or see the
[command reference](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md).
To embed Ladyshell in a host application, use the
[Rust library](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/crates/ladyshell/README.md).

## Run private tests offline

Ladyshell 0.5.0 includes `check-request`, `check-pending` and `isolation`.
The [offline check guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#offline-check-requests)
explains how to keep private files out of the agent's workspace and run
checks on a separate offline copy of its edits. A `SENT` reply only
acknowledges storage of the request. The host keeps the verdict and logs.
For sensitive workloads, read the [timing and placement limits](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/qualification/timing/README.md)
before choosing a verifier.

## Upgrading from 0.4

Before replacing the CLI, use the matching old CLI and resources to export
pending work with `sync`. Keep the old lock and state. Set `sandbox.mode` to
`offline`, `inference-only` or `provider`. A provider name alone no longer
selects a mode. Use the 0.5.0 resources, a new lock path and a fresh state
directory for `lock`, `plan --explain` and `apply`.

Publication now refuses writes to paths using the Git LFS filter. See
[publication requirements](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#host-publication-and-recovery).

## Upgrading from 0.3

Follow the 0.4 upgrade steps above. A blocked plan still exits with status 2.
In Rust, replace matches on `ladyshell_cli::cli::Command::Plan(options)`
with `Command::Plan { desired: options, explain }`. When constructing
the command, set `explain` to `false` for the default JSON output.

## Verification and licenses

The CLI integration suite uses the versioned repository's recipes and
workspace sources. The archive checks build both binaries and test the
portable validator interface outside the checkout.

Lady code is Apache-2.0 licensed. The bundled audit validator and imported
audit materials retain their MIT license and copyright notices.

[Published 0.5.0 source](https://github.com/f1b0-gh/lady/tree/ladyshell-v0.5.0) ·
[Archive checksum](https://crates.io/api/v1/crates/ladyshell-cli/0.5.0)
