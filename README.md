# Lady

Lady is a set of Linux tools for understanding a software project, running work
in a controlled environment, building its operating-system image, and publishing
reviewed changes.

The component table links to the guide for each published tool. The [release record](docs/releases.md) gives the source tags and crates.io checksums for all seven packages.

## Why it exists

A dependency inventory answers what a project declares. It does not tell you
what an agent may download or execute, whether its sandbox enforces that policy,
or which changes are ready to publish. Lady keeps those decisions explicit and
connects them through checked inputs, locks and retained results.

Use the tools independently, or combine them for a workflow in which source
analysis, execution, system construction and host credentials have separate
owners.

| Tool | Use it to | Guide |
| --- | --- | --- |
| **Ladybom** | Inventory Cargo, Python, npm and Go source metadata; export SBOMs; inspect dependency graphs and supplied security advisories | [CLI](https://github.com/f1b0-gh/lady/blob/ladybom-v0.1.0/crates/ladybom-cli/README.md) · [Rust API](https://github.com/f1b0-gh/lady/blob/ladybom-v0.1.0/crates/ladybom/README.md) |
| **Ladyshell** | Run Codex in OpenShell and verify edits with private offline checks | [First run](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#first-run) · [Rust API](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/crates/ladyshell/README.md) |
| **Ladyboot** | Describe system needs in Nickel and build bootc OS images with Nix | [Profiles and images](https://github.com/f1b0-gh/lady/blob/ladyboot-v0.1.0/crates/ladyboot/README.md) |
| **Ladyhost** | Keep GitHub credentials and signing keys on the host and integrate reviewed Jujutsu commits | [Host workflow and verifier prerequisite](https://github.com/f1b0-gh/lady/blob/ladyhost-v0.2.0/crates/ladyhost/README.md#before-you-enable-branch-protection) |

## Start with an inventory

You need Linux, stable Rust, a C compiler and Git. This path does not require
Nickel, Nix, OpenShell or a model provider. Cargo's first build may download
packages; scanning itself does not access the network or execute project code.

```sh
cargo install --registry crates-io ladybom-cli --version 0.1.0 --locked
ladybom scan --project /absolute/path/to/project --json
```

For the minimal build or a local Cargo installation, see the
[CLI build choices](https://github.com/f1b0-gh/lady/blob/ladybom-v0.1.0/crates/ladybom-cli/README.md#build-and-install-choices).

For a CycloneDX SBOM, write outside the scanned project:

```sh
ladybom scan --project /absolute/path/to/project \
  --cyclonedx > /absolute/path/outside-project/bom.cdx.json
```

Read the report's coverage and diagnostics. Unsupported inputs and unresolved
identities remain gaps; a successful scan is not a security clearance.
Nix/Go artifacts use a separate,
[explicit collection workflow](https://github.com/f1b0-gh/lady/blob/ladybom-v0.1.0/docs/artifact-sbom.md).

## How it works

The [architecture guide](ARCHITECTURE.md) traces a dependency update from
the initial inventory through private checks and reviewed publication.
It also explains how Ladyboot builds and verifies a system image.

1. **Observe.** Ladybom reads bounded source snapshots and produces an inventory.
   Graph and advisory analysis use those recorded identities and their limits.
2. **Authorize and run.** Ladyshell checks the inventory against an independently
   selected source scope. An explicit configuration controls tools, permissions
   and checks. `lock → plan → apply` prepares the environment; execution requires
   verified identity, effective confinement and any required provider.
3. **Retain and review.** Results and exports remain available for inspection.
   Ladyhost performs forge and signing operations on the host, then verifies the
   selected commits and review policy before integration.

**Ladyshell controls what Codex can access in OpenShell.** For example,
Codex may need a model connection to update a dependency while the
compatibility tests must stay private. OpenShell runs the agent's sandbox.
Ladyshell lets the host run those tests on an
[offline copy of the edits](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#offline-check-requests).
The agent can request a check while the host keeps the tests, logs and verdict.
The [Ladyshell experiment](crates/ladyshell/README.md#what-the-network-policy-allowed)
shows which requests reached an approved model endpoint under each policy.

Ladyboot is a separate system-build path: Nickel validates needs, Nix selects
pinned packages and assembles the image, and Rust locks inputs and verifies
artifact receipts. Invoke `ladyboot` directly for this workflow; the retired
`ladyshell artifact` command only provides migration guidance. Ladyshell has no
Cargo dependency on Ladyboot. A report never grants installation or network
permission.

## Build and contribute

```sh
git clone https://github.com/f1b0-gh/lady.git
cd lady
cargo build --workspace --locked
```

This builds the tools as separate executables. Start with an
[offline Ladyshell sandbox](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.5.0/docs/usage.md#first-run).

Cargo uses the published `nickel-util =0.1.0` release pinned in `Cargo.lock`.
No sibling checkout is required. See the [build guide](docs/development.md)
for test prerequisites, required checks and known dependency findings.

See the component guides for usage and validation details.

[Documentation](docs/README.md) · [Contributor rules](AGENTS.md) · [Report a security issue](SECURITY.md)

## License

[Apache-2.0](LICENSE). The bundled audit validator retains its
[MIT notice](crates/ladyshell/src/audit/validator/LICENSE-MIT).

[Rust crate reference](docs/rust-crates.md)
