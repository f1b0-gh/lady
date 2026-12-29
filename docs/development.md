# Build and development

## Prerequisites

Lady targets Linux, including Ladybom's use of `/proc/self/fd`. Building the
workspace requires stable Rust and a C compiler. Nix recipes currently select
`x86_64-linux`; this is not a claim of other-platform qualification.

Cargo uses `target/` in Lady. If your shell sets a target directory for another
project, unset it or set `CARGO_TARGET_DIR="$PWD/target"` from the repository root.
No sibling repository is needed. Package downloads during a build are separate
from Ladybom scanning.

## Rust consumers

The workspace pins the published `nickel-util =0.1.0` helper from crates.io.
`Cargo.lock` records the registry source and archive checksum. Fetch the locked
dependencies before building offline.

```sh
cargo fetch --locked
cargo build --workspace --locked --offline
```

Ladyshell hashes the runtime workspace, including `Cargo.lock`, before audit
preparation. Nix vendors registry crates using the checksums in that lockfile
and builds the runtime from source. Follow the
[dependency policy](dependencies.md#dependency-maintenance) when updating pins.

## Native image archive identity

Ladyshell derives the Docker image ID from the exact configuration member named
by the single manifest row. Plain and gzip archives are scanned once in forward
order. The scan retains only names and streamed small-file digests until it sees
the manifest, then releases unrelated metadata. Layer payloads are never cached.
Manifest and selected configuration members must be unique regular files of at
most 16 MiB. The existing 8 GiB archive-read and 100,000-member bounds remain;
the pre-manifest metadata index additionally permits at most 16 MiB of path names.
Absolute or parent-relative selected configuration paths are refused. GNU
long-name/link, PAX and sparse records are unsupported and rejected from raw
headers before their payloads can allocate memory. The byte bound returns an
error rather than apparent EOF, and trailing padding is scanned through real EOF
so it cannot hide duplicate metadata. Concatenated gzip members are decoded
as one stream; extra compressed members cannot bypass the byte limit or hide
later metadata, and malformed compressed trailing data is refused.

The focused Rust test `image::archive::tests::large_compressed_layer_is_streamed_once_without_payload_retention`
reports compressed bytes, decompressed bytes and elapsed milliseconds with
`--nocapture`. It uses a synthetic 32 MiB layer to check one-pass byte consumption;
its timing is not a claim about cold production image throughput.

## Required checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
python3 tests/check_boundaries.py --bootc crates/ladyboot
```

Set `CARGO_BUILD_JOBS=2` when limiting build concurrency. Library checks preserve
CLI independence; Ladyboot is checked with default features disabled by the
boundary checker.

The [Ladyshell qualification guide](../qualification/README.md) maps network,
client, verifier and VM changes to offline regressions and opt-in live tests.
These checkout-only fixtures use synthetic credentials and project inputs.

Python helper tests use the existing hash-pinned interoperability requirements.
Acquire them explicitly, then run the synthetic suites without live services:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --isolated --disable-pip-version-check \
  --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
  -r tests/requirements-interop.txt
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
python3 -m unittest discover -s examples/ladyhost/scenario -p 'test_*.py'
(cd crates/ladyboot/tests && python3 -m unittest test_assembly test_vm_drivers test_native_runtime)
```

Ladyboot's native runtime suite needs a C compiler, `readelf`, Bubblewrap with
working namespaces and `systemd-analyze` for the unit check.
The Ladyhost scenario suite skips its native Jujutsu case unless `JJPR_TEST_JJ`
selects a prepared executable. Other Ladyboot test drivers require explicit
native inputs; do not run them through unrestricted test discovery.

The test suite uses synthetic fixtures, but some tests require native tools:
Nix, Bubblewrap, `prlimit` and the pinned Nickel evaluator. Prepare the evaluator
explicitly before running those tests:

```sh
nix --extra-experimental-features 'nix-command flakes' build \
  path:./nix#nickel --no-link --no-update-lock-file --no-write-lock-file
```

Run confinement-dependent tests on a Linux host that supports their namespaces.
Do not bypass confinement when a restricted development environment refuses it.
Missing native prerequisites are failures or explicit qualification gaps, never
proof that a deployment works. The current catalogue selects Rust 1.99.1,
Node 24.22.2 and Python 3.11.18, 3.12.16, 3.13.18 or 3.14.10. Explicit Rust
1.99.1 image requests select the pinned official compiler and reconstructed
Cargo even when Nixpkgs supplies the same version. Exact matching remains
mandatory; old requests require explicit configuration migration and relocking.
Retain historical plans, locks and receipts unchanged. Ignored tests for LadybugDB, images, OpenShell,
Jujutsu and VMs have separate commands in the relevant guides. Build outputs,
state, exports and credentials stay outside published sources.

## Ladybom packages

Qualify `ladybom`, `ladybom-graph` and `ladybom-cli` together with the stable Rust
and Python 3.11 or newer toolchain, a C compiler and Git on Linux. Fetch inputs
once before the offline check.

```sh
cargo fetch --locked
python3 tests/check_ladybom_packages.py
```

The check verifies the core with Cargo's package verifier and stages all three
Cargo archives. It checks archive assets and tests extracted sources outside the
checkout. The pinned Cargo's verifier cannot look up the staged core package's
checksum for its consumers, so isolated Cargo workspaces resolve the unpublished
dependencies to extracted packages while retaining locked registry inputs. The
check installs and scans with both CLI configurations and exercises Ladyshell's
report admission against packaged core source. Native LadybugDB, live services
and native artifact collectors have separate qualification paths.

Review the package set, dependency findings, and core/graph/CLI version pins
before release. The additional workspace archive gate checks all seven archives,
builds and tests Ladyshell, Ladyboot and Ladyhost outside the checkout, and runs
safe binary smoke checks with an empty home and PATH:

```sh
python3 tests/check_workspace_packages.py
```

With publication authorization, publish `ladybom` before `ladybom-graph` and
`ladyshell`, `ladybom-graph` before `ladybom-cli`, and `ladyshell` before
`ladyshell-cli`. `ladyboot` and `ladyhost` depend only on already published
registry crates. Wait for each prerequisite to appear in crates.io before
publishing its consumers. Review exact archive contents and checksums, and
verify locked registry installations afterward, including Ladybom's default
and `--no-default-features` configurations. Use release tags `ladybom-vVERSION`,
`ladyshell-vVERSION`, `ladyboot-vVERSION` and `ladyhost-vVERSION` so components
can advance independently.

Cargo installs executables, not the operator's trusted recipe directory.
Ladyshell and Ladyboot still require their documented native prerequisites and
explicit version-matched resources. Publication does not qualify a live
OpenShell deployment, OS image lifecycle, or GitHub App installation.

## Known dependency findings

The [0.3.0 review](../resources/dependency-review-0.3.0.json) compares the
release lock against the merge of the isolated verifier. On 2026-12-26,
the registry check covered all 291 external versions. The release uses
`serde_json 1.0.157` for [RawValue validation](https://rustsec.org/advisories/RUSTSEC-2026-0649.html),
[stack use](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) and
[boolean map keys](https://rustsec.org/advisories/RUSTSEC-2026-0659.html).
The lock also updates [cookie](https://rustsec.org/advisories/RUSTSEC-2026-0594.html)
to 0.18.4 and replaces the yanked pin-project-lite 0.2.17 with 0.2.19.
Parquet still depends on unmaintained Chrono in Ladybom Graph. Ladyshell
uses the graph library only in CLI tests. The review covers the bundled
SQLite source separately. It does not qualify deployment images.

The 0.2.0 release review retains the previous reference and records its exact
changes in [the release review](../resources/dependency-review-0.2.0.json).
Ladyshell now requires `url >=2.5.9`, fixing
[RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).
Its required `form_urlencoded` dependency advances to 1.2.3. The only other
version changes are the Ladyshell library/CLI release versions; no new package
names or version splits were introduced. A fresh all-registry OSV query retains
the existing Chrono maintenance finding below, without an exception or clean
security claim. The following dated review remains historical evidence.


The 2026-11-22 OSV query covers all 291 crates.io package versions in `Cargo.lock`,
without platform, feature or dependency-kind filtering. The
[review record](../resources/dependency-review.json) binds the exact lock, query,
response and advisory dates.

`rustix 1.1.6` fixes the reported extended-attribute soundness issue. Upgrading
Parquet to `59.3.3` removes the affected `thrift 0.17.0` dependency and unmaintained
`paste 1.0.15`. The remaining finding is
[`chrono 0.4.45` being unmaintained](https://osv.dev/vulnerability/RUSTSEC-2026-0543),
still required by Parquet. It remains maintenance work, not an approved exception.

The workspace has 298 packages and 14 multiversion families. The reviewed
Dependabot updates change eleven crate versions without adding packages or version
splits. The `webpki-roots` update belongs to Ladyhost’s `jjpr → ureq` HTTPS client;
its CDLA-Permissive-2.0 license is unchanged. TLS trust configuration remains in
`jjpr`. Extracting the local `ladybom-graph` crate added no registry packages or
versions. Ladyboot’s separate bootupd lock retains older regex packages, so the
combined maintained Cargo inventory gains two version splits; the review record
tracks their follow-up.

The earlier security update introduces a reviewed `num-bigint 0.4.8`/`0.5.1` split while removing two other
splits; the record names its parents, maintenance owner and review date. Reduced
counts do not establish non-regression. Native closures, local packages and
future advisories are outside the Cargo query; recheck before release.

The maintained-manifest `graph alignment --check` still exits 2: version ranges,
path overrides and multiple versions remain. Inventory and version projection
are complete for the selected manifests; platform and feature activation remain
unknown. No verified baseline or alignment-policy exception is established by
this review.

## Maintained update inputs

Review every update candidate under the
[dependency policy](dependencies.md#dependency-maintenance). Record current
advisory coverage and the tested build and runtime combinations separately from
update proposals.

| Input | Update coverage and review trigger |
| --- | --- |
| Root `Cargo.lock` and GitHub Actions | Weekly Dependabot proposals. Cargo fixtures are excluded. |
| `nix/flake.lock` | Weekly Dependabot proposals for the flake input. Review the resulting native closures. |
| `nix/flake.nix` and native overrides | Manually update pinned Rust archives and native patches during catalogue, upstream release or advisory reviews. Follow the [tracked OpenSSL and network-tool reviews](dependencies.md#native-packaging-checks) and qualify affected outputs. |
| `crates/ladyboot/flake.nix` and `flake.lock` | Coordinated manual catalogue migration on an applicable advisory or release review. Dependabot updates flake locks and cannot advance the manifest's exact SHA. Update the manifest, lock, plan provenance and affected overrides together, then verify the delivered closure and affected profile, image, kernel and lifecycle paths. |
| Ladyboot Go overlays in `crates/ladyboot/nix/locks/` | Review the [container tools](../crates/ladyboot/nix/container-security.md) by the next release or 2026-12-15, whichever comes first. Regenerate each module pair and vendor hash from its pinned source and compiler, then verify the delivered binaries. |
| Ladyboot native Cargo overlays | Review [bootupd](../crates/ladyboot/nix/bootupd-dependencies.md) by 2026-12-15 and [ntpd-rs](../crates/ladyboot/nix/ntpd-rs-dependencies.md) by its next release or 2026-12-18, whichever comes first. Regenerate with the pinned upstream sources and verify the affected packages. |
| Ladyhost GitHub CLI overlay in `examples/ladyhost/tool-locks/github-cli/` | On an applicable advisory or release review, regenerate the module pair, compiler and source provenance and binary digest together. Verify host authentication with the resulting binary. |
| Explorer npm fixture manifests and locks | Retain the synthetic inputs unchanged for reproduction. Review upstream Explorer revisions and their runtime separately when refreshing the demo. |

The audit driver pins Codex CLI 0.165.0. Review an exact candidate when a
protocol change or applicable advisory requires an update. Qualify its strict
configuration, transcript, refusals, limits and cleanup on the reviewed
confinement and provider configuration before changing the pin. See
[native audit requirements](audits/usage.md#runtime-prerequisites-and-limits).

## Continuous integration

[GitHub Actions](../.github/workflows/ci.yml) runs the checks above on pushes to
`main`, pull requests and manual dispatches. It uses Ubuntu 22.04 and the pinned
`nix#ci` development shell, prepares both Nickel evaluators, then runs Cargo
offline after explicit dependency acquisition. The workspace job also runs the
[offline qualification suites](../qualification/README.md) for network access,
timing, isolation, scaling and the jailer. They check the test harness with
synthetic inputs. The independent Ladybom package job uses the same pinned Rust
toolchain and qualifies the archives without preparing Nickel or LadybugDB.

Two other jobs use the locked Nix toolchain with sandboxing enabled. The graph job
installs the official LadybugDB 0.17.1 Linux CLI archive, verifies its pinned
SHA-256 before extraction and checks its version. It passes the absolute executable
path to six exact Ladybom fixtures, without compiling the engine. The dependency
job prepares the pinned Cargo and Node tools
and runs three exact Ladyshell fixtures for offline preparation, npm workspace
layout and fixed-output hash refusal. The
[`check_native_fixtures.sh` runner](../tests/check_native_fixtures.sh) checks
each selected test reports one pass.

The required `Rust and native fixtures` check succeeds only when the Rust
workspace, Ladybom packages, native graph and Nix dependency jobs all succeed.
Jobs use commit-pinned actions, read-only repository permissions and checkout
without retained credentials. They limit build and test concurrency and keep
build output in Lady's `target/`.

To enter the same tool environment locally:

```sh
nix --extra-experimental-features 'nix-command flakes' develop path:./nix#ci
```

Live OpenShell, providers, Docker images and VMs require separate
qualification. Bootc lifecycle, private GitHub policy and deployment checks
have dedicated validation paths. Keep advisory and alignment review tied to the
exact inputs and reference described above.

## Cargo registry selection

Cargo defaults to the `kellnr` alias for registry commands in this checkout.
Set `CARGO_REGISTRIES_KELLNR_INDEX` to your environment's Cargo index URL
(for a sparse index, include the `sparse+` prefix and the trailing slash).
The index can also be set in the operator's Cargo configuration under
`[registries.kellnr]`. Supply the token for that registry through the
runner's credentials. Public dependencies continue to resolve from crates.io.

Use `--registry crates-io` for public package checks and installs.
After a release is verified on Kellnr, maintainers can separately publish
the selected package and version from the same commit using
`cargo publish -p PACKAGE --registry crates-io`.

## Ladyshell 0.3.0

In Ladyshell 0.3.0, `execution::upload_before` adds an exclusive
Unix-seconds initiation deadline to `upload`. The host clock is checked before
preflight and again immediately before transport; expiry, clock failure and
observed clock rollback refuse initiation. This bound grants no authority and
does not cancel an already started transfer. The existing transfer timeout,
verified runtime/storage checks and retained partial-intake rules still apply.
The existing `upload` signature and behavior remain available.

Native configurations may explicitly select `sandbox.mode = "offline"` and omit
`provider` for workloads without model access. The effective network policy and
provider list must both be empty; normal native configurations retain their
provider requirement. See the [offline workload and recovery guide](https://github.com/f1b0-gh/lady/blob/ladyshell-v0.3.0/docs/usage.md#offline-native-workloads)
for image inputs, supported commands and bounded cold-start recovery.
