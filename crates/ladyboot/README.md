# Ladyboot

Build and inspect bootable bootc operating-system images from explicit profiles.
Nickel describes needs; Nix selects pinned packages and assembles the system;
Rust validates inputs, explains selections and verifies artifact receipts.
Ladyboot does not deploy instances or manage OpenShell sandboxes.

It is a library and optional CLI in the Lady workspace. Use
`default-features = false` to consume it without Clap. The shared
`nickel-util =0.1.0` dependency comes from crates.io. No sibling checkout is
required. See the [build prerequisites](https://github.com/f1b0-gh/lady/blob/ladyboot-v0.1.0/docs/development.md).

## Install

On Linux with stable Rust and a C compiler:

```sh
cargo install --registry crates-io ladyboot --version 0.1.0 --locked
ladyboot --version
ladyboot --help
```

The installed executable and library do not require a Lady checkout to load.
Cargo installs the executable; it does not install the Nix recipes, Nickel
profiles or native tools beside it. Commands that evaluate profiles require an
explicit trusted `--resources` directory, Nix, Bubblewrap, `prlimit` and the
pinned Nickel evaluator. Library callers supply the same directory through
`ArtifactRequest.resources`. There is no automatic resource download.

Acquire the matching recipes explicitly into a new directory:

```sh
git clone --branch ladyboot-v0.1.0 --depth 1 \
  https://github.com/f1b0-gh/lady.git ladyboot-resources-0.1.0
cd ladyboot-resources-0.1.0
RECIPES="$PWD/crates/ladyboot"
```

Review the release tag's commit and recipe provenance before trusting this
source. A versioned tag names the intended release; it is not a signed
attestation. Keep `flake.nix`, `flake.lock`, `nix/`, `profiles/` and `tests/`
together. The Cargo source archive also includes these resources, but Cargo's
installation cache is not their runtime location. Preserve the pinned locks and
recipe inputs; select changes explicitly and regenerate affected artifact locks.

Prepare the evaluator explicitly, then evaluate a profile:

```sh
nix --extra-experimental-features 'nix-command flakes' build \
  "path:$RECIPES#nickel" --no-link --no-update-lock-file --no-write-lock-file \
  --max-jobs 1 --cores 2
ladyboot explain --config "$RECIPES/profiles/base.ncl" --resources "$RECIPES"
```

These acquisition and Nix commands can download their inputs. Recipe selection
is an execution trust decision: neither Cargo installation nor an inventory
report authorizes running unreviewed recipes. Keep build outputs and receipts
outside the resource directory. The source-build examples below use the same
explicit resource interface.

## Profiles and needs

| Profile | Purpose |
| --- | --- |
| `profiles/base.ncl` | Hardware-independent bootc baseline |
| `profiles/virtio.ncl` | Baseline with supported virtual-machine devices |
| `profiles/network-vm.ncl` | DHCP VM, guest agent and diagnostics |
| `profiles/podman-vm.ncl` | Rootless Podman and explicit runtime-network policy |
| `profiles/podman-debug.ncl` | Same identity/policy with additional runtimes and diagnostics |

| Need | Selection |
| --- | --- |
| `bootc-base` | Required kernel, initramfs, bootc, OSTree, systemd, shell, modules and CA trust |
| `virtio-vm` | Virtio disk, network, console, entropy and balloon modules |
| `qemu-agent` | Explicit guest management channel; requires `virtio-vm` |
| `network-dhcp` | DHCPv4 on `en*`, default-deny firewall; no DNS/time/registry destinations |
| `diagnostics` | iproute2 and ethtool; no service or network grant |
| `offline` | Rejects composition with either network need |
| `podman-rootless` | Podman, crun, pasta, user sessions and persistent storage; explicit `podman` contract |
| `network-runtime` | Explicit IPv4 interface, DNS/NTS and ingress/egress; explicit `network` contract |
| `podman-debug` | Optional CRIU/libkrun/runc support; requires `podman-rootless` |

Unknown/duplicate needs, unsupported fields and conflicts fail. Arbitrary package
overrides are unsupported. Command collisions require an explicit catalogue
winner and reason. Recipes remain pinned to nixpkgs
`1c89083e451e891152365b799595cf7790a43325` and Nickel 1.18.0.
The Podman role selects GNU `cp` from already-delivered coreutils so bootupd can
copy OSTree-deduplicated EFI files onto FAT. Other BusyBox commands are unchanged.

The following installation fixes require the current source checkout.
The Podman role configures GRUB to find Boot Loader Specification entries under
`/boot/loader/entries` on a shared root filesystem, falling back to GRUB's
default lookup for a separate boot volume.

The base selects the same composefs-enabled `ostree-full` build as the pinned
bootc package. The initramfs, deployed helpers and package plan use that one
selection. On new installations `/home`, `/srv` and `/root` link to
`/var/home`, `/var/srv` and `/var/roothome`. Systemd creates these directories
under persistent storage. Review existing paths, data and local tmpfiles
overrides before upgrading an older deployment. The recipes do not migrate data.

Example endpoints are synthetic documentation addresses. Select real endpoints,
server identities and trust explicitly before deployment. Profiles do not create
SSH access, credentials, signing state, workloads or automatic updates. Compiled
service code or a permitted destination does not prove a service is active.

## Build and inspect

First follow the root build prerequisites, then from the Lady root:

```sh
cargo build -p ladyboot --locked
cargo run -p ladyboot --locked -- explain \
  --config "$PWD/crates/ladyboot/profiles/base.ncl" \
  --resources "$PWD/crates/ladyboot"
```

Native evaluation requires Nix and the confined Nickel evaluator. Resource
recipes are explicitly trusted inputs. Keep build outputs and receipts outside
the recipe source. From `crates/ladyboot`:

```sh
RECIPES="$PWD"
ARTIFACTS=$(mktemp -d)
cargo run -p ladyboot --locked -- diff \
  --config "$RECIPES/profiles/base.ncl" \
  --other "$RECIPES/profiles/network-vm.ncl" --resources "$RECIPES"
cargo run -p ladyboot --locked -- lock \
  --config "$RECIPES/profiles/virtio.ncl" --resources "$RECIPES" \
  --output "$ARTIFACTS/profile.lock.json"
cargo run -p ladyboot --locked -- plan \
  --config "$RECIPES/profiles/virtio.ncl" --resources "$RECIPES" \
  --lock "$ARTIFACTS/profile.lock.json"
cargo run -p ladyboot --locked -- build \
  --config "$RECIPES/profiles/virtio.ncl" --resources "$RECIPES" \
  --lock "$ARTIFACTS/profile.lock.json" --receipt "$ARTIFACTS/image.receipt.json"
cargo run -p ladyboot --locked -- inspect --receipt "$ARTIFACTS/image.receipt.json"
```

`check`, `render`, `lock`, `plan`, `explain` and `diff` do not build an OS image.
Nix explanation forbids import-from-derivation; Nickel evaluation is bounded and
network-isolated. Existing locks/receipts require explicit `--replace`; stale
inputs fail. None of these operations installs an OS.

### Command options

All commands except `inspect` require `--config PATH` (the Nickel profile) and
`--resources DIR` (the trusted recipe directory, normally `crates/ladyboot`).
`plan`, `build` and `test` also require `--lock FILE` from `lock`; they re-evaluate
the inputs and reject a mismatch. Commands print JSON to stdout, including when
they also write an output file. Use `ladyboot COMMAND --help` for command syntax
or `ladyboot --version` for the binary version.

| Command | Additional options and behavior |
| --- | --- |
| `check` | Validate the profile and report evaluated inputs; no output file required. |
| `render` | Print evaluated profile JSON; optional `--output FILE` also saves it. `--replace` requires `--output` and permits replacing that file. |
| `explain` | Resolve the selected packages and needs. Optional `--rootfs PATH` adds verified observations from an already realized rootfs. |
| `diff` | Required `--other PATH` selects the second Nickel profile, evaluated with the same resources. |
| `lock` | Required `--output FILE` saves the input lock; `--replace` permits replacing an existing lock. |
| `plan` | Optional `--target VALUE` selects the artifact to describe; defaults to `bootc-image`. |
| `build` | Required `--receipt FILE` records the built artifact. Optional `--target VALUE` defaults to `bootc-image`; `--replace` permits replacing the receipt. |
| `test` | Required `--receipt FILE` records built artifact checks; equivalent to `build --target checks`. `--replace` permits replacing the receipt. |
| `inspect` | Required `--receipt FILE` selects an existing receipt to verify against the local Nix store; no profile or recipe options. |

For `plan` and `build`, targets are `bootc-image` (OS archive), `rootfs`
(assembled filesystem), `kernel`, `initrd`, `boot-test-rootfs` (test overlay),
and `checks` (artifact checks). For example, after the lock step above:

```sh
cargo run -p ladyboot --locked -- build \
  --config "$RECIPES/profiles/virtio.ncl" --resources "$RECIPES" \
  --lock "$ARTIFACTS/profile.lock.json" --target rootfs \
  --receipt "$ARTIFACTS/rootfs.receipt.json"
```

Explanation separates requested needs, planned native versions/store identities,
services/network/persistence, and observed files. `explain --rootfs PATH` verifies
the complete rootfs inventory and agreement with the selected plan before reporting
observations. It does not invent PURLs, a complete SBOM or future compressed sizes.
Regular-file byte totals are distinct from OCI size and complete Nix closure size.

The rootfs stores runtime objects under `/usr/lib/nix/store`, reached through
`/nix`. Its assembly manifest covers regular files, directories, symlinks, kernel,
initramfs, modules and generated configuration. Only the manifest excludes itself;
its digest is in the receipt. The archive check compares final layer entries
against this inventory. Rust checks hashes with count/byte/time limits and rejects
unexpected paths. A store-reference graph alone is not a delivered-file inventory.

Receipts retain rootfs NAR and inventory digests. `inspect` checks local Nix
identities and all recorded rootfs bytes; it does not authenticate an external
author or rehash an OCI archive's NAR. A receipt is not a signed attestation or
proof of boot, installation, update or rollback.

## Direct Nix outputs and checks

From this crate directory:

```sh
nix --extra-experimental-features 'nix-command flakes' build \
  path:.#bootc-podman path:.#bootc-podman-debug --no-link \
  --no-update-lock-file --no-write-lock-file --max-jobs 1 --cores 2 --print-out-paths
nix --extra-experimental-features 'nix-command flakes' build \
  path:.#checks.x86_64-linux.podman-rootfs \
  path:.#checks.x86_64-linux.podman-debug-rootfs \
  path:.#checks.x86_64-linux.podman-image \
  path:.#checks.x86_64-linux.podman-debug-image \
  path:.#checks.x86_64-linux.profile --no-link \
  --no-update-lock-file --no-write-lock-file --max-jobs 1 --cores 2
cargo fmt --check -p ladyboot
cargo clippy -p ladyboot --all-targets --all-features --locked -- -D warnings
cargo test -p ladyboot --all-features --locked
```

The default flake consumes `profiles/base.json`; Podman outputs consume
`podman-vm.json` and `podman-debug.json`. Checks compare all three with Nickel.
After an intentional profile change, update JSON using `render --output PATH`
(and `--replace` for an existing file). The CLI instead uses freshly evaluated,
locked JSON. Cargo outputs stay in Lady's `target/`, outside the flake source.

Images are Docker-format archives. Rootfs outputs end in `-rootfs`; disposable
qualification overlays end in `-test-rootfs` and add test-only Python/smoke images.
Do not count those overlays as production OS size. `tests/boot.py`,
`tests/podman_vm.py`, `tests/network_vm.py` and `tests/bootc_lifecycle.py` retain
explicit qualification drivers; use their `--help` and new owned output folders.
They do not grant access to unrelated disks, deployment credentials or state.

### Installed disk qualification

For this check and the native service checks below, run the commands from
`crates/ladyboot` in the current source checkout. The published 0.1.0 recipes
and drivers predate these changes.

Build `bootc-podman-lifecycle-installer`, `qemu`, `mkfs` and `firmware` from
the same flake. Supply their output paths in the variables below. Select a new
absolute output directory under an owned directory with room for the installer,
the sparse 16 GiB target and retained serial logs.

```sh
python3 tests/bootc_lifecycle.py --installer-rootfs "$INSTALLER" \
  --qemu "$QEMU/bin/qemu-system-x86_64" --mkfs "$MKFS/bin/mkfs.ext4" \
  --firmware "$FIRMWARE/FV" --output "$OUTPUT"
```

The default accelerator is TCG. Pass `--accel kvm` for a host with KVM access.
Only the installer uses direct kernel loading. The driver boots the installed
disk through UEFI, tests a truncated transfer and interrupts QEMU after staging
and syncing an update. The next boot must run the original image with no active
staged deployment. The guest retries the update and shuts down normally so
OSTree can finalize it. The driver checks the running and rollback digests
against the two OCI archives, persistent data, fresh boot IDs and identity
conflict handling. Inspect `result.json` and each serial log. This isolated
test has no NIC and does not qualify provider resets or Secure Boot.

### Native services

Before signing a trusted image with native services, check each program in
the final assembled rootfs. Declare the guest paths and actual launch mode in
a JSON file. Use `direct` when the kernel should open the embedded interpreter,
or `loader` (the default) when the service invokes glibc's loader explicitly.

```json
[{
  "program": "/usr/libexec/site/worker",
  "interpreter": "/usr/libexec/site/runtime/ld-linux-x86-64.so.2",
  "library_paths": ["/usr/libexec/site/runtime"],
  "invocation": "loader"
}]
```

```sh
python3 tests/qualify_native_runtime.py --rootfs "$ROOTFS" \
  --contract "$NATIVE_CONTRACT" --bwrap "$(command -v bwrap)"
```

The driver executes guest code with Bubblewrap in an isolated namespace with
the guest root mounted read-only. The JSON report records the interpreter,
launch mode and resolved libraries. Host libraries cannot fill missing guest
dependencies. Use only reviewed executables and recipes.

The direct-kernel driver `tests/boot.py` accepts the same `--native-contract`
file with `--bwrap` and writes `native-runtime.json` before boot. Add
`--systemd-analyze "$(command -v systemd-analyze)"` and one
`--service-unit NAME.service` per installed unit to check executable paths
and record `service-units.json`. Check service accounts, credentials and
restarts separately in the booted guest.

## Runtime and network boundaries

Minimal Podman disables crun CRIU/libkrun support and extra Podman runtimes,
removing CRIU/Python, libkrun/libkrunfw and runc branches. Debug retains these
optional capabilities. Seccomp, capabilities, namespaces and systemd cgroups
remain. This uses upstream build options, not a source fork or post-build deletion.
Both variants share accounts, subordinate IDs, persistent paths and network policy.

Rootless pasta opens host sockets; host input/output policy governs its traffic.
The [network matrix](network-flows.md) documents actual flow grants and current
qualification limits. Firewall updates replace only the `inet ladyboot` table
atomically. Existing established/related sessions can outlive grant revocation;
new-connection checks are separate. Networkd requires firewall loading first.
Network readiness uses a bounded interface wait; Quadlet ordering is not a strict
prohibition on starting workloads while networking or time synchronization fails.

The production image enables no application Quadlet. The NIC-less test explicitly
opts out of its network dependency and uses a service drop-in for cleanup by
container ID. Its collision-preservation result does not qualify unmodified
upstream name-based cleanup. Stable generator aliases under
`/etc/systemd/{system,user}-generators` target `/usr/lib`; local overrides across
bootc updates still need lifecycle qualification.

## Authenticated time

`network-runtime` requires `nts = [{ server = "nts.test", address = "192.0.2.1" }]`;
the old `ntp` field is rejected. Sources have unique explicit DNS identities and
IPv4 addresses. Hosts entries bind those identities. ntpd-rs uses NTS only, with
SRV discovery disabled, normal TLS validation and an explicit CA bundle.
`SSL_CERT_DIR` is unset. The native client pins each negotiated endpoint to its
expected IP:123; the firewall permits TCP/4460 and UDP/123 only for declared NTS
addresses. Generic egress cannot reopen these pairs elsewhere.

One authenticated source suffices. Corrections are bounded to 1,800 seconds;
initial certificate validation requires a sufficiently accurate RTC. Threshold
failure needs administrator intervention, not a restart loop. Workload startup
is not gated on synchronized time. Valid cookies may support authenticated time
during a key-exchange outage; they are not an unauthenticated fallback.

The dynamic service user has only CAP_SYS_TIME and a private observation socket.
No time-server or metrics service is activated. Timesyncd is compiled out/masked.
Bootc preserves local `/etc`: explicitly reconcile old units, drop-ins and time
configuration before an upgrade. No historical state is silently adopted/deleted.

## Qualification and provenance

The [dated network matrix](network-flows.md) records isolated NTS and both Podman
variant qualifications. These are historical observations, not a rerun by this
source publication. Full bootc installation, UEFI lifecycle/update/rollback,
Secure Boot and Proxmox qualification remain separate pending work. Unsigned
shim and pinned GRUB are not a Secure Boot claim.

The [Secure Boot guide](secure-boot.md) describes the isolated OVMF probe,
its acceptance criteria and how a signed Nix-built payload could fit the bootc
installation and rollback path.

Retained native source selections, locks, advisory scope and maintenance duties:

- [Container runtime corrections](nix/container-security.md)
- [bootupd build provenance](nix/bootupd-dependencies.md)
- [ntpd-rs lock and endpoint policy](nix/ntpd-rs-dependencies.md)
- [Public synthetic TLS fixtures](tests/fixtures/network/README.md)

Historical raw results/PDFs referenced there are not bundled release evidence.
Source/fixture checks do not establish a fresh whole-image security clearance.
[Development rules](AGENTS.md) preserve the component and confinement boundaries.

[Published 0.1.0 source](https://github.com/f1b0-gh/lady/tree/ladyboot-v0.1.0) · [Archive checksum](https://crates.io/api/v1/crates/ladyboot/0.1.0)

[Architecture](ARCHITECTURE.md)
