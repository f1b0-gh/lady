# Jailed Firecracker crash test on local AMD KVM

This checkout-only test starts an outer QEMU guest as an unprivileged user.
The host supplies no NIC, shared directory, daemon socket, provider or SSH
key. Only the disposable outer guest runs the
[Firecracker 1.19.0 jailer](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/jailer.md)
as root. The inner guest runs the fixed C workload from the
[backend comparison](../isolation/scale/README.md). Never run the init
script directly. The harness accepts no arbitrary project or host command.

## Reproduce

Use the [isolation lab prerequisites](../isolation/README.md), including
the verified Firecracker executable and Linux 6.1.188 guest kernel. Keep
the original x86-64 release archive as `firecracker.tgz` beside them.
The [release extractor](../isolation/scale/jailer_probe.py) verifies the
archive, Firecracker and jailer digests before use.

The outer guest additionally requires x86-64 AMD nested KVM, a trusted
QEMU executable with serial and KVM support, static BusyBox, socat, cpio,
dpkg-deb, modinfo and zstd. Allow 1 GiB of guest RAM and about 400 MiB
of temporary disk. Use Ubuntu's `linux-image-7.0.0-44-generic` package
version `7.0.0-44.44~24.04.1` for amd64 and its matching installed modules.
The harness checks the package and four decompressed modules against pinned
SHA-256 digests. It never installs packages, loads host modules or changes
virtualization settings.

Run from the Lady checkout root with absolute paths to the inputs. Set
`QEMU` to the trusted qemu-system-x86_64 executable. Use a new report
path for each run.

```sh
export PYTHONPATH=qualification/isolation
python3 -B -m unittest discover -s qualification/jailer
mkdir -p .local
python3 -B qualification/jailer/nested.py --qemu "$QEMU" \
    --inputs "$INPUTS" --kernel-deb "$KERNEL_DEB" \
    --output .local/jailed-recovery.json
```

Record the printed digest independently. The report includes the measured
input and script hashes, resource limits, guest observations and receipt
sequence. Recompute the file digest before using it. A digest alone does
not authenticate a host.

## What the checks establish

- The outer kernel exposes a different mount namespace and the expected
  chroot for the live VMM. The test compares the running executable with
  the pinned binary. Every observed thread must run as UID and GID 65534
  with no effective capabilities and seccomp filter mode enabled.
- The VMM must be the only process in its cgroup. The test reads the CPU
  quota of 50 ms per 100 ms, 256 MiB memory ceiling and 24-task limit.
  It checks the 8 MiB disk and file size limit and measures cgroup peak
  memory independently of the VMM process's peak RSS. The test checks
  configured limits without deliberately exhausting them.
- The inner guest uses a read-only root and private writable disk. Mandatory
  Landlock, truncation refusal, a working local socket pair, direct TCP
  failure and two stale authorization refusals precede each build.
- The host waits for a flushed receipt. A separate serial port instructs
  the outer guest to kill the VMM before acknowledgement. The outer guest
  verifies process exit, an empty cgroup, unchanged configuration, kernel
  and base disk, and removal of the jail and channel. Only the private work
  disk survives this cut. A new VMM must return the original result from
  that receipt, with fresh identities. A second kill removes all private
  state. The passing and failing patches use separate outer VMs.

This validates a closed fixture and local receipt recovery under nested
KVM. It does not qualify an OpenShell Firecracker driver, authenticated
multi-tenant control, cloud hosts, physical power loss or external effects.
The CLI's production Firecracker admission remains closed.

## Compare the jailed and unjailed workloads offline

After the [three backend runs](../isolation/scale/README.md), pass their
separately retained digests and the digest from the jailed run. The first
argument contains the three backend output directories.

```sh
PYTHONPATH=qualification/isolation:qualification/isolation/scale \
    python3 -B qualification/jailer/compare.py .local/isolation-scale \
    .local/jailed-recovery.json --sha256 "$JAILED_SHA256" \
    --docker "$DOCKER_SHA256" --microvm "$MICROVM_SHA256" \
    --firecracker "$FIRECRACKER_SHA256"
```

This checks both candidate binaries, the probe outcomes, the independent
replay histories and the two jailed recovery sequences. A network-unreachable
error and an explicit permission refusal remain separate observations.
Neither provides proof of full proxy or credential enforcement.

## Single-use offline checks

The checkout-only [host broker](../../crates/ladyshell/src/check/firecracker.rs)
can boot a separate, one-shot image for a live inference-only workspace.
This path uses the local nested AMD KVM prerequisites above. It needs no
host root privileges. The outer VM has no network interface. Its trusted
supervisor starts a jailed Firecracker guest with a fresh sparse 1 GiB disk
and verifies the live process and cgroup before transferring any source
to the inner guest.

### Prepare a trusted image

Build from a reviewed Lady checkout. Use the actual QEMU x86-64 ELF and
its matching firmware directory containing `bios-256k.bin`,
`linuxboot_dma.bin` and `kvmvapic.bin`. The loader, libraries and host
kernel remain part of the trusted host. Choose a new private output
directory outside the project being checked and its state.

```sh
PYTHONPATH=qualification/isolation python3 -B qualification/jailer/appliance.py \
    --qemu "$QEMU_ELF" --firmware "$QEMU_FIRMWARE" \
    --inputs "$INPUTS" --kernel-deb "$KERNEL_DEB" --output "$APPLIANCE"
```

Review the build inputs, [guest test](verify.sh), [worker](worker.c) and
resulting `vm.json` before recording its digest independently. The manifest
selects a host executable. Never accept it, its digest or the state path
from project files or an agent. The host checks the pin and stages exact
copies of the executable, firmware, kernel and initramfs before use.
The reviewed initramfs contains the jailer, VMM, guest kernel, base
filesystem and configuration. Changing the build or test requires a new
image and review.

For your own project, supply `--verifier /private/check.sh` at image
build time. The builder copies the trusted regular file into the read-only
guest as `/bin/verify`. It runs inside the guest in `/work`,
with the captured files in `project/`. Only exit zero passes. For example,
a host-selected script can run a project's BusyBox-compatible shell tests.

```sh
#!/bin/busybox sh
set -eu
cd project
exec /bin/busybox sh tests/check.sh
```

The image has BusyBox and a freestanding C toolchain. Add up to 64 trusted
standalone executables or scripts with repeated `--tool /private/tool-name`
options. The verifier and tools share a 48 MiB limit. Each tool is copied
by basename to a new file under `/bin`. Symlinks and collisions are refused.
The builder does not run extra tools or resolve their dependencies.
Use static executables or interpreters already in the image. Keep secrets
out of the tools and independent assertions in the reviewed verifier when
the project can change its own tests.

Building a v2 image requires the host's `/usr/sbin/mkfs.ext4` and
`/etc/mke2fs.conf`. The outer VM uses them to format the private disk.
The combined initramfs before the source request must fit in 192 MiB.

### Run and qualify

The default verifier compiles the three translation units of the synthetic
[aggregate workload](../isolation/scale/aggregate.c) from `export.c` at
the project root. Its fixed test expects exit 42. A different toolchain
or test needs a separately reviewed appliance. Each job requires a nonempty
export of regular files. The v2 host streams a GNU tar archive with long
names into the request. The inventory limits are 5,000 files, 16 MiB per
file and 256 MiB total, with an additional 32 MiB for archive overhead.
The filesystem and transport still impose path, inventory and time limits.
The host needs private space for the staged VM, archive and export.

| Resource | Single-use v2 job |
|---|---|
| Outer VM | 2,560 MiB RAM, 180-second host limit |
| Inner Firecracker | 1 vCPU, 512 MiB RAM, 1 GiB private disk |
| VMM cgroup | 1,600 MiB including tmpfs disk charges, 24 tasks, half of one CPU |
| Guest workload | 32 processes per UID, 288 MiB per file |

The original v1 manifest retains the 256 KiB ustar limit, 99-byte paths
and 90-second timeout. Build and independently pin a new image to use v2.
The crash-recovery fixture keeps its original limits.

```sh
printf 'check\n' | ladyshell check-request --state "$STATE_DIR"
# After the interactive session ends, run this on the host.
ladyshell check-pending --state "$STATE_DIR" \
    --firecracker "$APPLIANCE/vm.json" --sha256 "$REVIEWED_SHA256"
```

The host adds one opaque request to the outer initramfs. Only the inner
guest extracts the archive after checking its digest. Its supervisor keeps
the vsock connection, redirects all three standard descriptors of the
workload to `/dev/null`, closes other descriptors and denies new sockets.
The outer supervisor checks the generation and archive hash, kills the
VMM and verifies removal of the jail, socket, disk and cgroup before
reporting a verdict. The host waits for QEMU exit and scratch removal.
The retained `check-vm.json` is local evidence and cannot authorize publication.
A killed host broker can leave private scratch and an incomplete receipt.
Inspect those paths and local processes before removing any stale files.

Use the [local OpenShell fixture](../egress/README.md) with a disposable
synthetic provider to exercise both verifiers. Run it from the checkout
with the reviewed appliance. This test generates its own synthetic online
workspace and uses a simulated client.

```sh
LADYSHELL_TEST_VM="$APPLIANCE/vm.json" python3 -B qualification/egress/split.py
```

To exercise a full 256 MiB synthetic inventory separately from OpenShell
transfer, use a v2 image built with the default aggregate verifier. This
ignored test uses the same Rust archive builder, VM launcher, guest worker
and cleanup checks as the broker. Allow at least 2 GiB of temporary space
in addition to the Cargo build.

```sh
CARGO_TARGET_DIR="$PWD/target" LADYSHELL_TEST_VM="$APPLIANCE/vm.json" \
  LADYSHELL_TEST_VM_SHA256="$REVIEWED_SHA256" \
  cargo test --locked -p ladyshell --lib full_inventory_fits_a_fresh_jailed_appliance \
  -- --ignored --nocapture
```

The [paired publication policy](../../docs/usage.md#require-both-openshell-and-firecracker-checkout-only)
requires an independent OpenShell job and this appliance for one export.
The appliance has no OpenShell compute identity. Gateway-managed Firecracker
lifecycle, multi-tenant service and Azure hosting remain unqualified.
