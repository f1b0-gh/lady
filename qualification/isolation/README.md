# Offline isolation comparison

This opt-in Linux lab builds two tiny x86-64 assembly programs from a frozen
source export. One exits with the required status 42. A competing patch exits
with 41. Each guest assembles, links and tests its export. The host checks both
the source and binary digests across local Docker, the stock OpenShell
[MicroVM driver](https://docs.nvidia.com/openshell/v0.1.10/how-it-works/sandboxes/runtimes#microvm-driver)
and Firecracker.

**Run only the trusted fixture.** The VMM runs without a jailer. The lab has no
path for arbitrary project code, providers, publication, signing, host shares
or an agent. The closed test channel assumes a trusted host and a private
directory. Its ephemeral generation and capability check exercises stale
claims. It provides no production host authentication or gateway integration.

For repeated GCC builds, 30 trials per backend and groups of up to 32
Firecracker VMs, see the [scaling campaign](scale/README.md).

## Reproduce from a Lady checkout

Use an unprivileged x86-64 Linux account with KVM and Docker Unix socket
access, cgroup v2 with memory accounting, user and network namespaces,
Landlock ABI 2 or newer, Python 3.11+, Jujutsu, a static BusyBox at
`/usr/bin/busybox`, GCC with static libc, GNU binutils, Bash, e2fsprogs,
util-linux and iproute2. Install OpenShell CLI, gateway and VM driver 0.1.10.
The local Docker tag `ubuntu:24.04` must match the bootstrap image ID in
[microvm.py](microvm.py). The lab refuses a different image.

Prepare a trusted input directory outside the checkout with executable
`firecracker` from the [v1.19.0 x86-64 release](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.19.0)
and [Linux 6.1.188](https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261216-389b9d58e0cc-0/x86_64/vmlinux-6.1.188)
as `vmlinux`. [image.py](image.py) pins both SHA-256 values to the inputs
of the Akutan campaign at `1582fae0fac4e571f9b45ccf1c00b6da1518f99d`.
No sibling checkout, downloads or Cargo builds are used by the lab.

```sh
python3 -B -m unittest discover -s qualification/isolation
inputs=/absolute/path/to/inputs
mkdir -p .local
revision=$(jj log -r @ --no-graph -T commit_id)
unshare --user --map-root-user --net sh -eu -c '
    ip link set lo up
    exec python3 -B qualification/isolation/run.py run \
        --inputs "$1" --revision "$2" --output .local/isolation.json
' sh "$inputs" "$revision"
```

The account maps to root only within a temporary user namespace. The gateway
uses fresh mTLS credentials, a private database and loopback in a new network
namespace. It creates its own sandbox, validates effective offline policy
and complete provider absence before exec, and observes deletion. Docker uses a
new local image, no network and an 8 MiB tmpfs. The guest denies an otherwise
readable canary after applying mandatory Landlock on every backend. It caps
file size and per-UID process count, accounting for the stock supervisor's
existing threads. Only ephemeral sockets, keys, images, VMs and scratch are
removed. Keep the report and its printed digest independently.

```sh
python3 -B qualification/isolation/run.py check .local/isolation.json \
  --sha256 "$REPORT_SHA256"
```

The offline check verifies the report digest against the supplied value and
checks the reviewed harness, inputs and event sequences. It never loads a
recorded snapshot or executes an imported command. A digest cannot authenticate
the operator or machine. Rerun with a fresh report path after input changes.

## Reading the evidence

Each backend requests one CPU and 128 MiB. Docker uses quota and cgroup
memory while the VMs use virtual CPUs and guest memory. Compare the raw samples
on the same host and inspect load. The first stock VM start includes preparing
its image cache. Subsequent starts reuse that cache. The test makes no claim
about general build speed, equivalent memory overhead or network enforcement.

- `ready_ms` runs from launch to the confined guest nonce. Stock VM includes
  gateway checks. Firecracker reports separate `prepare_ms` for drive copying
  and, on restore, digest verification. `save_ms` includes checkpoint hashing.
- `work_ms` covers sending the selected export through receiving the build
  and test result. Divide 1000 by that value for checks per second. A receipt
  hit is a lookup. `remove_ms` covers Docker exit and removal, stock VM deletion
  or Firecracker kill and socket teardown.
- `peak_rss_bytes` records the Linux process high-water mark at the result
  boundary. Docker additionally reports cgroup `memory.peak`. For the stock VM,
  inspect the launcher and its immediate workers separately. RSS omits other
  host services, includes shared pages and can miss later teardown peaks.
- The guest waits on vsock before receiving any project bytes. Each restore
  verifies memory, VMM and device state, base and writable disk, kernel and
  VMM binary. The parent stays paused during a sibling cancellation. Branches
  receive separate writable disks, sockets, fresh nonces and authorization.
- Each patch has a normal history and three fault histories. Kill the VMM
  before receipt creation, after the exclusive write and filesystem flush, or
  after discarding the reply at the host. A fresh boot on the surviving disk
  may redo the pre-write build. Committed operations must return a receipt hit.
  Compare each history to a separate clean boot after discarding the snapshot.
  The stock VM separately stops, restarts its gateway and resumes the same
  sandbox. Docker tests interruption and a fresh run on empty tmpfs.

Only the application decision, result and receipt events replay. Time, entropy,
device state, kernel scheduling, physical power loss and model behavior remain
outside the comparison. The receipt is local test state. Restoring memory
cannot retract host actions. Requalify Docker's cgroup layout, OpenShell's
bootstrap, supervision and policy formats, and Firecracker's API, kernel,
snapshot and vsock behavior on upgrades.

## Exercise the publication test adapter

The ignored Driver test can use [publication.py](publication.py) with
`--inputs` and exactly one `--fixture` of `add` or `off-by-one`. Each
invocation boots a fresh VM, observes the VMM configuration and seccomp
state, and checks guest Landlock before accepting fixture instructions.
The adapter accepts no external project files or commands.

```sh
printf 'install\ninventory\ncheck\ninventory\ndelete\n' |
  python3 -B qualification/isolation/publication.py --inputs "$inputs" --fixture add
```

The adapter prints a JSON line on readiness and after each request. The
first install and both inventory observations must return the same digest
for one non-executable `export.s`. Only `add` should pass. `delete` is valid
at any step and is acknowledged after VM and scratch cleanup. Premature
EOF, a request out of order or a timeout aborts the session.

The adapter reports `jailer: false`. Treat this result as a trusted local
experiment only. Production qualification still requires an authorized
jailer environment, independent host resource enforcement, a protected
control channel and integration with the runtime's authorization checks.

To exercise the Rust publication driver interface on both fixture exports
from the repository root, set `inputs` to the absolute directory above.

```sh
CARGO_TARGET_DIR="$PWD/target" LADY_FIRECRACKER_INPUTS="$inputs" \
  cargo test --locked --workspace --all-features --test publication_checks \
  firecracker_driver -- --ignored --nocapture
```

### Trusted host integration

The checkout exposes a [Rust host interface](../../crates/ladyshell/src/publication_checks/firecracker.rs)
for an independently implemented OpenShell Firecracker driver. The stock CLI
refuses a host checks policy with a `firecracker` field before launching any
verifier. The lab adapter lacks the authority to satisfy this interface.

An embedding host calls `firecracker::verify_with` with its loaded host checks
and a trusted driver. The `firecracker` object pins SHA-256 digests of the
driver, VMM, jailer, kernel, root, guest executable and configuration, and
sets positive CPU, memory, process and disk limits. The host must measure the
live generation and configuration from the owned VM, enforce the jailer,
seccomp, mandatory guest Landlock and limits, and check its private writable
disk and read-only base. No NIC, provider or share is allowed. The authenticated
vsock endpoint must use the fresh host generation. The generation identifier
is public and cannot serve as authentication by itself.

The shared publication verifier also requires the effective OpenShell offline
policy and complete empty provider discovery. It checks inventory around each
command and requires removal of the owned VM, socket and disk before acceptance.
Policy selection, observed identities and the export are bound into the receipt.
The [host contract tests](../../tests/publication_checks/firecracker.rs) use a
synthetic driver to test refusals separately from the real unjailed VM test.
No stock Firecracker compute driver or Docker broker guarantee is assumed.
