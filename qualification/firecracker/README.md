# A private OpenShell Firecracker gateway (checkout only)

This Linux x86-64 qualification runs a disposable OpenShell 0.1.10 gateway
with its real VM compute driver, supervisor and TLS bootstrap. It creates a
synthetic sandbox, confirms the offline policy, executes a probe and deletes
it. Two Ladyshell publication checks then use that prepared image. One
export contains the expected file and one contains a deliberately changed
line. The second command must exit 47. Both jobs must release their
private disks and use distinct gateway and VM generations. A third check
exercises the [dedicated worker](../timing/README.md) with public edits
and a separate private file, then tries to replay the same job. Its
scheduler record is synthetic and confined to the fixture's private mount
namespace. This tests the real guest and worker lifecycle on one machine.
Physical separation requires a separate two-host measurement.

The fixture uses Akutan's Firecracker 1.19.0 release archive. The Akutan
6.1 guest kernel provides Landlock ABI v2. The OpenShell supervisor requires
at least v3. Both levels here use the pinned Ubuntu kernel package and
checked modules. Landlock remains mandatory.

## Run locally

Use a host with AMD nested KVM, access to `/dev/kvm`, unprivileged user
namespaces, Bubblewrap, the [native development tools](../../docs/development.md),
OpenShell 0.1.10 with `openshell-gateway` and the Linux VM driver, local
Docker with the [pinned Ubuntu 24.04 image](../isolation/microvm.py), a
trusted QEMU executable and firmware directory, Python 3.11 or newer,
`ss`, static BusyBox, socat, e2fsprogs, cpio, kmod, zstd and a C compiler.
Supply the [outer kernel package and modules](../jailer/nested.py) for
`7.0.0-44-generic`. Run from the checkout root as a regular user.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo +1.101.0 build --locked --bin ladyshell
export PYTHONPATH=qualification/isolation:qualification/jailer:qualification/egress
python3 -B -m unittest discover -s qualification/firecracker
python3 -B qualification/firecracker/run.py \
  --qemu "$QEMU" --firmware "$FIRMWARE" \
  --inputs "$AKUTAN/target/firecracker/inputs" --kernel-deb "$KERNEL_DEB"
```

The trusted gateway can access the host Docker socket to prepare the
pinned bootstrap image. Only the guest block devices and the authenticated
control channel cross into the workload VM. The run uses fresh CLI configuration, local certificates and an
ephemeral loopback port. Its temporary directory contains boot files and
private credentials. The fixture removes it on exit. Preserve the printed
digests and check result. The host generates pins for this run from its
own trusted build and the prepared cache. A new gateway needs a new review.

The [gateway client](../egress/compute.md) requires an explicit
`vm_runtime_sha256`. [Provisioning](observer.py) combines the lowercase
SHA-256 strings for both runtime library paths, the launcher, its settings,
QEMU, the outer kernel and the outer initramfs in that order. The pin is
SHA-256 over their concatenation. The plan separately pins the driver,
VMM, jailer, guest kernel, read-only bootstrap and prepared image disks,
and Firecracker configuration. Treat these values as local to the run.

## What enforces the check

- [The runtime](runtime.c) implements the small C interface consumed by the
  [versioned VM launcher](https://github.com/NVIDIA/OpenShell/blob/v0.1.10/crates/openshell-driver-vm/src/runtime.rs).
  Both library names point to the same private implementation under
  `OPENSHELL_VM_RUNTIME_DIR`. It accepts one VM shape, read-only boot and
  image disks, a writable overlay and a single guest-initiated control port.
  It has no host-share operation. The installed runtime stays untouched.
- [The launcher](launch.py) supplies only driver boot metadata. QEMU starts
  an outer VM without a NIC or filesystem share. [Guest root](init.sh)
  runs the jailer there. The inner VM uses one vCPU, 384 MiB of RAM and
  a 96 MiB private overlay. The VMM runs as UID and GID 65534 under a
  512 MiB cgroup memory limit, 24-task limit and one-CPU quota. The only
  workload channel is vsock port 5500. A byte relay carries OpenShell's
  authenticated protocol to its supervisor.
- [The observer](observer.py) verifies the approved runtime, image files,
  process ancestry, launch arguments, supervisor connection, generation
  and effective policy. Each observation challenges the outer guest over
  a separate serial port. Outer root checks the live jail, VMM executable,
  task credentials, seccomp and resource limits using its own kernel.
  The workload cannot access that port. The client also verifies the
  gateway independently. Deletion must remove the VM process, control
  socket and writable overlay before the receipt can pass.

Each observer handles a single generation on a trusted host. The gateway,
driver, observer and client share private user, PID and mount namespaces.
UID 0 there maps to the invoking
user on the laptop. The privileged jail checks run inside the outer KVM
guest. The fixture trusts the operator account and excludes hostile host
processes running as that user. It does not install a system daemon.
A reservation persists for the lifetime of the fixture. A restarted
observer must refuse a generation that was already reserved.
Use only the synthetic image and workload. The runtime depends on the
0.1.10 launcher ABI. Other versions require separate qualification.
