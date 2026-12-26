# Firecracker gateway client (checkout only)

Ladyshell uses an [OpenShell compute service](https://docs.nvidia.com/openshell/v0.1.10/extensibility/drivers)
and a privileged local observer. The [private gateway qualification](../firecracker/README.md)
runs both with a jailed Firecracker VM and a synthetic export. The
[isolated fixture](#isolated-fixture) separately tests refusals with a
simulated service. For local KVM verification with an existing Docker
gateway, see the [paired check](../../docs/usage.md#require-both-openshell-and-firecracker-checkout-only).

## Host policy

In a host-controlled checks policy, set `checks.firecracker` to the exact
[plan](../../crates/ladyshell/src/publication_checks/firecracker.rs). Pin the
driver, VMM, jailer, kernel, root, guest and configuration SHA-256 values.
Specify positive vCPU, memory, process and disk limits. Add
`checks.firecracker_gateway` with the following required strings. The `gateway` and
`workspace` identify a configured OpenShell context. The `driver_version`
is the exact semantic version of the service. Provision its authenticated
gateway connection and the reviewed source image independently. Never
expose gateway credentials or the observer socket to a workload.

The gateway must be healthy and advertise exactly one driver. By default
the name and implementation must both be `firecracker`. The private VM
transport requires a separate `checks.firecracker_gateway.vm_runtime_sha256`
pin. This selects only `vm` with implementation `openshell-driver-vm` at
0.1.10. The observer must confirm the reviewed runtime digest before
creation. A stock VM or Docker gateway alone cannot authorize this mode.

The client creates a new offline sandbox without
providers, checks its effective policy and generation, transfers a frozen
export, compares inventories and runs the host-selected commands. It
requires successful deletion and positive host evidence of cleanup. A
failed attempt cannot switch to Docker. The paired `checks.appliance`
setting is mutually exclusive with this driver. The Rust embedding API
`firecracker::verify_with` takes its own host and rejects gateway overrides.

## Observer contract

The observer is an additional Lady host interface. OpenShell's compute
protocol alone does not establish the jailer's runtime state. The client
connects to `/run/ladyshell/firecracker/<gateway>.sock` and requires Linux
`SO_PEERCRED` to identify a UID 0 peer. Restrict access to trusted operators.
The observer must restrict clients and derive evidence independently from
the driver, supervisor and kernel. The submitted plan, gateway labels and
guest output cannot prove enforcement.

Each stream carries one JSON request followed by a write shutdown. The
[client](../../crates/ladyshell/src/publication_checks/gateway.rs) sends
schema version 1, an action, a fresh challenge, the target, plan, generation,
sandbox identity, gateway generation, image and policy hash. The first 32
hex characters of the generation are the `ladyshell.owner` label for a dedicated
driver. The last 32 follow `lady-check-` in the sandbox name. OpenShell
0.1.10 limits VM names to 19 characters, so the VM transport uses a
56-character owner and the final eight characters in the name. The driver must bind this pair
to one launch, its authenticated vsock channel and the OpenShell runtime
generation. Reject reuse on restart. The generation identifies a launch
and must never serve as its authentication secret.

Return one JSON object with exactly `request_sha256` (the lowercase SHA-256
of the exact request bytes) and `result`, then EOF. Replies are limited to
16 KiB with a five-second exchange deadline. The digest binds the reply to
the challenge. Peer authentication comes from the kernel.

| Action | Required result |
| --- | --- |
| `preflight` | `{"ready":true}` only when the reviewed plan and image are available. For the VM transport also return the verified `vm_runtime_sha256`. No launch occurs on this request. |
| `observe` | A fresh `Observation` for exactly this running sandbox, image, policy, channel and generation. Reject missing controls, host shares, providers, guest network interfaces and changed generations. |
| `removal` | A `Removal` for this generation proving termination and disk and socket removal. Support partial creation where the sandbox ID is still unknown. |

Unconfirmed cleanup leaves the host intent pending. Restore access to the
same gateway and observer before running verifier cleanup. A later receipt
cannot turn an interrupted check into a successful one.

## Isolated fixture

Build the checkout's Ladyshell CLI in `target/debug`. On Linux with
unprivileged user namespaces, Bubblewrap, Python 3 and the system Python
interpreter at `/usr/bin/python3`, run the following from the repository root.

```sh
python3 -B qualification/egress/compute.py
```

The fixture mounts a synthetic CLI and an in-memory observer socket inside
a disposable namespace. Its UID 0 is confined to that namespace. It checks
selection, missing and changed VM pins, replay, stale channels, NICs,
providers, restarts, incomplete removal and successful verification. It never uses the operator's gateway.
