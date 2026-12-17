# Isolated check dispatch and timing measurements

These commands require the Ladyshell checkout on Linux. They are absent
from the 0.2.0 release. Use the [native prerequisites](../../docs/development.md)
and an inference-only mission with a nonzero check budget. Run the
controller as a trusted operator. Agents get only the fixed
[submission streams](../../docs/usage.md#offline-check-requests-checkout-only).
Keep state, queues, clocks used by the scheduler, credentials and evidence
outside all agent mounts.

An edit can make a passing test expensive when a private file matches a
condition. An online process sharing a CPU or disk may notice the change
even when every submission gets the same reply. Choose a mode before
claiming the first request. Use a single native source without continuous
handoffs, retained sandboxes or shared writable storage. Other workloads
on the host are outside the local controller's authority.

## Local verification

Use local mode only when the project can tolerate residual timing leaks.
The fixed schedule limits observation during verification. A process
starting later can still measure effects left by prior work. For sensitive
inputs, require independently provisioned physical separation. If that
placement is unavailable, leave the private check pending.

End the foreground session. Use a host-owned checks-only policy and the
local Docker gateway with OpenShell 0.1.10, the standard Unix socket,
systemd scopes and cgroups v2. For a check with a 30-second timeout, an
operator might choose a 90-second period to allow for provisioning,
inventory and teardown.

```sh
ladyshell isolation local --state "$STATE_DIR" --policy "$CHECKS" --window-seconds 90
```

The host claims one credit, verifies the source generation and captures
public edits under the exclusive lease. It records a restart block before
stopping the source. It checks the gateway, stopped container, removal of
the network supervisor and disappearance of both process groups before
opening any pinned private file. A separate offline OpenShell workload
uses a fresh writable layer. It receives no shared cache or host project
mount. Place build outputs outside the frozen project.

The period starts after confirmed stop. Command time is limited by the
remaining budget. Setup and cleanup can overrun a period. After checking
removal and allowing at least 40 ms of settling time, the controller uses
the first available period boundary, verifies stop again and starts a
new runtime generation. The original online container's public files and
request counters survive. The host checks the policy, provider, supervisor
and inventory before releasing the lease. A failed test uses the same
schedule as a passing one. Exit status 1 includes failures and overruns.
An overrun cannot authorize publication. Inspect `elapsed_ms`, `slot_ms`
and `restart_ms` in the host evidence. Startup jitter, missed slots,
residual caches, device queues and contention with unrelated processes
remain observable.

If observation or cleanup fails, the state stays blocked. Keep all
journals. The host can use the Rust `publication_checks::cleanup` API
for owned orphaned verifiers. Inspect source and supervisor process groups
on the host. Preserve the frozen export and reconcile the interrupted
generation before provisioning a fresh workspace. Never erase the block
to force a restart. Automatic recovery from an uncertain stop is unsupported.

## Dedicated verifier

Use a separate physical worker for sensitive inputs. The source mission
must have an empty private file list. Only the worker gets the private
directory, checks-only policy and prepared offline
[Firecracker gateway](../egress/compute.md). Give the worker its own
persistent, private state directory. Use a host scheduler with trustworthy
physical inventory and authenticated, independent file transport. The
controller cannot infer physical placement from VM identities.

1. On the worker, run `ladyshell isolation pins --policy "$CHECKS" --private "$PRIVATE"`.
   Review the complete private directory and checks before admitting their
   two digests. Both are recomputed by the verifier.
2. On each host the scheduler installs a root-owned
   `/run/ladyshell/placement.json` in a root-owned directory. Neither may
   be group or world writable. The example uses placeholders for the
   current boot ID, physical inventory and a single reservation.
   Times are Unix milliseconds. Replace them with an active reservation
   lasting at most 24 hours. Use a fresh 32-byte random lease identifier
   encoded in lowercase hex. Physical IDs are SHA-256 digests of stable
   identifiers from the physical inventory. Set `physical_host` to the
   appropriate member of the pair on each host and `boot_id` to that host's
   current `/proc/sys/kernel/random/boot_id`.

```json
{
  "schema_version": 1,
  "boot_id": "<local boot ID>",
  "physical_host": "<local physical ID>",
  "exclusive_verifier": true,
  "placement": {
    "lease": "<single-use reservation>",
    "source_host": "<source physical ID>",
    "verifier_host": "<different verifier physical ID>",
    "starts_ms": 100000,
    "verify_ms": 130000,
    "expires_ms": 430000
  },
  "image_id": "sha256:<approved worker image digest>",
  "policy_sha256": "<approved checks digest>",
  "inputs_sha256": "<approved private inventory digest>"
}
```

For the private VM driver, the worker can additionally set `archive` to a
canonical absolute host image archive path. In this case both hosts pin
the archive's SHA-256 in `image_id`. The path stays out of the ticket.
Ensure the scheduler maintains exclusive placement until actual cleanup,
including failures and late teardown. The scheduler is a trusted dependency.
A compromised scheduler can misrepresent physical hardware.

3. Between `starts_ms` and `verify_ms`, the source operator runs
   `ladyshell isolation dispatch --state "$STATE_DIR" --outbox "$OUTBOX"`.
   Use an existing local directory with mode 0700 outside the project
   and state. A full outbox (32 entries), expired grant or duplicate
   reservation stops dispatch. The returned job contains only
   `project/` and `ticket.json`. Transfer that complete directory and
   the independently authenticated ticket digest to the worker. Never
   expose queue occupancy, transfer failures, retries or completion to
   the agent. Schedule online sessions independently of the worker.
4. At the reserved verification time the host scheduler invokes the
   worker, supplying its own policy, private directory and state.

```sh
ladyshell isolation verify --state "$WORKER_STATE" --job "$JOB" \
  --sha256 "$TICKET_SHA256" --policy "$CHECKS" --private "$PRIVATE"
```

The worker consumes the lease once, verifies received edits, rejects
collisions and runs the merged tree through the pinned Firecracker
gateway. It checks placement during execution and before releasing
evidence. Only cleanup may continue after admission is lost. Preserve the
worker's state across restarts. A failed attempt requires a new reservation.
Do not return the evidence or verdict to the model.

## Review and publication

Inspect the authenticated host evidence and its SHA-256 independently.
Review the job, source generation, public export, check policy, private
pins, runtime, placement and cleanup before approving on the source host.

```sh
ladyshell isolation approve --state "$STATE_DIR" --evidence "$EVIDENCE" \
  --sha256 "$REVIEWED_SHA256"
```

Approval grants no signing or network access. The ordinary publication
path still checks its own policy. Only the exact retained export for the
latest isolated job can use its review. A new job invalidates the previous
approval. Ordinary live and retained verification are disabled for this
state. If publication also requires an independent check of the public
export alone, a missing matching receipt blocks publication. The merged
private check cannot replace that receipt. Preserve
the original evidence, including failed attempts. A host digest provided
by an untrusted sender is insufficient.

## Reproduce the measurements

For the real controller test, use the [local synthetic gateway](../egress/README.md)
and run `python3 -B qualification/egress/split.py --temporal-only`. It
checks passing, failing and over-budget commands, a fresh online generation,
private file removal and rejection of changed or stale evidence. The
[Firecracker fixture](../firecracker/README.md) runs the worker in a
private namespace using a synthetic reservation.

The smaller benchmark runs synthetic processes, independent of OpenShell.
It uses a fixed successful workload with a random private bit controlling
CPU, memory and disk demand. Each session contains one high and one low
trial in random order. The negative control uses constant work. The probe
measures only its own start delay, computation, allocation, file reads and
total latency. A fixed rule chooses one feature and direction using 32
training sessions. The remaining whole sessions are held out.

```sh
python3 -B qualification/timing/benchmark.py local --cpu "$CPU" \
  --scratch "$SCRATCH" --output "$RESULT" --samples 512 --slot-ms 56
```

Choose an allowed logical CPU, an existing scratch directory and a fresh
result path. Select the holdout size (256, 512 or 1024) and period (22 or
56 ms) in advance. The shared control must have a 95% Wilson lower bound
above 60%. The negative interval must include 50% and fit strictly inside
40–60%. The candidate must fit inside the same limits. The ten-point
tolerance applies to this predictor only. Repeated trials on one machine
can be correlated. Keep raw records, report host effects separately and
repeat on independent hosts before drawing deployment conclusions.

For a partitioned comparison have an administrator prepare two valid
[isolated cgroup partitions](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpuset-cpus-partition),
disable SMT, assign separate NUMA nodes and physical drives, and configure
[exclusive resctrl groups](https://docs.kernel.org/filesystems/resctrl.html)
with disjoint L3 masks. Launch each side inside its assigned partition.
The probe reads enforced settings before and after the run. It does not
change host settings. Memory controllers and interconnects may still be shared.

```sh
python3 -B qualification/timing/benchmark.py side --mode partitioned \
  --role "$ROLE" --group "$RESCTRL_GROUP" --start-ms "$START_MS" \
  --samples 512 --scratch "$SCRATCH" --output "$SIDE_RESULT"
python3 -B qualification/timing/benchmark.py join --controls "$RESULT" \
  --worker "$WORKER_RESULT" --probe "$PROBE_RESULT" --output "$SUMMARY"
```

Run `side` once per role (`worker` and `probe`) with the same future
Unix millisecond timestamp and sample count. For separate hosts use
`--mode dedicated` without `--group` on both hosts under the same reservation.
Start at or after `verify_ms` and finish before `expires_ms`.
When a second dedicated pair is available, pass
`--train "$OTHER_WORKER_RESULT" "$OTHER_PROBE_RESULT"` to `join`.
It rejects overlapping physical identities and selects the predictor on
the other pair. Synchronize clocks independently and retain clock-error measurements.
Discard runs where clock error prevents overlap. Each 40 ms slot allows
under 3 ms of worker delay. The probe must start within 4 ms of its
scheduled offset of 4 ms. Both sides must finish before the next slot.
Use `join` only with
trusted records from the same experiment. A missing placement, late worker,
invalid control or insufficient sample cannot qualify a deployment.
