# Build, recovery and branching measurements

Run this checkout-only comparison with the [offline lab prerequisites](../README.md#reproduce-from-a-lady-checkout).
Use only the two supplied synthetic fixtures. Firecracker runs without its
jailer. Do not send project files, credentials or arbitrary commands. The
lab neither signs nor publishes work.

## Workload

The [C export](aggregate.c) builds a telemetry index. Each guest compiles
three translation units with GCC's `cc1` at `-O2`, assembles them and links a
freestanding x86-64 executable. An independent check counts 32 sets of 65,536
records and checks bucket membership and summed latencies. The first candidate
(`add`) must exit 42. A one-line change shifts the bucket boundary by one key
(`off-by-one`) and must exit 41. Both candidates run the full workload.

Before work, the guest checks local IPC with a Unix socket pair. It observes
a Landlock denial for the otherwise readable canary, a seccomp denial for
path truncation and the result of a direct TCP connection to the documentation
address `192.0.2.1:443`. A successful connection, timeout or unexplained
error fails the run. The IPC control does not validate TCP reachability.
These observations cover the immediate syscall only. Use the independent
[network qualification](../../egress/README.md) for positive traffic controls
and receiver evidence.

## Run

Allow space for the prepared compiler, image cache, RAM snapshot and private
drives. Each run uses a new output directory. Set `inputs` to the directory
with the pinned Firecracker binary and kernel. Run from the repository root.
Reserve a window when host UID 65534 has no competing jobs. Docker's guest
uses this UID with a process limit of 32. Other host threads with the same
real UID can exhaust the allowance. Keep any refused run and repeat in a
new directory with the original limit.

```sh
export PYTHONPATH="$PWD/qualification/isolation"
lab=qualification/isolation/scale
python3 -B -m unittest discover -s "$lab"
inputs=/absolute/path/to/inputs
out=.local/isolation-scale
mkdir -p "$out"
revision=$(jj log -r @ --no-graph -T commit_id)
for backend in microvm docker firecracker; do
    unshare --user --map-root-user --net sh -eu -c '
        ip link set lo up
        exec python3 -Bu "$1/measure.py" "$2" --revision "$3" \
            --inputs "$4" --output "$5/$2"
    ' sh "$lab" "$backend" "$revision" "$inputs" "$out" || exit 1
done
```

Retain each printed report SHA-256 separately. The offline review reads those
three reports and checks source, host and toolchain consistency, execution
counts, decisions, probe outcomes, generation uniqueness and recovery events.

```sh
python3 -B "$lab/analyze.py" "$out" --microvm "$MICROVM_SHA256" \
    --docker "$DOCKER_SHA256" --firecracker "$FIRECRACKER_SHA256"
```

## Interpretation

- Each backend runs 30 fresh creations, alternating candidates. Stock VM has
  three private gateways with ten creations each. Report each first creation
  separately from cached starts. The campaign exercises three stopped VM
  restarts across gateway restarts, a Docker kill before commit, and the
  [paired Firecracker fault histories](../README.md#reading-the-evidence).
  A stopped VM restart does not represent a gateway crash in active use.
- Each of five prepared checkpoints supplies six additional serial restores.
  Each matched boot and restore receives the same candidate. `ready_ms` in
  the summary includes drive copying and checkpoint verification. The separate
  `restore_after_prepare_ms` interval begins with VMM launch. `cycle_ms`
  includes startup, admission, transfer, build, result and teardown of a
  single check. Image import, gateway startup, maintenance of checkpoint
  files between groups and separate recovery drills are outside this interval.
  `checks_per_s` uses that total. `builds_per_s` uses only work intervals.
  P50 is the median and p95 is nearest rank. Five observations make p95
  the largest sample for checkpoint preparation.
- The serial break-even estimate divides median parent launch, snapshot and
  parent teardown time by median paired cycle savings, rounded up. If the
  median saving is nonpositive the estimate is unknown. This calculation
  assumes repeated serial work under the same conditions.
- At each width of 1, 4, 8, 16 and 32 guests, compare a separate group of
  fresh boots to a group of restores. All guests must be ready before work
  starts. All remain alive through the second memory measurement. Compare
  group elapsed times both with and without one checkpoint setup cost.
  `batches_to_break_even` assumes each repetition would save the observed
  difference in group elapsed times and reuse the checkpoint. A null means
  the restored group took at least as long as a fresh group. Each width
  has one pair. Its per-guest p50 and p95 summarize guests in that group.
  Their cycle times include waiting for peers at both barriers. A group is
  omitted explicitly when available RAM, cgroup headroom or disk space falls
  below the [admission thresholds](clones.py).
- Serial RSS uses the process high-water mark for Docker's PID 1 and
  Firecracker's VMM. The stock VM value is the largest high-water mark
  among its launcher and immediate workers. Docker also reports cgroup
  peak memory. Group RSS and, where readable, proportional set size (PSS) cover
  all live VMM processes sampled at the two barriers. Shared pages count
  once per mapping in RSS. PSS apportions them across mappers. These samples
  do not include all host services or measure simultaneous peak memory.
  Report host load and sample counts alongside every comparison.
- `direct_ip` and `decisions` count every observed result, including
  interruptions, retries, concurrent guests and independent clean replays.
  These counts exceed the 30 serial trials per backend. A receipt hit verifies
  the previously stored result for that export without rebuilding.

## Probe the jailer independently

With the original release archive, the following preflight checks the
archive and executable digests and attempts to run only Firecracker's
version command through the jailer. It requires a temporary user, network
and mount namespace and refuses host root.

```sh
unshare --user --map-root-user --mount --net \
    python3 -B "$lab/jailer_probe.py" "$inputs/firecracker.tgz"
```

An unmapped UID or GID 65534 can prevent the jailer from changing ownership.
Keep a nonzero result as a failed prerequisite. Even a successful version
probe would leave guest launch, cgroups, authenticated control and lifecycle
enforcement unqualified. The comparison never switches execution modes.
