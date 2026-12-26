# Ladyshell qualification from a checkout

Use the smallest test that exercises the boundary that changed. The default
workspace tests use synthetic inputs. Live tests require explicit local
prerequisites, make temporary resources and leave a report for review.
Run live campaigns sequentially on an isolated host. Other guests can share
per-UID process limits and competing builds can distort latency measurements.

| Change under review | Repeat | Evidence to inspect |
|---|---|---|
| Observation format or comparator | [Network tests](../tests/network.rs) and [26-probe Docker suite](egress/README.md#live-docker-run) | Original bytes, separately retained digest, ordered manifest, counts and policy contexts |
| Mission, lock, provider or effective grant | [Mutation tests](../tests/policy_mutations.rs), Docker suite and [repository canaries](egress/README.md#check-project-code-against-an-approved-destination) | Refused widenings, valid controls, receiver decisions and credential matches |
| OpenShell or Codex | [Real client through HTTPS](egress/CODEX.md), [client routing control](egress/README.md#check-client-routing-without-an-account) and repository canaries | Discovery, catalog, inference, resume, thread identity, structured response and refused adjacent traffic |
| Publication verifier or export | [Live separation test](egress/README.md#exercise-online-development-with-offline-checks) | Frozen inputs, stable source identity, bounded results and deletion |
| Agent requests or offline feedback | [Split execution](egress/README.md#exercise-online-development-with-offline-checks) and [single-use Firecracker](jailer/README.md#single-use-offline-checks) | Frame rejection, host pins, one verdict, no tool output, source binding and VM removal |
| Shared hardware or private verification | [Timing tests and worker placement](timing/README.md) | Source and supervisor teardown, restart slots, placement, controls and held-out predictions |
| Firecracker, kernel, driver or guest | [Offline isolation](isolation/README.md), [build and branch comparison](isolation/scale/README.md) and [nested jailer](jailer/README.md) | Input hashes, distinct generations, refusals, workload decisions, replay, resource ceilings and cleanup |

From the repository root, run the focused offline suites without starting
a gateway or a VM. The full [development checks](../docs/development.md#required-checks)
also cover the Rust tests.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo test --workspace --locked --all-features \
    --test network --test policy_mutations
python3 -B -m unittest discover -s qualification/egress
python3 -B -m unittest discover -s qualification/timing
python3 -B -m unittest discover -s qualification/isolation
PYTHONPATH=qualification/isolation python3 -B -m unittest discover -s qualification/isolation/scale
PYTHONPATH=qualification/isolation python3 -B -m unittest discover -s qualification/jailer
```

Record the Jujutsu revision, runtime versions, fixture hashes and host load.
Choose a fresh output directory under `.local/`. Retain failed runs and
their journals. Treat a missing observation or a timeout as inconclusive.
A report conveys no authority. The Firecracker fixtures cannot replace
production OpenShell admission.
