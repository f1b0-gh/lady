# Lady architecture

Suppose a lockfile contains two versions of a library. You want an agent
to propose an update, a private test to check it and a reviewer to decide
whether it can land. Lady keeps the inventory, the sandbox and the decision
to change a branch under separate controls. You can stop after any of them.
Building a bootable operating system is an independent workflow.

## What runs together?

Lady builds separate Linux executables. The arrows below show direct
dependencies between [workspace packages](Cargo.toml). An arrow points
from the caller to the library it uses in the same process.

```mermaid
flowchart TB
    accTitle: Dependencies among the seven Lady packages
    accDescr: The Ladybom CLI uses Ladybom and optionally its graph extension. The Ladyshell CLI uses Ladyshell, which calls Ladybom. Ladyboot and Ladyhost have no dependencies on other Lady packages.
    bomcli["ladybom-cli"] --> bom["ladybom"]
    bomcli -. graph feature .-> extension["ladybom-graph"]
    extension --> bom
    shellcli["ladyshell-cli"] --> shell["ladyshell"]
    shell --> bom
    boot["ladyboot"]
    host["ladyhost"]
```

| Executable | Entry point | What the operator chooses |
|---|---|---|
| `ladybom` | [Inventory CLI](crates/ladybom-cli/src/main.rs) | Source tree, report format and optional analysis |
| `ladyshell` | [Workspace root CLI](src/main.rs) | Mission, trusted resources, project and private state directory |
| `audit-validator` | [Document validator](src/bin/audit-validator.rs) | A findings or coverage document to validate offline |
| `ladyboot` | [Optional CLI](crates/ladyboot/src/main.rs) | System profile, trusted recipes and build target |
| `ladyhost` | [Host setup](crates/ladyhost/src/bin/ladyhost.rs) | Repository, GitHub App, signing identity and checks |
| `ladyhost-jjpr` | [Forge adapter](crates/ladyhost/src/main.rs) | Host configuration, candidate and integration request |

The [dependency checks](tests/check_boundaries.py) also cover external
dependencies. For example, Ladybom and Ladyshell can use source snapshot
utilities from `nickel-util` without bringing the graph engine into a
sandbox build. The [graph feature](crates/ladybom-cli/Cargo.toml) is on
by default for the Ladybom CLI.

## From a lockfile to a mission

In the [example project](examples/explorer-demo/README.md), two packages
use different versions of `demo-shared`. Ladybom takes a bounded snapshot,
[checks each input against its fingerprint](crates/ladybom/src/deps/mod.rs)
and parses Cargo, Python, npm and Go metadata. Source scanning runs locally
without package managers, project code, Nickel, OpenShell or network access.

The native report keeps identities, constraints, diagnostics and gaps.
[CycloneDX and advisory analysis](crates/ladybom/README.md#sbom-and-advisory-apis)
use the recorded identities. [Graph analysis](docs/dependency-graphs.md)
can show which parents depend on each version. Native traversal requires
an explicitly selected LadybugDB executable. A version that satisfies both
declared ranges still needs compatibility tests.

When the operator supplies a Ladybom report to Ladyshell, the host
independently selects the mission files and checks the entire report
before accepting it as a build input.

```mermaid
sequenceDiagram
    accTitle: How Ladyshell checks an optional inventory
    accDescr: Ladyshell calls Ladybom on the host-selected snapshot. A report mismatch or a changed source stops preparation before sandbox provisioning.
    participant H as Operator
    participant S as Ladyshell
    participant B as Ladybom library
    H->>S: lock, plan or apply with a report
    S->>S: Resolve mission and snapshot files
    S->>B: Rust call to scan_snapshot
    B-->>S: Inventory and diagnostics
    S->>S: Compare reports and recheck files
    alt Mismatch or source change
        S-->>H: Refuse the operation
    else Matching inputs
        S->>S: Continue preparation
    end
```

Follow [input preparation](crates/ladyshell/src/app/input.rs) through
[report verification](crates/ladyshell/src/deps/input.rs). The
[CLI regression](tests/lock_cli.rs) removes projects from a report.
All three operations refuse it and preserve the original lock. Installing
dependencies requires a separate [preparation policy](docs/dependencies.md).

## Where access is decided

The host owns the mission configuration, recipes, executable selection,
credentials and state directory outside the project. Treat project files,
agent messages and exported changes as untrusted inputs.

1. **Lock the inputs.** [Nickel evaluation](crates/ladyshell/src/nickel.rs)
   resolves the mission. The [environment lock](crates/ladyshell/src/environment_lock.rs)
   binds the configuration, recipes, binaries and network contract.
2. **Review the plan.** [Planning](crates/ladyshell/src/app.rs) combines
   desired inputs, retained state and runtime observations. It saves
   `plan.json` and `dependency-scan.json`. The source checkout's
   [`plan --explain` view](docs/usage.md#review-planned-access) displays
   requested access, changes and blockers. The saved plan stays the same.
3. **Provision.** For a new operation, [apply](crates/ladyshell/src/apply.rs)
   rechecks the [saved plan](crates/ladyshell/src/plan.rs) against current
   inputs. It journals progress, builds the selected image when needed and
   checks the resulting sandbox before recording it as current. An
   interrupted operation resumes against its own journal.
4. **Run.** The host invokes the [OpenShell CLI](crates/ladyshell/src/openshell.rs)
   for the selected gateway and workspace. Ladyshell checks runtime identity,
   ownership, effective policy and the required provider. OpenShell enforces
   the sandbox limits. [Admission](crates/ladyshell/src/policy.rs) records
   policy digests and a runtime generation. Traffic counts require separate
   [network evidence](docs/usage.md#review-network-observations).

### Keeping a test private

Under [inference-only access](docs/usage.md#mission-network-access), the
online project starts empty. A guarded Codex session can send text to the
model. The host reserves selected files by digest and executable bit for
offline checks. This separation matters even when only one POST is allowed,
as the [local experiment](crates/ladyshell/README.md#what-the-network-policy-allowed)
illustrates.

An agent can send a fixed signal through a host-provided pipe. The host
decides when to run the check and keeps its output.

```mermaid
sequenceDiagram
    accTitle: Private check with an OpenShell verifier
    accDescr: The host acknowledges a stored signal or refuses it. Later it can combine the current edits with private inputs in an offline verifier. Only the host receives the verdict.
    participant A as Online agent
    participant H as Host controller
    participant V as Offline verifier
    A->>H: check on stdin, then EOF
    alt Valid request within budget
        H-->>A: SENT on stdout
    else Refused
        H-->>A: FAIL on stdout
    end
    opt Host claims a request after the session
        H->>H: Capture edits and verify files
        H->>V: Stage copy and run host checks via OpenShell
        V-->>H: Command results
        H->>H: Verify inputs and clean up
    end
```

The [request counter and host cursor](crates/ladyshell/src/check/budget.rs)
advance separately. [Submission](crates/ladyshell/src/check.rs) can succeed
even if [verification later fails](tests/publication_checks/split.rs).
The host captures the edits when it takes the request. The
[temporary combined tree](crates/ladyshell/src/publication_checks/private.rs)
is discarded. Its checks cannot authorize publication of the online files.
For sensitive workloads, consider the [timing and placement limits](qualification/timing/README.md).

### Longer jobs and recovery

| Workflow | State the host keeps | What to check after interruption |
|---|---|---|
| [Retained execution](docs/retained-execution.md) | Receiver identity, fixed task definitions, invocation and output | Look up the original invocation. [Resubmission](crates/ladyshell/src/execution/runtime.rs) retrieves its record. |
| [Fixed worker](docs/sandbox-worker.md) | Pinned worker, generation, bounded storage and control records | Resolve uncertain execution and [seal and export storage](docs/broker-storage.md#sealed-storage-exports) before deletion. |
| [Native audit](docs/audits/usage.md) | Scope, findings, evidence and coverage | [Verify the retained run](docs/audits/run-format.md) and recover cleanup separately. |

## Getting a change into a repository

Review the [export and any checkout conflicts](crates/ladyshell/src/sync.rs)
on the host. A successful test leaves the choice of candidate, destination
and signing identity with the operator. Lady supports two independent paths.

**Jujutsu and GitHub.** The operator selects an exact bookmark and commit
for [Ladyhost submission](crates/ladyhost/src/lib.rs). The host keeps the
GitHub App credentials and signing keys. Submission can update branches and
pull requests. [Integration](crates/ladyhost/src/integration.rs) separately
checks the expected head and target, signatures, ancestry, checks, protection
and a fresh human approval of that head. It compares two observations before
dispatch and reads back the target. [Tests](crates/ladyhost/tests/integration.rs)
cover a stale approval, changed observations and an explicit push refusal.

**Direct Git publication.** Ladyshell also has a [host Git path](docs/usage.md#host-publication-and-recovery)
with an explicit remote and branch. A host policy can require signing and
[checks on the frozen export](crates/ladyshell/src/publication_checks.rs).
The [publisher](crates/ladyshell/src/publish.rs) records progress around the
push. If the reply is lost, [recovery](crates/ladyshell/src/publication_recovery.rs)
checks the recorded destination before any explicit retry. This path operates
independently of Ladyhost's GitHub review workflow.

## Building an operating system

[Ladyboot](crates/ladyboot/README.md) consumes a system profile and an
operator-selected recipe tree. It runs independently of the source inventory,
sandbox and forge workflows.

1. Rust snapshots the selected recipes, evaluates the Nickel needs and
   [validates the profile](crates/ladyboot/src/profile.rs). The artifact
   lock binds the configuration, evaluator and input hashes.
2. The [builder](crates/ladyboot/src/artifact.rs) checks those inputs again
   and invokes Nix on a staged recipe tree. Nix resolves pinned packages
   and assembles the requested target.
3. For a root filesystem or bootc image, Rust compares the
   [delivered inventory](crates/ladyboot/src/inventory.rs) with the resolved
   plan. The receipt connects the store identity to the associated root
   filesystem and inventory digest. [Inspection tests](crates/ladyboot/tests/inspect_receipt.rs)
   show which substitutions fail.

Artifact inspection, a direct kernel boot and a bootc install, update or
rollback exercise different properties. [Qualification](crates/ladyboot/README.md#qualification-and-provenance)
records them separately. Deployment belongs to the system operator.
