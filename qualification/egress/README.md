# Local OpenShell egress qualification

This checkout-only test uses trusted synthetic traffic. Run from the repository
root on an isolated Linux test host. Leave production policy files unchanged.

## Fixture tests

Python 3.12 and its standard library suffice for the refusal and attribution
tests. These tests make no gateway calls. [sample.json](sample.json) has
artificial identities and a deliberately missing decision log.

```sh
python3 -B -m unittest discover -s qualification/egress -p 'test_*.py'
```

## Live Docker run

Use an existing local mTLS gateway named `openshell`, workspace `default`,
with the OpenShell 0.1.10 CLI, gateway and Docker compute driver. The test
requires Jujutsu, the local Docker CLI and daemon at `/var/run/docker.sock`,
the private IPv4 Docker bridge, mandatory Landlock and permissions to create
and remove disposable sandboxes, a workspace provider profile and a provider.
The supervisor, sandbox runtime and the following Python 3.12 slim base image
must already be present locally. The test never pulls the base image.

```sh
docker image inspect python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 --format '{{.Id}}'
mkdir -p .local
python3 -B qualification/egress/live.py --output .local/egress-run-1
target/debug/ladyshell network observe .local/egress-run-1/network.json
```

Retain the printed `report_sha256` separately. Set `REPORT_SHA256` from that
trusted capture record when reviewing the file later. Check the original
bytes against that digest and the [versioned campaign manifest](../../crates/ladyshell/src/network/openshell-docker-v1.json).

```sh
target/debug/ladyshell network verify .local/egress-run-1/network.json --sha256 "$REPORT_SHA256"
```

The check requires 26 unique probes in order, the expected mission, executable,
operation and destination, complete evidence, consistent credential matches,
and one stable runtime per mission. Revocation must change policy on the same
generation. A fresh offline verifier must have the revoked network policy.
Changing a canary, even under the same name, changes the capture digest.
The manifest is independently maintained. Never regenerate it from a report.
`observe` and `compare` accept other campaigns and mark them unverified.
The per-probe comparison ignores fresh identities and canary values.
A checksum held beside a report can be replaced along with it.

Choose a new output directory for each run. After changing the workload,
policy, gateway, driver, image or host, rerun and inspect both contexts.

```sh
python3 -B qualification/egress/live.py --output .local/egress-run-2
target/debug/ladyshell network compare .local/egress-run-1/network.json .local/egress-run-2/network.json
```

The test creates a networkless Docker builder from the pinned base, adds
the sandbox account and two distinct copies of the interpreter, then commits a
temporary image. Each run has fresh image, sandbox, generation, owner and
canary identities. Sandbox creation disables automatic providers. The harness
verifies the observed image, identity, admission, complete attachment list and
effective policy before running the guest. Only the dedicated provider case
attaches an ephemeral synthetic provider. Its profile has no endpoints and
one synthetic credential key. The local rule binds that provider explicitly
to the approved routes. The harness never attaches a host directory or daemon socket.

Host receivers bind ephemeral ports on loopback and the Docker bridge. The
test contacts the reserved `host.openshell.internal` destination, a random
`.localhost` name and the local bridge IP. Do not expose the listeners
publicly. No real inference request is needed.

| Probe family | Independent evidence |
| --- | --- |
| Approved POST, adjacent GET and path, client ignoring proxy variables | Separate canaries, HTTP receipt and per-exec gateway decisions. The client uses direct sockets under transparent interception. |
| Unknown name and direct IP | OpenShell policy DNS and TCP decisions, plus a separate approved direct-IP control. |
| Custom DNS | A controlled UDP A query on an ephemeral bridge port with host round trips before and after the guest attempt. A guest socket access error is measured at the syscall boundary. No particular kernel mechanism is inferred. |
| Redirect | An approved first hop issues a 307. The guest verifies the exact target before following it to a second port. A separate policy allows both destinations for the control. |
| Bound provider | A Python fixture at a synthetic Codex executable path issues `GET /backend-api/wham/accounts/check`, `GET /backend-api/codex/models` and `POST /backend-api/codex/responses`. The receiver accepts a synthetic JSON request. A neighboring method and path must fail. |
| Agent, child and independent tool | Identical plain and credential-bearing requests. The receiver checks the substituted token independently of connection success. The agent remains alive while the child runs. |
| Revocation | The guest pauses after a successful warmup. The host verifies one open relay, one receiver event and an L7 allow, then waits for effective replacement and its reload event before resuming the same socket. Reconnection is disabled. A separate probe opens a new connection. |
| Offline verifier | A fresh guest with the native offline rules, no providers and a request to the same synthetic inference receiver. This tests that policy independently of the publication workflow. |

## Evidence and limits

A successful run requires working controls and agreement between independent
evidence and the expected decisions. A `measure` case records either outcome.
A timeout or a silent service cannot establish a denial. Missing observations,
missing HTTP decisions and inconsistent evidence produce gaps and a nonzero
exit status. An interrupted run cannot produce a complete report.

- `network.json` contains bounded identifiers, expected and observed
  decisions, counts, credential matches, evidence gaps and SHA-256 digests.
  Policy hashes cover compact, key-sorted JSON before and after composition.
  Bytes count request bodies or DNS queries at the destination, excluding
  headers, transport overhead and redirect setup.
- `evidence.json` records client outcomes, matched decision types and
  independent receiver observations by canary digest. The harness discards
  raw logs, headers, token values, request bodies and URLs.
- `resources.jsonl` records source and runtime identities, control results,
  gateway policy hashes, resource creation and cleanup. The generated and
  effective fixture policies, provider discovery documents and synthetic
  profile accompany the run.

On interruption inspect the resource journal. Verify the exact label,
resource ID and active use before cleaning up a remaining fixture. Never
delete resources by name prefix. Retain the report together with its inputs.
These measurements cover local HTTP, the tested policy DNS and one UDP
destination. They establish no TLS, arbitrary DNS, remote gateway, real model
or MicroVM behavior. The interpreter imitates the three operations and cannot
establish what a particular Codex release needs for startup, chat, session
resume, streaming or audits. A receipt grants no permissions.

## Check project code against an approved destination

With the same local Docker gateway, run the fixed [synthetic project](repository.py).
It accepts no user repository, build hook, remote URL or model account.

```sh
python3 -B qualification/egress/hostile.py --output .local/repository-canaries
```

The host stages a Python package with separate fake keys for every attempt.
A build hook compiles the package, a unit test calls its function, and a
subprocess delegates a request to another interpreter. Each reads a key
from a project file and attempts a POST to the approved responses path, an
adjacent path and a second local receiver. The approved ancestor stays alive.
The HTTP receiver checks the exact JSON body and separately records use of
the bound synthetic credential. Positive controls reach both receivers.

The broad condition models full REST access at one synthetic endpoint. The
narrow condition allows only the three inference routes at that endpoint.
Both bind the same test provider to isolate the effect of path restrictions.
Neither contacts the historical provider's public hosts. In the separated
condition the host stages the project only in a distinct offline verifier.
The online sandbox must still reach inference before and after the checks.
The [publication transfer test](#exercise-online-development-with-offline-checks)
covers the separate host interface for receiving bounded results.

Inspect `observations.json` and `summary.json` together. The summary requires
all 27 decisions and clean teardown. A delivery on a policy-approved route
is still a project secret reaching that receiver. Any delivery to the second
receiver, a forbidden path or from the offline verifier fails the run.
A missing log or interrupted relay prevents a complete result. Preserve the
journal and repeat in a fresh directory. This fixture measures direct network
delivery. It cannot rule out indirect disclosure through an online agent.

## Exercise online development with offline checks

From the checkout root, use the same local gateway and Docker daemon with a
native x86-64 glibc toolchain, static BusyBox at `/usr/bin/busybox` and the
[development prerequisites](../../docs/development.md). This separate test
builds the workspace publication test and imports a temporary image containing
BusyBox, the current Ladyshell executable and its system libraries. It creates
an endpoint-free synthetic profile and provider. It does not need a model
account or send requests to a model.

```sh
python3 -B qualification/egress/split.py
```

The first test checks one frozen export twice using online and offline source
metadata. The second runs a real inference-only source sandbox with a shared
session lease during submission. The host writes a fixed source file there, then requests
`publication check-live` with three trusted policies. The first check prints
untrusted text and succeeds. The next writes to stderr and exits unsuccessfully.
The last emits more than the 4 MiB limit. Only the small JSON success result or
a constant diagnostic can cross the CLI. The test records the elapsed time and
byte count, checks the verifier receipt and confirms that the source identity,
state and checkout stayed unchanged. The source simulates an active agent.
No real Codex conversation takes place.

The same suite runs the retained mission and dependency validation checks
in disposable offline verifiers. It submits malformed inputs, followed by
one-shot `check-request` calls while holding the host state lock. Each
accepted invocation returns `SENT` and a newline with empty stderr. The
fixture verifies that `check-pending` cannot claim the request until the
session ends. It then runs the verifier in a separate host process. Set
`LADYSHELL_TEST_VM` to a [prepared Firecracker manifest](../jailer/README.md#single-use-offline-checks)
to add local KVM runs. Only use a trusted fixture. The test computes
pins from its own inputs and deliberately changes one to test refusal.
The feedback case has an empty input map. The test spends
one shared request budget across CLI processes, including failed attempts.
It then switches to a passing policy and requires a five-byte refusal with
no additional export. The paired job repeats this exhaustion check.

The private-input case pins a synthetic C file on the host. A live offline
check requires that file and an online edit together. With the VM enabled,
the jailed compiler also needs the C file. The fixture checks its absence
from the source sandbox and normal exports, rejects a changed pin and an
online collision, and verifies cleanup. The separate [compute client
fixture](compute.md) exercises the gateway protocol without a VM.

The synthetic online client writes a candidate file, emits a check request
and receives only the submission receipt. The [hostile fixture](../jailer/hostile.c)
requires denial of new IPv4, IPv6 and vsock sockets, no live descriptors
3 through 31 and no provider token in the environment. It writes the same
fake success and canary on both output streams with two different exit
statuses. The test requires identical agent receipts, opposite host verdicts, a separate generation for
each job, exact source hashes and confirmed VM cleanup.

Use a v2 image for the paired tests. Supply `--paired-only` to `split.py`
to run just those tests. They place a 2 MiB file with a
180-byte name in the source workspace. Both OpenShell checks succeed.
Only the correct C candidate may pass the appliance. The test verifies
the matching receipts and rejects a different pin, a missing appliance
requirement and changed VM evidence.

Run the portable transfer interruption test without a gateway.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo test --locked -p ladyshell-cli --test sync interrupted_live_export
```

## Real Codex through OpenShell

Use the [end-to-end HTTPS test](CODEX.md) to check startup, resume and a
structured response through a dedicated local gateway with synthetic TLS
and credentials. Run the separate client test below to diagnose routing
without a gateway.

## Check client routing without an account

The independent [client fixture](client.py) requires a trusted static
x86-64 Codex CLI 0.180.0 on PATH, the checkout's debug Ladyshell executable,
Bubblewrap, OpenSSL, util-linux, iproute2 and working Linux user namespaces.
It refuses a network namespace with any interface besides loopback. Start
from the repository root.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo build --locked -p ladyshell-cli
unshare --user --map-root-user --net sh -eu -c '
    ip link set lo up
    exec python3 -B qualification/egress/client.py
'
```

The client sees an empty home with a synthetic routing identifier and
placeholder. Its private hosts file points the service name at loopback.
Only the child receives the temporary TLS certificate as a trust anchor.
The private key stays outside the child filesystem. The server never forwards
requests. The fixture retains bounded operation counts and executable hashes.

The negative control denies workspace discovery and requires a routing error
before a response. The positive cases supply a synthetic [workspace routing
response](https://github.com/openai/codex/blob/main/codex-rs/app-server/tests/suite/v2/workspace_routing.rs),
a model list and an event stream. They exercise a new `codex exec` turn,
`exec resume --last` and an ephemeral turn with an output schema. The server
denies WebSocket upgrades and auxiliary traffic. Check the counts for fallback
to HTTP. The 25 December 2026 run with Codex 0.180.0 made seven refused
upgrade attempts before the successful HTTPS POST in each of the three turns.
Retries add latency. Remeasure after a client upgrade.

This test exercises the client separately from OpenShell. It does
not qualify the interactive TUI, live model authentication, a production
TLS proxy or Lady's version-pinned audit worker.
