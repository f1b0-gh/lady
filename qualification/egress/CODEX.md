# Real Codex through a disposable OpenShell gateway

This checkout-only qualification runs the trusted Codex CLI against a synthetic
HTTPS service on loopback. It tests a first `codex exec` turn, a second turn
with `exec resume --last` and an ephemeral turn with `--output-schema`.
The fixture builds the [inference launcher](../../nix/inference-guard.c)
and a [descendant probe](guard_probe.c) with a static C compiler and Linux
Landlock headers. It checks that the Codex launcher refuses a substituted
ELF. A second build pins the probe as the sole allowed executable. Its
child must fail to execute a shell by path or descriptor and fail to create
an anonymous memory file. All three Codex turns run under the Codex launcher
with the restricted feature flags.
The receiver emits a fixed event stream. No account or model is required.

## Run

Use an isolated x86-64 Linux test host with Python 3.12, Jujutsu, the local
Docker daemon at `/var/run/docker.sock`, its private IPv4 bridge, Zstandard at `/usr/bin/zstd`, static
BusyBox at `/usr/bin/busybox` and the [Ladyshell build prerequisites](../../docs/development.md).
The fixture uses the host glibc layout under `/lib/x86_64-linux-gnu`.
It requires a trusted static `codex` 0.180.0 on PATH and local OpenShell CLI,
gateway executable and Docker compute driver 0.1.10. The OpenShell supervisor
and sandbox images must already be present. Choose a new output directory.

```sh
CARGO_TARGET_DIR="$PWD/target" cargo build --locked -p ladyshell-cli
docker image inspect quay.io/ai-openshell/supervisor:0.1.10 quay.io/ai-openshell/sandbox:0.1.10 --format '{{.Id}}'
mkdir -p .local
python3 -B qualification/egress/codex_live.py --output .local/codex-https-1
```

Run the interactive variant against its own fresh synthetic image and
provider. This variant needs a Linux pseudo-terminal. It pretrusts only the
empty fixture project, sends a fixed prompt and handles the startup screen.
It requires one HTTPS response request, the synthetic reply on screen and a
clean client exit. Only counters and decisions are retained. The test runs
the pinned launcher through an OpenShell TTY. It does not exercise a live
model or interactive editing tools.

```sh
python3 -B qualification/egress/codex_live.py --terminal --output .local/codex-tty-1
```

[Portable tests](test_codex.py) exercise missing evidence, unexpected routes,
session mismatches and log filtering without a gateway.

```sh
python3 -B -m unittest discover -s qualification/egress -p 'test_codex.py'
```

## Boundary under test

The test starts a separate mTLS gateway with a new home, database and
certificates beneath `target/`. A separate generated certificate authority
authenticates the local receiver to the supervisor. Codex trusts the supervisor
bundle inside the guest. The fixture leaves host certificate stores, host name
resolution and the existing user gateway unchanged.

The endpoint-free provider has one synthetic `CODEX_AUTH_ACCESS_TOKEN`.
Ladyshell's `remote-auth` prepares a disposable client home from the opaque
provider reference. The receiver checks the substituted token for every
accepted request. The helper uses mandatory Landlock and validates the running
image, generation, effective grants and complete provider discovery. It never
mounts host sources or daemon sockets inside the client.

The test substitutes `host.openshell.internal` and an ephemeral local port for
the production authority. Both `chatgpt_base_url` and `openai_base_url` point
at the receiver. The fixture keeps the reviewed methods, paths, executable
scope and explicit credential binding.

| Allowed request | Purpose |
| --- | --- |
| `GET /backend-api/wham/accounts/check` | Synthetic workspace routing |
| `GET /backend-api/codex/models` | Model catalog |
| `POST /backend-api/codex/responses` | HTTP event stream |

The client must receive the fixed reply and report a completed turn with a
thread ID. Resumption must retain the original ID. The ephemeral structured
turn must have a different ID. The receiver counts
must agree with gateway decisions for each approved operation. Missing
observations, unexpected permissions or missing upgrade and auxiliary
refusals fail the test.

## Review evidence

Keep `resources.jsonl`, `gateway.json`, `gateway-events.json`, the provider
discovery record and both requested and effective policies together.
The journal includes executable hashes, runtime versions, sandbox identity,
per-turn latency and counts, plus cleanup records. The gateway summary
retains bounded event counts. The fixture discards raw gateway logs, request
bodies, credentials, query strings, thread IDs and private keys.

The gateway counts span startup, client turns and teardown. The cleanup
polls for sandbox deletion, so the final lookup can increment
`GetSandbox-error`. A `PushSandboxLogs-error` records a failed log delivery
RPC. The suffix `-after-delete` places an error after the first deletion
response entry in the local log. These counters lack timestamps and cannot
locate a failure within a turn or establish complete log delivery. For each client turn, check the matched
receiver and proxy counts from its separate, completed exec session.

Check the exit status and the final cleanup record. If interrupted, inspect
the resource journal and verify current ownership and activity before
removing residual fixtures. The result covers the selected CLI, local HTTPS
and Docker. Real service authentication, the production hostname, the TUI,
actual model output, server-side schema handling, the audit worker and VM
drivers remain untested here.
The [independent client fixture](README.md#check-client-routing-without-an-account)
tests the production hostname in a private loopback namespace and includes a
negative routing control.
