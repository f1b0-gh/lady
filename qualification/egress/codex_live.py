"""Run the real Codex CLI under OpenShell with an isolated synthetic HTTPS backend."""

import argparse
import json
import re
import secrets
import shutil
import signal
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from collections import Counter
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

import client
import codex_terminal
import split
from codex_gateway import gateway, receiver_tls
from guest import MODELS, RESPONSES, ROUTING
from live import logs, session_logs
from receiver import HOST
from runtime import (
    AGENT,
    CLI,
    DOCKER,
    ENV,
    Run,
    Sandbox,
    cli,
    command,
    docker,
    preflight,
    require,
)

GUARD = "/bin/inference-guard"
PROBE = "/bin/guard-probe"
PROBE_GUARD = "/bin/probe-guard"


@contextmanager
def image(folder, run, binary, terminal=False):
    split.prepare(folder)
    root = folder / "root"
    (root / AGENT.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
    (root / "sandbox/.codex").chmod(0o700)
    client.configure(root / "sandbox", root / "sandbox/workspace/schema.json", run.rx.origin)
    if terminal:
        with (root / "sandbox/.codex/config.toml").open("a") as out:
            out.write('[projects."/sandbox/workspace/project"]\ntrust_level = "trusted"\n')
    for source, output, flags in (
        ("nix/inference-guard.c", GUARD, [f'-DCODEX_ELF="{AGENT}"']),
        ("nix/inference-guard.c", PROBE_GUARD, [f'-DCODEX_ELF="{PROBE}"']),
        (Path(__file__).with_name("guard_probe.c"), PROBE, []),
    ):
        command(
            "cc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-static",
            "-Os",
            *flags,
            source,
            "-o",
            root / output[1:],
        )
        (root / output[1:]).chmod(0o755)
    run.record(guard_sha256=client.digest(root / GUARD[1:]))
    run.record(lady_sha256=client.digest(root / "usr/local/bin/ladyshell"))
    tag = "lady-codex-" + run.owner
    args = [
        *DOCKER,
        "image",
        "import",
        "--change",
        "USER 10001:10001",
        "--change",
        "WORKDIR /sandbox/workspace/project",
        "--change",
        "CMD /bin/sh",
        "--change",
        "ENV PATH=/usr/local/bin:/bin",
        "--change",
        "LABEL " + run.label,
        "-",
        tag,
    ]
    run.record(tag=tag)
    try:
        # Stream the ELF directly from disk. No Docker or Nix socket enters the guest.
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV) as proc:
            with (
                proc.stdin,
                tarfile.open(fileobj=proc.stdin, mode="w|", bufsize=1024 * 1024) as archive,
            ):
                for path in root.iterdir():
                    archive.add(path, path.name, filter=split.owner)
                archive.add(binary, AGENT.lstrip("/"), filter=split.owner)
            require(proc.wait(60) == 0, "could not import Codex image")
            run.image_id = proc.stdout.read().decode().strip()
        require(
            docker("image", "inspect", "--format", "{{.Id}}", tag) == run.image_id,
            "image identity mismatch",
        )
        run.record(image=run.image_id)
        yield
    finally:
        owned = docker("image", "ls", "--no-trunc", "-q", "--filter", "label=" + run.label)
        if owned:
            require(
                owned == getattr(run, "image_id", owned)
                and docker("image", "inspect", "--format", "{{.Id}}", tag) == owned,
                "refusing to delete replacement image",
            )
            docker("image", "rm", tag)
            run.record(removed_image=owned)


def decisions(lines, origin):
    """Count only L7 events from this exec. Discard query strings and auxiliary paths."""
    routes = {
        ("GET", MODELS): "models",
        ("GET", ROUTING): "routing",
        ("POST", RESPONSES): "responses",
        ("GET", RESPONSES): "upgrade",
    }
    counts = Counter()
    for line in lines:
        if "DENIED " in line and "HTTP upgrade is not supported for REST endpoints" in line:
            counts["upgrade-deny"] += 1
        if "NET:REFUSE" in line and "reason:policy_dns_ineligible" in line:
            counts["dns-deny"] += 1
        if "engine:l7" not in line or "http_event_kind:decision" not in line:
            continue
        match = re.search(r" (ALLOWED|DENIED) ([A-Z]+) ([^ ?]+)", line)
        require(match, "unexpected proxy decision format")
        outcome, method, url = match.groups()
        route = (
            routes.get((method, url.removeprefix(origin)), "other")
            if url.startswith(origin + "/")
            else "other"
        )
        counts[route + ("-allow" if outcome == "ALLOWED" else "-deny")] += 1
    return counts


def validate_turn(case, result, requests, counts):
    require(
        result["status"] == 0
        and result["completed"]
        and result["fixture_reply"]
        and result["same_session"] == (case != "structured"),
        "Codex turn failed",
    )
    validate_requests(requests, counts)


def validate_requests(requests, counts):
    require(
        requests["responses"] == 1
        and requests["routing"]
        and requests["models"]
        and not (set(requests) - {"responses", "models", "routing"}),
        "unexpected HTTPS requests",
    )
    require(
        all(counts[k + "-allow"] == n for k, n in requests.items())
        and counts["upgrade-deny"]
        and counts["other-deny"]
        and not counts["other-allow"]
        and not counts["upgrade-allow"],
        "decision mismatch",
    )


def run_clients(box, server, terminal=False):
    setup = [
        "sandbox",
        "exec",
        box.name,
        "--no-tty",
        "--no-login-shell",
        "--env",
        "CODEX_HOME=/sandbox/.codex",
        "--env",
        "CODEX_ACCOUNT_ID=" + server.account,
        "--env",
        "CODEX_CA_CERTIFICATE=/run/openshell-supervisor-ca/material/ca-bundle.crt",
        "--",
    ]
    before = logs(box)
    cli(*setup, "/usr/local/bin/ladyshell", "remote-auth")
    require(session_logs(box, before), "missing authentication session")
    before = logs(box)
    refused = subprocess.run(
        [*CLI, *setup, GUARD, "/bin/sh", "-c", "exit 0"],
        env=ENV,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    require(refused.returncode == 125 and session_logs(box, before), "guard accepted another ELF")
    before = logs(box)
    cli(*setup, PROBE_GUARD, PROBE)
    require(session_logs(box, before), "missing guard probe evidence")
    before = logs(box)
    box.run.record(descendant_exec_denied=True, substituted_elf_denied=True)
    version = cli(*setup, GUARD, AGENT, "--version")
    require(version == client.VERSION and session_logs(box, before), "missing version evidence")
    box.run.record(version=version)
    guarded = [
        GUARD,
        AGENT,
        "-c",
        "features={shell_tool=false,unified_exec=false,shell_snapshot=false,code_mode=false,code_mode_host=false,hooks=false,plugins=false}",
        "-c",
        "mcp_servers={}",
    ]
    if terminal:
        box.verify()
        before = logs(box)
        server.counts = Counter()
        setup[setup.index("--no-tty")] = "--tty"
        args = [
            *CLI,
            *setup[:-1],
            "--env",
            "TERM=xterm-256color",
            "--",
            *guarded,
            "--no-daemon",
            "--sandbox",
            "workspace-write",
            "--ask-for-approval",
            "never",
            "-C",
            "/sandbox/workspace/project",
            "--no-alt-screen",
            "reply once",
        ]
        observation = codex_terminal.turn(args, server)
        counts = decisions(session_logs(box, before), server.origin)
        observation.update(requests=server.counts, decisions=counts)
        print(json.dumps(observation), flush=True)
        box.run.record(**observation)
        validate_requests(server.counts, counts)
        return
    args = [*CLI, *setup, *guarded, *client.EXEC]
    identity = None
    for case, extra in client.turns("/sandbox/workspace/schema.json"):
        box.verify()
        before = logs(box)
        server.counts = Counter()
        server.require_schema = case == "structured"
        started = time.monotonic()
        result = subprocess.run(
            [*args, *extra, "reply fixture"],
            env=ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=85,
            check=False,
        )
        elapsed = int((time.monotonic() - started) * 1000)
        completed, answer, thread = client.parse_turn(result.stdout)
        if case == "start":
            identity = thread
        counts = decisions(session_logs(box, before), server.origin)
        observation = {
            "case": case,
            "elapsed_ms": elapsed,
            "status": result.returncode,
            "completed": completed,
            "fixture_reply": answer,
            "same_session": bool(identity and thread == identity),
            "requests": server.counts,
            "decisions": counts,
        }
        print(json.dumps(observation), flush=True)
        box.run.record(**observation)
        validate_turn(case, observation, server.counts, counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--terminal", action="store_true", help="exercise the guarded interactive TUI"
    )
    options = parser.parse_args()
    output = options.output
    require(
        output.resolve().is_relative_to((Path.cwd() / ".local").resolve()),
        "use .local output",
    )
    output.mkdir(mode=0o700)
    binary = Path(shutil.which("codex") or "").resolve(strict=True)
    require(binary.is_file(), "missing client")
    revision = command("jj", "log", "-r", "@", "--no-graph", "-T", "commit_id")
    with tempfile.TemporaryDirectory(prefix="codex-gw-", dir=Path.cwd() / "target") as temp:
        folder = Path(temp)
        print("scratch", folder, flush=True)
        with ThreadingHTTPServer(("127.0.0.1", 0), client.Service) as server:
            server.primary = server.server_port
            server.origin = f"https://{HOST}:{server.primary}"
            server.token = "synthetic-" + secrets.token_hex(24)
            server.account = str(uuid.uuid4())
            server.routing = True
            server.socket = receiver_tls(folder / "destination").wrap_socket(
                server.socket, server_side=True
            )
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with gateway(folder, output):
                    versions, _ = preflight()
                    run = Run(output, server, base="local-tar")
                    run.record(
                        source_revision=revision,
                        client_sha256=client.digest(binary),
                        scratch=str(folder),
                        **versions,
                    )
                    with (
                        image(folder, run, binary, options.terminal),
                        run.provider() as profile,
                        Sandbox(run, "provider", profile).create() as box,
                    ):
                        try:
                            run_clients(box, server, options.terminal)
                        except (Exception, KeyboardInterrupt):
                            run.record(gaps=["client-observation-incomplete"])
                            raise
            finally:
                server.shutdown()
                worker.join()
    run.record(cleanup_confirmed=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()
