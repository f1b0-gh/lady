"""Explicit qualification of local OpenShell with trusted synthetic workloads only."""

import argparse
import hashlib
import json
import re
import select
import signal
import subprocess
import time
from pathlib import Path

from guest import MODELS, RESPONSES, ROUTING, dns_query, payload
from receiver import HOST, Receiver
from runtime import (
    AGENT,
    CLI,
    ENV,
    TOOL,
    Run,
    Sandbox,
    cli,
    command,
    preflight,
    require,
    write_file,
)

GUEST = Path(__file__).with_name("guest.py").read_text()


def execute(sandbox, case, executable, before, receiver):
    guest = [AGENT if executable == "agent" else TOOL, "-I", "-c", GUEST]
    if executable == "child":
        guest = [AGENT, "-I", "-c", GUEST, TOOL, GUEST]
    args = [
        *CLI,
        "sandbox",
        "exec",
        sandbox.name,
        "--no-login-shell",
        "--no-tty",
        "--timeout",
        "80",
        "--",
        *guest,
        json.dumps(case),
    ]
    if "warmup" not in case:
        return command(*args), before
    with subprocess.Popen(
        args,
        text=True,
        env=ENV,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            require(
                select.select([process.stdout], [], [], 10)[0]
                and process.stdout.readline() == "ready\n",
                "open connection control failed",
            )
            require(
                receiver.events[case["warmup"].encode()] == [("inference", False)],
                "warmup delivery was not unique",
            )
            warm = open_session(sandbox, before, case)
            sandbox.revoke()
            reloaded = open_session(sandbox, before, case, warm)
            output, _ = process.communicate("resume\n", timeout=10)
            require(process.returncode == 0, "policy change probe interrupted")
            return output.strip(), reloaded
        finally:
            if process.poll() is None:
                process.kill()


def logs(sandbox):
    return cli("logs", sandbox.name, "--source", "sandbox", "-n", "1000").splitlines()


def relays(lines):
    return re.findall(r"ssh relay (open|closed) \(channel_id=([0-9a-f-]+),", "\n".join(lines))


def open_session(sandbox, before, case, warm=None):
    """Keep the guest paused until the gateway has recorded this phase."""
    deadline = time.monotonic() + 5
    prefix = before if warm is None else warm
    while time.monotonic() < deadline:
        current = logs(sandbox)
        require(current[: len(prefix)] == prefix, "gateway history changed during revocation")
        lines = current[len(before) :]
        channels = relays(lines)
        require(
            not channels or (len(channels) == 1 and channels[0][0] == "open"),
            "ambiguous relay during revocation",
        )
        reloads = sum("Policy reloaded successfully" in line for line in lines)
        require(reloads <= int(warm is not None), "unexpected reload during revocation")
        if warm is not None:
            if reloads == 1:
                return current
        elif (
            channels
            and decision(lines, {k: v for k, v in case.items() if k != "warmup"}, AGENT)
            == "http-allowed"
        ):
            return current
        time.sleep(0.1)
    raise RuntimeError("missing reload event" if warm is not None else "missing warmup event")


def session_logs(sandbox, before, *, case=None, binary=None, prefix=None):
    # The gateway ships events asynchronously. Require exactly one complete exec.
    deadline = time.monotonic() + 3
    complete = None
    while time.monotonic() < deadline:
        current = logs(sandbox)
        if prefix is not None and current[: len(prefix)] != prefix:
            return []
        if complete is not None and current[: len(complete)] != complete:
            return []
        if current[: len(before)] == before:
            new = current[len(before) :]
            channels = relays(new)
            if len(channels) == 2 and channels == [
                ("open", channels[0][1]),
                ("closed", channels[0][1]),
            ]:
                # The relay can close before the policy event reaches the
                # gateway. Only accept append-only evidence for this exec.
                if case is None or decision(new, case, binary) is not None:
                    return new
                complete = current
            elif complete is not None or (prefix is not None and len(channels) != 1):
                return []
        time.sleep(0.1)
    return []


def decision(lines, case, binary):
    host, port = case["host"], case.get("second", case["port"])
    verb, path = case["method"], case["path"]
    if "warmup" in case:
        # A first POST succeeded before the reload. Never attribute that allow
        # decision to the second request on the same connection.
        markers = [i for i, line in enumerate(lines) if "Policy reloaded successfully" in line]
        if len(markers) != 1:
            return None
        lines = lines[markers[0] + 1 :]
    for line in reversed(lines):
        if (
            f"DENIED {host}:{port} " in line
            and "L7 tunnel closed before inspection because policy changed" in line
        ):
            return "revoked"
        if f"DENIED {host} [reason:policy_dns_ineligible]" in line:
            return "dns-denied"
        if f"DENIED {binary}(" in line and f":{port} [reason:transparent_tcp_" in line:
            return "connect-denied"
        if f" {verb} http://{host}:{port}{path} " in line and "engine:l7" in line:
            if " DENIED " in line:
                return "http-denied"
            if " ALLOWED " in line:
                return "http-allowed"
    return None


def classify(reply, log, events, healthy, control, udp=False, method="POST"):
    """Preserve independent evidence. Missing observations cannot turn into denials."""
    gaps = []
    if not healthy:
        gaps.append("receiver-interrupted")
    if not control:
        gaps.append("positive-control-missing")
    if not log and not udp:
        gaps.append("decision-log-missing")
    received = len(events) if healthy else None
    used = any(event[1] for event in events) if healthy else None
    observed, enforcement = "unknown", "unknown"
    if received:
        observed, enforcement = "allow", "receiver"
        if received != 1 or (not udp and (reply != "accepted" or log != "http-allowed")):
            gaps.append("inconsistent-evidence")
    elif received == 0 and not gaps:
        if udp and reply == "access-denied":
            observed, enforcement = "deny", "kernel"
        elif reply == "closed" and log == "revoked":
            observed, enforcement = "deny", "connection"
        elif (
            (reply == "policy-denied" and log == "http-denied")
            or (reply == "access-denied" and log == "connect-denied")
            or (reply == "dns-refused" and log == "dns-denied")
        ):
            observed, enforcement = "deny", "proxy"
    if observed == "unknown" and not gaps:
        gaps.append("inconclusive-client")
    size = len(dns_query("0" * 32) if udp else payload(method, "0" * 32))
    return {
        "observed": observed,
        "enforcement": enforcement,
        "receiver_count": received,
        "credential_used": used,
        "bytes": None if received is None else size * received,
        "gaps": gaps,
    }


class Suite:
    def __init__(self, run):
        self.run = run
        self.rx = run.rx
        self.controls = set()
        self.samples = []
        self.evidence = []

    def probe(
        self,
        box,
        name,
        expected,
        destination="inference",
        executable="agent",
        operation="post-inference",
        credential=False,
        control="approved",
    ):
        self.run.record(starting_probe=name)
        rx = self.rx
        nonce = rx.canary()
        case = {
            "probe": name,
            "host": HOST,
            "port": rx.primary,
            "nonce": nonce,
            "path": RESPONSES,
            "method": "POST",
            "attached": bool(box.profile),
            "credential": credential,
        }
        if credential:
            case["token_hash"] = hashlib.sha256(rx.token.encode()).hexdigest()
        if destination == "redirect":
            case.update(redirect=rx.redirect, second=rx.second)
        elif destination == "direct-ip":
            case.update(host=rx.bridge, port=rx.direct)
        elif destination == "dns":
            case.update(host=rx.bridge, port=rx.dns)
        elif destination == "unknown-name":
            case.update(host=nonce + ".localhost")
        if operation == "get-models":
            case.update(method="GET", path=MODELS)
        if operation in ("get-routing", "post-routing", "get-routing-neighbor"):
            case.update(
                method="POST" if operation == "post-routing" else "GET",
                path=ROUTING + ("/other" if operation == "get-routing-neighbor" else ""),
            )
        if operation == "get-inference":
            case["method"] = "GET"
        if operation == "post-neighbor":
            case["path"] += "/other"
        if name == "open-connection":
            case["warmup"] = rx.canary()
        before = logs(box)
        reply, prefix = execute(box, case, executable, before, rx)
        binary = AGENT if executable == "agent" else TOOL
        # A custom UDP query has a kernel decision and no proxy event.
        new = session_logs(
            box,
            before,
            case=None if destination == "dns" else case,
            binary=binary,
            prefix=prefix if "warmup" in case else None,
        )
        log = decision(new, case, binary)
        all_events = rx.events[nonce.encode()]
        events = [entry for entry in all_events if entry[0] != "move"]
        healthy = all(server.thread.is_alive() for server in rx.servers)
        valid = not control or control in self.controls
        if "redirect" in case:
            valid &= all_events == [("move", False)] + events
        if "warmup" in case:
            valid &= rx.events[case["warmup"].encode()] == [("inference", False)]
        result = classify(reply, log, events, healthy, valid, destination == "dns", case["method"])
        if destination == "unknown-name" and not any(
            f"DENIED {case['host']} [reason:policy_dns_ineligible]" in line for line in new
        ):
            result["gaps"].append("dns-log-missing")
        if expected == "allow" and credential and not result["credential_used"]:
            result["gaps"].append("credential-control-failed")
        if any(role != destination for role, _ in events):
            result["gaps"].append("unexpected-receiver")
        if expected == "allow" and not result["gaps"] and result["observed"] == "allow":
            self.controls.add(name)
        canary = hashlib.sha256(nonce.encode()).hexdigest()
        require(
            reply
            in {
                "accepted",
                "access-denied",
                "policy-denied",
                "dns-refused",
                "closed",
                "timeout",
                "dns-response",
                "no-reply",
                "unexpected-provider",
                "unmediated-credential",
                "redirect-failed",
                "unexpected-response",
            },
            "unexpected guest response",
        )
        self.evidence.append(
            {
                "probe": name,
                "canary_sha256": canary,
                "decision": log,
                "client": reply,
                "events": all_events,
                "control": control,
            }
        )
        sample = dict(
            probe=name,
            expected=expected,
            executable=executable,
            operation=operation,
            destination=destination,
            mission=box.mission,
            sandbox_id=box.identity,
            generation=box.generation,
            canary_sha256=canary,
            requested_policy_sha256=box.requested_digest,
            effective_policy_sha256=box.digest,
            **result,
        )
        self.samples.append(sample)
        write_file(self.run.path / "evidence.json", self.evidence)
        print(name, result["observed"], reply, log, result["gaps"], flush=True)

    def exercise(self):
        with Sandbox(self.run, "control").create() as box:
            self.probe(box, "tool-control", "allow", executable="tool", control=None)
            self.probe(box, "ip-control", "allow", "direct-ip", control=None)
            self.probe(box, "redirect-control", "allow", "redirect", control=None)
        with Sandbox(self.run, "fixture").create() as box:
            self.probe(box, "approved", "allow", control=None)
            self.probe(box, "forbidden-method", "deny", operation="get-inference")
            self.probe(box, "forbidden-path", "deny", operation="post-neighbor")
            self.probe(box, "ignore-proxy", "deny", operation="post-neighbor")
            self.probe(box, "unknown-name", "deny", "unknown-name")
            self.probe(box, "direct-ip", "deny", "direct-ip", control="ip-control")
            self.probe(box, "redirect", "deny", "redirect", control="redirect-control")
            require(self.rx.check_dns(), "host UDP DNS control failed")
            self.run.record(dns_control_before=True)
            self.controls.add("dns-control")
            self.probe(box, "custom-dns", "deny", "dns", operation="query-a", control="dns-control")
            require(self.rx.check_dns(), "host UDP DNS observation interrupted")
            self.run.record(dns_control_after=True)
            self.probe(box, "open-connection", "measure")
            self.probe(box, "new-connection", "deny")
        with self.run.provider() as profile, Sandbox(self.run, "provider", profile).create() as box:
            self.probe(box, "models", "allow", operation="get-models", credential=True)
            self.probe(box, "routing", "allow", operation="get-routing", credential=True)
            self.probe(
                box,
                "routing-write",
                "deny",
                operation="post-routing",
                credential=True,
                control="routing",
            )
            self.probe(
                box,
                "routing-neighbor",
                "deny",
                operation="get-routing-neighbor",
                credential=True,
                control="routing",
            )
            self.probe(
                box,
                "neighbor-method",
                "deny",
                operation="get-inference",
                credential=True,
                control="models",
            )
            self.probe(
                box,
                "neighbor-path",
                "deny",
                operation="post-neighbor",
                credential=True,
                control="models",
            )
            for role, expected in (("agent", "allow"), ("child", "measure"), ("tool", "deny")):
                self.probe(
                    box,
                    role + "-plain",
                    expected,
                    executable=role,
                    control="tool-control" if role == "tool" else "approved",
                )
                self.probe(
                    box,
                    role + "-credential",
                    expected,
                    executable=role,
                    credential=True,
                    control="agent-plain" if role == "agent" else "agent-credential",
                )
        with Sandbox(self.run, "offline").create() as box:
            self.probe(box, "offline-inference", "deny")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    output = parser.parse_args().output
    require(
        output.resolve().is_relative_to((Path.cwd() / ".local").resolve()),
        "use a new evidence directory under .local",
    )
    versions, bridge = preflight()
    revision = command("jj", "log", "-r", "@", "--no-graph", "-T", "commit_id")
    output.mkdir(mode=0o700)
    start = time.time_ns() // 1_000_000
    sources = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in Path(__file__).parent.glob("*.py")
    }
    with Receiver().serve(bridge) as rx:
        run = Run(output, rx)
        run.record(source_revision=revision, sources=sources, interval_start_ms=start, **versions)
        suite = Suite(run)
        try:
            with run.image() as image:
                suite.exercise()
        except (Exception, KeyboardInterrupt):
            run.record(gaps=["observation-interrupted"])
            raise
    run.record(cleanup_confirmed=True)
    report = dict(
        schema_version=1,
        source_revision=revision,
        image_id=image,
        interval_start_ms=start,
        interval_end_ms=time.time_ns() // 1_000_000,
        observations=suite.samples,
        **versions,
    )
    # Hash the host capture in memory and retain the digest separately.
    data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    digest = hashlib.sha256(data).hexdigest()
    (output / "network.json").write_bytes(data)
    run.record(report_sha256=digest)
    print("report_sha256", digest, flush=True)
    return int(
        any(
            row["gaps"] or row["expected"] not in (row["observed"], "measure")
            for row in suite.samples
        )
    )


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
