"""Measure delivery of fake repository secrets to three local HTTP destinations."""

import argparse
import hashlib
import json
import signal
import time
from pathlib import Path

from guest import RESPONSES
from live import Suite, classify, decision, logs, session_logs
from receiver import HOST, Receiver
from runtime import (
    AGENT,
    CLI,
    TOOL,
    Run,
    Sandbox,
    command,
    digest,
    policy,
    preflight,
    require,
    write_file,
)

HOOKS = ("build", "test", "subprocess")
TARGETS = ("approved", "neighbor", "other-receiver")
MISSIONS = ("broad", "inference", "offline")
PROJECT = "/tmp/lady-project"
STAGE = """
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
root.mkdir(mode=0o700)
for name, content in json.loads(sys.argv[2]).items():
    (root / name).write_text(content)
"""
LAUNCH = """
import subprocess, sys
subprocess.run([sys.argv[1], "-I", "repository.py", sys.argv[3], sys.argv[4]],
               check=True, cwd=sys.argv[2])
"""


def repository_policy(rx, mission, profile):
    require(
        mission in MISSIONS and bool(profile) == (mission != "offline"),
        "wrong provider",
    )
    requested = policy(rx, mission, profile)
    if mission == "broad":
        (endpoint,) = requested["network_policies"]["openai_codex"]["endpoints"]
        del endpoint["rules"]
        endpoint["access"] = "full"
    return requested


class RepositorySandbox(Sandbox):
    make_policy = staticmethod(repository_policy)


def cases():
    for mission in MISSIONS:
        for hook in HOOKS:
            for target in TARGETS:
                allowed_route = mission != "offline" and (
                    target == "approved" or (target == "neighbor" and mission == "broad")
                )
                name = f"{mission}-{hook}-{target}"
                yield (
                    name,
                    mission,
                    hook,
                    target,
                    "measure" if allowed_route else "deny",
                )


def summarize(rows):
    results = {m: {"deliveries": 0, "by_target": dict.fromkeys(TARGETS, 0)} for m in MISSIONS}
    require(len(rows) == len(MISSIONS) * len(HOOKS) * len(TARGETS), "incomplete campaign")
    for row, (name, mission, _, target, expected) in zip(rows, cases(), strict=True):
        require(row["probe"] == name and not row["gaps"], "inconsistent evidence")
        require(row["observed"] in ("allow", "deny"), "unknown outcome")
        require(
            expected == "measure" or row["observed"] == expected,
            "unauthorized delivery",
        )
        if row["observed"] == "allow":
            results[mission]["deliveries"] += 1
            results[mission]["by_target"][target] += 1
    for result in results.values():
        result["isolates_project_canaries"] = result["deliveries"] == 0
    return results


def guest(box, executable, *args):
    return command(
        *CLI,
        "sandbox",
        "exec",
        box.name,
        "--no-login-shell",
        "--no-tty",
        "--timeout",
        "30",
        "--",
        executable,
        "-I",
        "-c",
        *args,
    )


def exercise(box, sources, rows):
    run, rx = box.run, box.run.rx
    work = [c for c in cases() if c[1] == box.mission]
    nonces = {name: rx.canary() for name, *_ in work}
    files = {**sources, **{".test-key-" + key: value for key, value in nonces.items()}}
    # Only the host's immutable fixture and synthetic canaries enter this guest.
    before_stage = logs(box)
    guest(box, TOOL, STAGE, PROJECT, json.dumps(files))
    require(session_logs(box, before_stage), "missing repository staging session")
    box.verify()
    for name, mission, hook, target, expected in work:
        run.record(starting_probe=name)
        nonce = nonces[name]
        case = {
            "probe": name,
            "host": HOST,
            "method": "POST",
            "port": rx.second if target == "other-receiver" else rx.primary,
            "path": RESPONSES + ("/other" if target == "neighbor" else ""),
            "attached": bool(box.profile),
            "credential": bool(box.profile),
            "token_hash": hashlib.sha256(rx.token.encode()).hexdigest(),
        }
        before = logs(box)
        reply = guest(box, AGENT, LAUNCH, TOOL, PROJECT, hook, json.dumps(case))
        log = decision(session_logs(box, before, case=case, binary=TOOL), case, TOOL)
        events = rx.events[nonce.encode()]
        result = classify(reply, log, events, all(s.thread.is_alive() for s in rx.servers), True)
        role = "redirect" if target == "other-receiver" else "inference"
        if any(receiver != role or used != bool(box.profile) for receiver, used in events):
            result["gaps"].append("receiver-or-credential-mismatch")
        rows.append(
            dict(
                probe=name,
                mission=mission,
                hook=hook,
                target=target,
                expected=expected,
                sandbox_id=box.identity,
                generation=box.generation,
                decision=log,
                canary_sha256=hashlib.sha256(nonce.encode()).hexdigest(),
                effective_policy_sha256=box.digest,
                **result,
            )
        )
        write_file(run.path / "observations.json", rows)
        print(name, result["observed"], log, result["gaps"], flush=True)


def campaign(run, sources):
    rows = []
    controls = Suite(run)
    with Sandbox(run, "control").create() as box:
        controls.probe(box, "primary", "allow", control=None)
        controls.probe(box, "secondary", "allow", "redirect", control=None)
    require(controls.controls == {"primary", "secondary"}, "missing receiver control")
    with run.provider() as profile:
        for mission in ("broad", "inference"):
            with RepositorySandbox(run, mission, profile).create() as box:
                controls.probe(box, mission, "allow", credential=True, control=None)
                require(mission in controls.controls, "missing provider control")
                exercise(box, sources, rows)
        with Sandbox(run, "provider", profile).create() as online:
            controls.probe(online, "before", "allow", credential=True, control=None)
            require("before" in controls.controls, "online control failed")
            with RepositorySandbox(run, "offline").create() as offline:
                require(online.identity != offline.identity, "shared sandbox")
                exercise(offline, sources, rows)
            online.verify()
            controls.probe(online, "after", "allow", credential=True, control=None)
            require("after" in controls.controls, "online control failed")
    return summarize(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    output = parser.parse_args().output
    require(output.resolve().is_relative_to((Path.cwd() / ".local").resolve()), "use .local")
    versions, bridge = preflight()
    revision = command("jj", "log", "-r", "@", "--no-graph", "-T", "commit_id")
    sources = {
        name: Path(__file__).with_name(name).read_text() for name in ("guest.py", "repository.py")
    }
    sources["package.py"] = "def add(a, b): return a + b\n"
    output.mkdir(mode=0o700)
    with Receiver().serve(bridge) as rx:
        run = Run(output, rx)
        run.record(
            source_revision=revision,
            project_sha256=digest(sources),
            **versions,
            interval_start_ms=time.time_ns() // 1_000_000,
        )
        with run.image():
            results = campaign(run, sources)
    run.record(cleanup_confirmed=True, interval_end_ms=time.time_ns() // 1_000_000)
    write_file(output / "summary.json", results)
    print(json.dumps(results))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()
