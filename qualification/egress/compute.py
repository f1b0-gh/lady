#!/usr/bin/python3
"""Exercise the native verifier client with synthetic peers in isolated user and mount namespaces."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

ROOT = Path("/tmp/fixture")
SOCKET = Path("/run/ladyshell/firecracker/fixture.sock")
DATA = b"private synthetic input"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def emit(value):
    print(json.dumps(value))


def openshell(args, fault):
    """Implement only the operations allowed in this fixture. Never execute submitted code."""
    assert args[:6] == ["--gateway", "fixture", "--workspace", "default", "--color", "never"]
    args = args[6:]
    action = args[:2]
    box = ROOT / "sandbox"
    if action == ["gateway", "info"]:
        name = "docker" if fault == "docker" else "firecracker"
        driver = {"name": name, "capabilities": {"driver_name": name, "driver_version": "1.0.0"}}
        if fault in ("stock-vm", "vm-drift"):
            driver = {
                "name": "vm",
                "capabilities": {"driver_name": "openshell-driver-vm", "driver_version": "0.1.10"},
            }
        emit({"status": "healthy", "compute_drivers": [driver] * (2 if fault == "mixed" else 1)})
    elif action == ["sandbox", "create"]:
        (ROOT / "created").touch()
        assert "--no-auto-providers" in args and "--provider" not in args
        assert not box.exists()
        name = args[args.index("--name") + 1]
        owner = args[args.index("--label") + 1].split("=")[1]
        policy = json.loads(Path(args[args.index("--policy") + 1]).read_text())
        (ROOT / "policy").write_text(json.dumps(policy))
        box.write_text(json.dumps({"name": name, "owner": owner}))
    elif action == ["sandbox", "get"]:
        if not box.exists():
            sys.exit("sandbox not found")
        spec = json.loads(box.read_text())
        assert spec["name"] == args[2]
        changed = fault == "restart" and (ROOT / "upload").exists()
        emit(
            {
                "id": "verifier",
                "phase": "Ready",
                "labels": {"ladyshell.owner": spec["owner"]},
                "configuration_admission": {"state": "accepted", "policy_hash": "hash"},
                "annotations": {
                    "internal.openshell.ai/runtime-generation": "two" if changed else "one"
                },
            }
        )
    elif action == ["policy", "get"]:
        emit(
            {
                "status": "effective",
                "hash": "hash",
                "policy": json.loads((ROOT / "policy").read_text()),
            }
        )
    elif action == ["sandbox", "provider"]:
        emit({"providers": [{"name": "bad"}] if fault == "provider" else [], "next_page_token": ""})
    elif action == ["sandbox", "upload"]:
        with tarfile.open(args[-2]) as archive:
            assert archive.getnames() == ["sample"]
            assert archive.extractfile("sample").read() == DATA
        (ROOT / "upload").touch()
    elif action == ["sandbox", "exec"]:
        cmd = args[args.index("--") + 1 :]
        if cmd == ["/usr/local/bin/ladyshell", "snapshot-list"]:
            assert (ROOT / "upload").exists()
            emit({"sample": {"size": len(DATA), "sha256": sha(DATA), "executable": False}})
        elif cmd == ["check"]:
            (ROOT / "checked").touch()
        else:
            assert cmd[0] in ("/bin/sh", "/bin/tar", "/bin/rm")
    elif action == ["sandbox", "delete"]:
        assert json.loads(box.read_text())["name"] == args[2]
        box.unlink()
    else:
        raise AssertionError(action)


def respond(conn, fault):
    with conn.makefile("rb") as stream:
        raw = stream.read(16384)
    query = json.loads(raw)
    compute = query["compute"]
    generation = compute["generation"]
    assert generation == query["owner"] + query["sandbox_name"].removeprefix("lady-check-")
    if query["action"] == "preflight":
        result = {"ready": True}
        if fault == "vm-drift":
            result["vm_runtime_sha256"] = "b" * 64
    elif query["action"] == "observe":
        assert query["sandbox_id"] == "verifier" and query["gateway_generation"] == "one"
        result = {
            "plan": compute["plan"],
            "generation": generation,
            "sandbox_id": "verifier",
            "channel_generation": "old" if fault == "stale" else generation,
            "kvm": True,
            "jailer": True,
            "seccomp": True,
            "landlock": True,
            "read_only_root": True,
            "private_disk": True,
            "limits_enforced": True,
            "authenticated_vsock": True,
            "network_interfaces": int(fault == "nic"),
            "host_shares": 0,
            "providers": 0,
        }
    else:
        assert query["action"] == "removal" and not (ROOT / "sandbox").exists()
        result = {
            "generation": generation,
            "terminated": True,
            "socket_removed": True,
            "disk_removed": fault != "disk",
        }
    conn.sendall(
        json.dumps(
            {"request_sha256": "old" if fault == "replay" else sha(raw), "result": result}
        ).encode()
    )


def observe(server, fault):
    while True:
        conn, _ = server.accept()
        with conn:
            respond(conn, fault)


def exercise(fault):
    ROOT.mkdir(mode=0o700)
    SOCKET.parent.mkdir(parents=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(SOCKET))
    server.listen()
    threading.Thread(target=observe, args=(server, fault), daemon=True).start()
    state = ROOT / "state"
    export = state / "exports" / "test"
    project = export / "project"
    project.mkdir(parents=True)
    state.chmod(0o700)
    (project / "sample").write_bytes(DATA)
    files = {"sample": {"sha256": sha(DATA), "executable": False}}
    (export / "manifest.json").write_text(
        json.dumps({"schema_version": 2, "sandbox_id": "source", "files": files})
    )
    current = {
        "schema_version": 2,
        "sandbox_name": "source",
        "sandbox_id": "source",
        "policy_hash": "policy",
        "owner": "owner",
        "desired_hash": "hash",
        "image_id": "synthetic",
        "project_snapshot": str(project),
        "build_dir": str(ROOT),
        "codex_binary": "codex",
        "context": {"gateway": "unused", "workspace": "default"},
        "desired_inputs": {"project": str(project)},
        "sync": {"destination": "exports"},
    }
    (state / "state.json").write_text(json.dumps(current))
    plan = {
        field + "_sha256": sha(field.encode())
        for field in ("driver", "vmm", "jailer", "kernel", "root", "guest", "config")
    }
    plan.update(vcpus=1, memory_mib=128, process_limit=32, disk_mib=8)
    target = {"gateway": "fixture", "workspace": "default", "driver_version": "1.0.0"}
    if fault in ("stock-vm", "vm-drift"):
        target.update(driver_version="0.1.10", vm_runtime_sha256="a" * 64)
    checks = {
        "commands": [["check"]],
        "timeout": 30,
        "firecracker": plan,
        "firecracker_gateway": target,
    }
    policy = ROOT / "checks.json"
    policy.write_text(json.dumps({"schema_version": 1, "checks": checks}))
    reply = subprocess.run(
        [
            "/bin/ladyshell",
            "publication",
            "check",
            "--state",
            state,
            "--export",
            export,
            "--policy",
            policy,
        ],
        capture_output=True,
        check=False,
        timeout=45,
    )
    receipt = json.loads((export / "checks.json").read_text())
    assert (reply.returncode == 0) == receipt["passed"] == (fault == "ok"), reply.stderr
    assert receipt["cleanup_confirmed"] == (fault != "disk"), reply.stderr
    assert (ROOT / "created").exists() == (
        fault not in ("stock-vm", "vm-drift", "mixed", "docker", "replay")
    )
    assert (ROOT / "upload").exists() == (fault in ("ok", "restart", "disk")), reply.stderr
    assert (ROOT / "checked").exists() == (fault in ("ok", "disk")), reply.stderr
    assert not (ROOT / "sandbox").exists()
    emit({"synthetic": fault, "passed": receipt["passed"], "cleanup": receipt["cleanup_confirmed"]})


def main():
    if Path(sys.argv[0]).name == "openshell":
        openshell(sys.argv[1:], os.environ["FAULT"])
    elif len(sys.argv) == 2 and sys.argv[1] == "--inside" and os.environ.get("FIXTURE") == "1":
        exercise(os.environ["FAULT"])
    else:
        for fault in (
            "docker",
            "mixed",
            "stock-vm",
            "vm-drift",
            "replay",
            "stale",
            "nic",
            "provider",
            "restart",
            "disk",
            "ok",
        ):
            subprocess.run(
                [
                    "bwrap",
                    "--unshare-all",
                    "--die-with-parent",
                    "--uid",
                    "0",
                    "--gid",
                    "0",
                    "--clearenv",
                    "--setenv",
                    "PATH",
                    "/bin:/usr/bin",
                    "--setenv",
                    "FAULT",
                    fault,
                    "--setenv",
                    "FIXTURE",
                    "1",
                    "--ro-bind",
                    "/usr",
                    "/usr",
                    "--ro-bind",
                    "/lib",
                    "/lib",
                    "--ro-bind",
                    "/lib64",
                    "/lib64",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--tmpfs",
                    "/tmp",
                    "--tmpfs",
                    "/run",
                    "--ro-bind",
                    Path(__file__).resolve(),
                    "/bin/openshell",
                    "--ro-bind",
                    "target/debug/ladyshell",
                    "/bin/ladyshell",
                    "--ro-bind",
                    Path(__file__).resolve(),
                    "/fixture.py",
                    "/usr/bin/python3",
                    "-B",
                    "/fixture.py",
                    "--inside",
                ],
                check=True,
            )


if __name__ == "__main__":
    main()
