"""Private localhost OpenShell VM driver qualification with jailed Firecracker."""

import argparse
import json
import os
import re
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import microvm
import nested
import observer
import split
from image import ENV, command, digest, require, stage
from scale.jailer_probe import install

HERE = Path(__file__).resolve().parent


def config(prep):
    return {
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 384, "smt": False},
        "boot-source": {
            "kernel_image_path": "vmlinux",
            "initrd_path": "boot.cpio",
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off ipv6.disable=1 quiet "
            "loglevel=3 rdinit=/init ro" + (" lady_prep" if prep else ""),
        },
        "drives": [
            {
                "drive_id": name,
                "path_on_host": name,
                "is_root_device": name == "vda",
                "is_read_only": name != "vdb",
            }
            for name in (["vda", "vdb"] if prep else ["vda", "vdb", "vdc"])
        ],
        "vsock": {"guest_cid": 3, "uds_path": "channel"},
    }


def modules(folder, pins):
    for name, pin in pins.items():
        path = Path(command("modinfo", "-k", nested.KERNEL, "-n", name))
        module = folder / (name + ".ko")
        with module.open("xb") as out:
            subprocess.run(["zstd", "-dc", path], stdout=out, env=ENV, check=True, timeout=15)
        require(digest(module) == pin, "KVM module mismatch")


def pack(root, initrd):
    paths = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
    with initrd.open("xb") as out:
        subprocess.run(
            ["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"],
            env=ENV,
            input=("\n".join(paths) + "\n").encode(),
            cwd=root,
            stdout=out,
            check=True,
            timeout=20,
        )


def prepare(work, args):
    require(digest(args.kernel_deb) == nested.PACKAGE, "unexpected kernel package")
    command("dpkg-deb", "-x", args.kernel_deb, work / "linux")
    kernel = work / "linux/boot" / ("vmlinuz-" + nested.KERNEL)
    root = work / "outer"
    for folder in ("bin", "dev", "proc", "next", "data"):
        (root / folder).mkdir(parents=True)
    install(args.inputs / "firecracker.tgz", root / "bin")
    stage(root, HERE / "init.sh", "init")
    stage(root, "/usr/bin/busybox", "bin/busybox")
    stage(root, "/usr/bin/socat", "bin/socat")
    for lib in re.findall(r"(/\S+) \(0x", command("ldd", "/usr/bin/socat")):
        stage(root, lib, lib[1:])
    (root / "data/lady-outer").touch()
    # The Akutan kernel has Landlock ABI v2. The OpenShell supervisor
    # requires v3 or newer. Extract the ELF from the pinned Ubuntu bzImage.
    image = kernel.read_bytes()
    offset, size = struct.unpack_from("<II", image, 0x248)
    start = (image[0x1F1] + 1) * 512 + offset
    elf = root / "data/vmlinux"
    with elf.open("xb") as out:
        subprocess.run(
            ["zstd", "-dc"],
            input=image[start : start + size - 4],
            stdout=out,
            check=True,
            timeout=15,
            env=ENV,
        )
    require(
        digest(elf) == "7a6dc72db54c06c562b4ae10f3b8f4546c56f231c5c2e7ec375adab3677bf4d6",
        "unexpected guest kernel",
    )
    guest = work / "boot"
    for folder in ("bin", "dev", "proc", "lower"):
        (guest / folder).mkdir(parents=True)
    stage(guest, "/usr/bin/busybox", "bin/busybox")
    stage(guest, HERE / "boot.sh", "init")
    (guest / "lady-boot").touch()
    modules(
        guest,
        {
            "overlay": "a69972c6c56150ec39353482e41e9bf05d75ae49b4542d0d7263697856737604",
            "vsock": "ed2644e2962bcd05113eaed467cffa16e6c0b90f8928dbd3d38a67f0b716b558",
            "vmw_vsock_virtio_transport_common": "dc054c66ace842577a4766400764a8cddc8d5d2bf34fced65c6bcee52bb49b19",
            "vmw_vsock_virtio_transport": "fdd150526c2ebeb494ac8d0ee1def4369685c1df87900b95759ff1fb9c518b57",
        },
    )
    pack(guest, root / "data/boot.cpio")
    for name in ("prep", "sandbox"):
        (root / f"data/{name}.json").write_text(json.dumps(config(name == "prep")))
    modules(root / "data", nested.MODULES)
    initrd = work / "outer.cpio"
    pack(root, initrd)
    runtime = work / "runtime"
    runtime.mkdir()
    stage(work, HERE / "launch.py", "launch.py")
    (work / "settings.json").write_text(
        json.dumps(
            {
                "qemu": str(args.qemu.resolve()),
                "firmware": str(args.firmware.resolve()),
                "kernel": str(kernel),
                "initrd": str(initrd),
            }
        )
    )
    command(
        "cc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-shared",
        "-Os",
        HERE / "runtime.c",
        "-o",
        runtime / "libkrun.so",
    )
    os.link(runtime / "libkrun.so", runtime / "libkrunfw.so.5")
    return runtime


def publication(work, gateway, ref, *, valid):
    state = work / ("matching" if valid else "mismatched")
    export = state / "exports/frozen"
    project = export / "project"
    project.mkdir(parents=True)
    state.chmod(0o700)
    (project / "sample").write_bytes(b"frozen\n" if valid else b"changed\n")
    files = {"sample": {"sha256": digest(project / "sample"), "executable": False}}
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
        "image_id": ref["archive"],
        "project_snapshot": str(project),
        "build_dir": str(work),
        "codex_binary": "codex",
        "context": {"gateway": "unused", "workspace": "default"},
        "desired_inputs": {"project": str(project)},
        "sync": {"destination": "exports"},
    }
    (state / "state.json").write_text(json.dumps(current))
    checks = {
        "commands": [["/bin/sh", "-ec", "/bin/grep -qx frozen sample || exit 47"]],
        "timeout": 90,
        "firecracker": ref["plan"],
        "firecracker_gateway": ref["target"],
    }
    policy = work / "checks.json"
    policy.write_text(json.dumps({"schema_version": 1, "checks": checks}))
    binary = Path("target/debug/ladyshell").resolve()
    env = {k: v for k, v in gateway.env.items() if not k.startswith("OPENSHELL_")}
    env["TMPDIR"] = str(work)
    result = subprocess.run(
        [
            "/usr/bin/python3",
            "-B",
            HERE / "observer.py",
            binary,
            "publication",
            "check",
            "--state",
            state,
            "--export",
            export,
            "--policy",
            policy,
        ],
        cwd=work,
        input=json.dumps(ref).encode(),
        env=env,
        timeout=160,
        check=False,
    )
    require((export / "checks.json").is_file(), "client failed before verification")
    receipt = json.loads((export / "checks.json").read_text())
    print(
        json.dumps(
            {
                key: receipt.get(key)
                for key in (
                    "passed",
                    "cleanup_confirmed",
                    "results",
                    "snapshot_sha256",
                    "policy_sha256",
                )
            }
        ),
        flush=True,
    )
    require(
        (result.returncode == 0) == valid
        and receipt["passed"] == valid
        and receipt["cleanup_confirmed"]
        and receipt["verifier"]["firecracker"]["plan"] == ref["plan"],
        "publication check or teardown failed",
    )
    if not valid:
        require(
            "exit status: 47" in receipt.get("error", ""),
            "unexpected rejection: " + receipt.get("error", "missing reason"),
        )
    return receipt["verifier"]


def isolated_worker(work, gateway, ref):
    """Run a real guest with a synthetic scheduler inside the private namespace."""
    require(
        os.geteuid() == 0
        and Path("/run").is_mount()
        and all(
            int(row.split()[1]) > 0 for row in Path("/proc/self/uid_map").read_text().splitlines()
        ),
        "private user and mount namespaces required",
    )
    root = Path("/run/ladyshell")
    placement = root / "placement.json"
    state, job, private = (work / name for name in ("worker", "job", "private"))
    state.mkdir(mode=0o700)
    private.mkdir()
    (private / "secret").write_text("private fixture\n")
    project = job / "project"
    project.mkdir(parents=True)
    (project / "sample").write_text("frozen\n")
    files = {"sample": {"sha256": digest(project / "sample"), "executable": False}}
    snapshot = observer.sha(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())
    policy = work / "worker-policy.json"
    checks = {
        "commands": [
            [
                "/bin/sh",
                "-ec",
                "/bin/grep -qx frozen sample && /bin/grep -qx 'private fixture' secret",
            ]
        ],
        "timeout": 90,
        "firecracker": ref["plan"],
        "firecracker_gateway": ref["target"],
    }
    policy.write_text(json.dumps({"schema_version": 1, "checks": checks}))
    binary = Path("target/debug/ladyshell").resolve()
    env = {k: v for k, v in gateway.env.items() if not k.startswith("OPENSHELL_")}
    env["TMPDIR"] = str(work)
    common = ["--policy", policy, "--private", private]
    pins = json.loads(subprocess.check_output([binary, "isolation", "pins", *common], env=env))
    pins["image_id"] = "sha256:" + digest(Path(ref["archive"]))
    now = time.time_ns() // 1_000_000
    pair = {
        "lease": observer.sha(os.urandom(32)),
        "source_host": "1" * 64,
        "verifier_host": "2" * 64,
        "starts_ms": now - 1000,
        "verify_ms": now,
        "expires_ms": now + 180000,
    }
    grant = {
        **pins,
        "schema_version": 1,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "physical_host": pair["verifier_host"],
        "exclusive_verifier": True,
        "placement": pair,
        "archive": ref["archive"],
    }
    ticket = job / "ticket.json"
    ticket.write_text(
        json.dumps(
            {
                **pins,
                "schema_version": 1,
                "job": observer.sha(os.urandom(32)),
                "source_sha256": "3" * 64,
                "snapshot_sha256": snapshot,
                "isolation": {"mode": "dedicated", "placement": pair},
            }
        )
    )
    root.chmod(0o700)
    with placement.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(grant, stream)
    args = [
        binary,
        "isolation",
        "verify",
        "--state",
        state,
        "--job",
        job,
        "--sha256",
        digest(ticket),
        *common,
    ]
    subprocess.run(
        ["/usr/bin/python3", "-B", HERE / "observer.py", *args],
        cwd=work,
        input=json.dumps(ref).encode(),
        env=env,
        timeout=160,
        check=True,
    )
    attempt = state / pair["lease"]
    report = json.loads((attempt / "isolation.json").read_text())
    require(
        report["passed"]
        and report["cleanup_confirmed"]
        and report["receipt"]["cleanup_confirmed"]
        and not list(attempt.glob("private-check-*"))
        and not (project / "secret").exists(),
        "worker did not isolate the private input",
    )
    replay = subprocess.run(args, cwd=work, env=env, capture_output=True, timeout=10, check=False)
    require(replay.returncode != 0 and b"File exists" in replay.stderr, "worker replay accepted")
    print(
        "Synthetic placement, live Firecracker worker, cleanup confirmed, replay refused",
        flush=True,
    )
    return report["receipt"]["verifier"]


def exercise(work, runtime):
    split.prepare(work)
    archive = work / "layer.tar"
    gateway = microvm.Gateway(work)
    gateway.env["OPENSHELL_VM_RUNTIME_DIR"] = runtime
    conf = gateway.home / "config.toml"
    conf.write_text(
        conf.read_text()
        .replace("mem_mib = 128", "mem_mib = 384")
        .replace("disk_mib = 32", "disk_mib = 96")
    )
    created = False
    try:
        gateway.start()
        gateway.call(
            "gateway", "add", "--local", "--name", "openshell", "https://127.0.0.1:" + gateway.port
        )
        info = json.loads(gateway.call("gateway", "info", "-o", "json"))
        print(info["compute_drivers"], flush=True)
        created = True
        gateway.call(
            "sandbox",
            "create",
            "--from",
            archive,
            "--name",
            "probe",
            "--label",
            "owner=" + gateway.owner,
            "--no-auto-providers",
            "--policy",
            gateway.policy,
            "--detach",
            "--no-tty",
            "--timeout",
            "45",
            "--",
            "/bin/sleep",
            "300",
        )
        identity = gateway.state()["id"]
        print(
            "Generation",
            gateway.state().get("annotations", {}).get("internal.openshell.ai/runtime-generation"),
            flush=True,
        )
        gateway.wait("Ready", identity)
        actual = json.loads(gateway.call("policy", "get", "probe", "--full", "-o", "json"))
        providers = json.loads(gateway.call("sandbox", "provider", "list", "probe", "-o", "json"))
        microvm.verify_offline(gateway.state(), actual, providers, identity, gateway.owner)
        result = gateway.call(
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            "probe",
            "--",
            "/bin/sh",
            "-ec",
            "echo qualified",
        )
        require(result.strip() == "qualified", "execution failed")
        print("Verified", identity, flush=True)
        require("JAILED" in (work / identity / "console").read_text(), "missing observation")
        require("image_identity=" + microvm.UBUNTU in gateway.log.read_text(), "wrong bootstrap")
        ref = observer.provision(work, identity, archive)
        print(json.dumps({"target": ref["target"], "plan": ref["plan"]}), flush=True)
        gateway.delete()
        created = False
        first = publication(work, gateway, ref, valid=True)
        second = publication(work, gateway, ref, valid=False)
        third = isolated_worker(work, gateway, ref)
        for key in ("sandbox_id", "gateway_generation", "runtime_generation"):
            require(len({first[key], second[key], third[key]}) == 3, "reused verifier or channel")
        print("Validated separate successful and failed generations", flush=True)
    finally:
        try:
            if created:
                gateway.delete()
        finally:
            gateway.stop()
            for line in gateway.log.read_text(errors="replace").splitlines():
                if line.startswith(("ValueError:", "Control path", "Error:")):
                    print(line)
            for path in work.glob("*/console"):
                print(path, path.read_text(errors="replace")[:300])


def main():
    parser = argparse.ArgumentParser()
    for flag in ("qemu", "firmware", "inputs", "kernel-deb"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    require(command("openshell", "--version") == "openshell 0.1.10", "unexpected CLI")
    require(
        command(*microvm.DOCKER, "image", "inspect", "-f", "{{.Id}}", "ubuntu:24.04")
        == microvm.UBUNTU,
        "unapproved bootstrap",
    )
    with tempfile.TemporaryDirectory(prefix="lfc-", dir="/tmp") as name:
        print("Gateway scratch", name, flush=True)
        work = Path(name)
        prepare(work, args)
        # Keep the gateway, VM launcher, observer and client in the same
        # disposable PID/user namespace so the observer can inspect /proc.
        # Only the trusted host side can use the local Docker engine.
        paths = [HERE, HERE.parent / "isolation", HERE.parent / "jailer", HERE.parent / "egress"]
        subprocess.run(
            [
                "bwrap",
                "--unshare-user",
                "--unshare-pid",
                "--uid",
                "0",
                "--gid",
                "0",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--dev-bind",
                "/dev/kvm",
                "/dev/kvm",
                "--tmpfs",
                "/run",
                "--ro-bind",
                Path("/etc/resolv.conf").resolve(strict=True),
                Path("/etc/resolv.conf").resolve(strict=True),
                "--bind",
                "/run/docker.sock",
                "/run/docker.sock",
                "--tmpfs",
                "/tmp",
                "--bind",
                work,
                work,
                "/usr/bin/python3",
                "-B",
                "-P",
                "-c",
                "import run, sys; from pathlib import Path; work=Path(sys.argv[1]); run.exercise(work, work/'runtime')",
                work,
            ],
            check=True,
            timeout=300,
            env={**ENV, "PYTHONPATH": os.pathsep.join(map(str, paths))},
        )


if __name__ == "__main__":
    main()
