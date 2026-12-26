"""Run the pinned jailer as guest root in a disposable, networkless KVM VM."""

import argparse
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import evidence
import firecracker
from image import ENV, HERE, PIN, build, command, digest, require, stage
from scale.jailer_probe import JAILER, install
from workload import Workload

KERNEL = "7.0.0-44-generic"
PACKAGE = "7abe2cbea8e7e6db8ced62cfe9917a8f2e781b8aeb83d5d08d0cfc298e4cc014"
SCRIPT = Path(__file__).with_name("init.sh")
MODULES = {
    "ccp": "80407319bd7bb192a4bedbd9aeb73417f32f175af00272e5484d88a5753835c0",
    "irqbypass": "bac4df77e1591d9acd5e76c7c4cc4e02159e101d3d166573a4603fc076141041",
    "kvm": "5c32c8f6a71669d3c5d741c9f6980a0b255e434606e7cf5a0099b710ba4882cf",
    "kvm-amd": "e66e2a864d8a0cb6c6b33b6c891da61a2ee53dd925381c5cddcc1493092d4e7a",
}


def config():
    return {
        "machine-config": firecracker.MACHINE,
        "boot-source": {"kernel_image_path": "vmlinux", "boot_args": firecracker.BOOT},
        "drives": [
            {
                "drive_id": "root",
                "path_on_host": "root.ext4",
                "is_root_device": True,
                "is_read_only": True,
            },
            {
                "drive_id": "work",
                "path_on_host": "blank",
                "is_root_device": False,
                "is_read_only": False,
                "cache_type": "Writeback",
            },
        ],
        "entropy": {},
        "vsock": {"guest_cid": 3, "uds_path": "channel"},
    }


def stage_tools(root, verifier, tools):
    """Populate only fresh files in the trusted guest bin directory."""
    total = 0
    require(len(tools) <= 64, "too many guest tools")
    for name, source in [("verify", verifier), *((p.name, p) for p in tools)]:
        target = root / "bin" / name
        require(
            re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,95}", name)
            and not target.exists()
            and not target.is_symlink(),
            "invalid or conflicting guest tool",
        )
        require(stat.S_ISREG(source.lstat().st_mode), "expected a regular guest tool")
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            total += info.st_size
            require(
                stat.S_ISREG(info.st_mode) and info.st_size and total <= 48 * 1024 * 1024,
                "guest tools must be nonempty and fit in 48 MiB",
            )
            with target.open("xb") as out:
                remaining = info.st_size
                while remaining:
                    data = stream.read(min(remaining, 65536))
                    require(data, "guest tool truncated")
                    out.write(data)
                    remaining -= len(data)
                require(not stream.read(1), "guest tool grew")
        target.chmod(0o755)
    return total


def prepare(work, args, *, verifier=None):
    package = work / "kernel.deb"
    shutil.copyfile(args.kernel_deb, package)
    require(digest(package) == PACKAGE, "unexpected outer kernel package")
    command("dpkg-deb", "-x", package, work / "linux")
    kernel = work / "linux/boot" / ("vmlinuz-" + KERNEL)
    build(work, compiler=True)
    root_mib = 72
    machine = config()
    if verifier is not None:
        flags = ("cc", "-Wall", "-Wextra", "-Werror", "-static", "-Os", "-s")
        command(*flags, "-DLADY_CHECK", HERE / "guest.c", "-o", work / "root/bin/guest")
        command(*flags, SCRIPT.with_name("worker.c"), "-o", work / "root/bin/worker")
        size = stage_tools(work / "root", verifier, args.tool)
        root_mib += (size + 1048575) // 1048576
        machine["machine-config"] = {**firecracker.MACHINE, "mem_size_mib": 512}
    firecracker.prepare(work, args.inputs, root_mib=root_mib)
    root = work / "outer"
    for folder in ("bin", "dev", "proc", "next", "data"):
        (root / folder).mkdir(parents=True)
    install(args.inputs / "firecracker.tgz", root / "bin")
    stage(root, SCRIPT, "init")
    if verifier is not None:
        stage(root, SCRIPT.with_name("submit.sh"), "bin/submit")
        # Format the sparse private disk inside the outer VM. No large blank
        # image crosses the host boundary or occupies space in the initramfs.
        stage(root, "/usr/sbin/mkfs.ext4", "bin/mkfs.ext4")
        stage(root, "/etc/mke2fs.conf", "data/mke2fs.conf")
        for lib in re.findall(r"(/\S+) \(0x", command("ldd", "/usr/sbin/mkfs.ext4")):
            stage(root, lib, lib[1:])
    stage(root, "/usr/bin/busybox", "bin/busybox")
    stage(root, "/usr/bin/socat", "bin/socat")
    for lib in re.findall(r"(/\S+) \(0x", command("ldd", "/usr/bin/socat")):
        stage(root, lib, lib[1:])
    (root / "lady-nested-test").touch()
    for name in ("vmlinux", "blank", "root.ext4"):
        if name != "blank" or verifier is None:
            (work / name).rename(root / "data" / name)
    (root / "data/config.json").write_text(json.dumps(machine))
    modules = {}
    for name in MODULES:
        path = Path(command("modinfo", "-k", KERNEL, "-n", name))
        require(path.is_file() and path.name == name + ".ko.zst", "unexpected KVM module")
        module = root / "data" / (name + ".ko")
        with module.open("xb") as out:
            subprocess.run(["zstd", "-dc", path], stdout=out, env=ENV, check=True, timeout=15)
        modules[name] = digest(module)
    require(modules == MODULES, "KVM module mismatch")
    initrd = work / "fixture.cpio"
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
    return kernel, initrd, modules


def exercise(qemu, kernel, initrd, patch):
    control = initrd.parent / "control"
    args = [
        qemu,
        "-no-user-config",
        "-nodefaults",
        "-display",
        "none",
        "-serial",
        "stdio",
        "-serial",
        f"unix:{control},server=on,wait=off",
        "-no-reboot",
        "-nic",
        "none",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-m",
        "1024",
        "-kernel",
        kernel,
        "-initrd",
        initrd,
        "-append",
        "console=ttyS0 quiet loglevel=0 panic=1 lady_nested_test rdinit=/init",
    ]
    start = time.monotonic()
    with subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV, bufsize=0
    ) as vm:
        try:

            def receive():
                line = firecracker.read_line(vm.stdout)
                print(line, flush=True)
                return line

            require(receive() == "KVM ready", "outer guest failed to prepare KVM")
            phases = []
            workload = Workload(compiler=True)
            with socket.socket(socket.AF_UNIX) as link:
                link.settimeout(10)
                link.connect(str(control))
                for phase in ("stored", "recovered"):
                    state = re.fullmatch(r"JAILED ([0-9]+) ([0-9]+)", receive())
                    require(state, "jail or cgroup verification failed")
                    vm.stdin.write(b"CONNECT 8050\n")
                    require(receive().startswith("OK "), "vsock connection failed")
                    retry = phase == "recovered"
                    result = workload.verify(
                        vm.stdout,
                        vm.stdin.write,
                        patch,
                        start,
                        cut="complete" if retry else "after",
                        recovered=retry,
                    )
                    link.sendall((phase + "\n").encode())
                    peak = re.fullmatch(r"PEAK ([0-9]+) ([0-9]+)", receive())
                    require(peak and receive() == "CLEANED", "cleanup was not confirmed")
                    result["peak_rss_bytes"] = int(peak[2]) * 1024
                    phases.append(
                        {
                            "threads": int(state[1]),
                            "peak_before_build": int(state[2]),
                            "peak_bytes": int(peak[1]),
                            "workload": result,
                            "cleanup": True,
                        }
                    )
                    start = time.monotonic()
            require(vm.wait(timeout=10) == 0, "outer guest failed to exit")
            validate(phases, patch)
            return phases
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=5)


def validate(phases, patch):
    require(len(phases) == 2, "need a crash and a recovery")
    for phase in phases:
        require(phase["cleanup"] is True and phase["threads"] >= 2, "missing confinement")
        require(
            0 < phase["peak_before_build"] <= phase["peak_bytes"] <= 268435456,
            "invalid guest peak memory",
        )
    a, b = (phase["workload"] for phase in phases)
    evidence.validate(a, patch, "after", compiler=True)
    evidence.validate(b, patch, "complete", replay=True, compiler=True)
    require(
        a["probes"] == ["ipc-ok", "landlock-denied", "truncate-denied", "unreachable"],
        "missing guest enforcement",
    )
    require(a["result"] == b["result"] and a["probes"] == b["probes"], "recovery drift")
    require(a["generation"] != b["generation"] and a["nonce"] != b["nonce"], "stale session")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--kernel-deb", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(os.getuid() != 0 and not args.output.exists(), "use non-root and new output")
    require(args.output.resolve().is_relative_to(Path(".local").resolve()), "use .local")
    Path("target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nested-jailer-", dir=Path("target").resolve()) as tmp:
        print("scratch", tmp, flush=True)
        kernel, initrd, modules = prepare(Path(tmp), args)
        record = {
            "schema_version": 1,
            "outer_kernel": KERNEL,
            "package_sha256": PACKAGE,
            "kernel_sha256": digest(kernel),
            "initrd_sha256": digest(initrd),
            "module_sha256": modules,
            "jailer_sha256": JAILER,
            "inner": PIN,
            "qemu": command(args.qemu, "--version").splitlines()[0],
            "config": config(),
            "workflow_sha256": digest(Path(__file__)),
            "dependencies": {
                name: digest(HERE / name)
                for name in (
                    "image.py",
                    "workload.py",
                    "evidence.py",
                    "firecracker.py",
                    "check",
                    "scale/aggregate.c",
                    "scale/compile",
                    "scale/probe.c",
                    "scale/jailer_probe.py",
                )
            },
            "init_sha256": digest(SCRIPT),
            "guest_sha256": digest(HERE / "guest.c"),
        }
        record["limits"] = {
            "cpu_max": "50000 100000",
            "memory_max": 268435456,
            "pids_max": 24,
            "file_size": 8388608,
        }
        record["runs"] = {
            patch: exercise(args.qemu, kernel, initrd, patch) for patch in ("add", "off-by-one")
        }
    require(not Path(tmp).exists(), "scratch survived")
    with args.output.open("x") as out:
        json.dump(record, out, sort_keys=True, indent=2)
    print("report_sha256", digest(args.output))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()
