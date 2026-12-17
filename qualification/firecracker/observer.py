"""One private gateway, one provisioned image and one publication generation."""

import hashlib
import json
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

from launch import arguments, require

DRIVER = Path("/usr/libexec/openshell/openshell-driver-vm")
SOCKET = Path("/run/ladyshell/firecracker/openshell.sock")
RUNTIME = "internal.openshell.ai/runtime-generation"
CLIENT = ["openshell", "-g", "openshell", "--workspace", "default", "--color", "never"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stamp(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "unexpected image type")
    return [info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size]


def parent(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])


def driver_pid(pid):
    launcher = parent(pid)
    driver = parent(launcher)
    for process in (launcher, driver):
        require(Path(f"/proc/{process}/exe").samefile(DRIVER), "foreign launcher")
    return driver


def provision(work, identity, archive):
    """Seal the trusted, disposable image cache before accepting any requests."""
    launch = json.loads((work / identity / "launch.json").read_text())
    settings = json.loads((work / "settings.json").read_text())
    root, image = Path(launch["root"]), Path(launch["image"])
    data = work / "outer/data"
    runtime = [
        work / "runtime/libkrun.so",
        work / "runtime/libkrunfw.so.5",
        work / "launch.py",
        work / "settings.json",
        Path(settings["qemu"]),
        Path(settings["kernel"]),
        Path(settings["initrd"]),
    ]
    pin = sha("".join(map(digest, runtime)).encode())
    target = {
        "gateway": "openshell",
        "workspace": "default",
        "driver_version": "0.1.10",
        "vm_runtime_sha256": pin,
    }
    plan = {
        "driver_sha256": digest(DRIVER),
        "vmm_sha256": digest(work / "outer/bin/firecracker"),
        "jailer_sha256": digest(work / "outer/bin/jailer"),
        "kernel_sha256": digest(data / "vmlinux"),
        "root_sha256": digest(root),
        "guest_sha256": digest(image),
        "config_sha256": digest(data / "sandbox.json"),
        "vcpus": 1,
        "memory_mib": 384,
        "process_limit": 24,
        "disk_mib": 96,
    }
    driver = driver_pid(launch["pid"])
    stamps = {str(path): stamp(path) for path in [*runtime, DRIVER, root, image, archive]}
    return {
        "plan": plan,
        "target": target,
        "settings": settings,
        "root": str(root),
        "image": str(image),
        "driver": driver,
        "stamps": stamps,
        "archive": str(archive),
        "driver_start": Path(f"/proc/{driver}/stat").read_text().split()[21],
    }


def gateway(*args):
    return json.loads(subprocess.check_output([*CLIENT, *args, "-o", "json"], timeout=2))


def outer(path, challenge, expected_pid, plan):
    """The outer jail observer has a dedicated serial port inaccessible to the workload."""
    with socket.socket(socket.AF_UNIX) as link:
        link.settimeout(2)
        link.connect(str(path))
        pid, uid, _ = credentials(link)
        require(pid == expected_pid and uid == 0, "observer connected to wrong VMM")
        link.sendall(challenge.encode() + b"\n")
        with link.makefile("rb") as stream:
            reply = stream.readline(192)
    return check_reply(reply, challenge, plan)


def check_reply(reply, challenge, plan):
    fields = ("vmm_sha256", "jailer_sha256", "kernel_sha256", "config_sha256")
    boot = sha("".join(plan[field] + "\n" for field in fields).encode())
    parts = reply.decode("ascii").split()
    require(
        reply.endswith(b"\n")
        and len(parts) == 5
        and parts[:3] == ["OBSERVED", challenge, boot]
        and all(n.isdigit() for n in parts[3:]),
        "jailer observation failed",
    )
    return parts[3:]


def credentials(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def connected(control, pid):
    """Confirm both ends of a live kernel Unix stream to the OpenShell supervisor."""
    rows = subprocess.check_output(["ss", "-Hxnp"], timeout=1, text=True).splitlines()
    peers = {
        row.split()[5]
        for row in rows
        if str(control) in row
        and "openshell-super" in row
        and "ESTAB" in row
        and row.split()[4] == str(control)
    }
    require(
        any(
            f"pid={pid}," in row and "ESTAB" in row and row.split()[7] in peers
            for row in rows
            if len(row.split()) > 7
        ),
        "missing live supervisor transport",
    )


class Observer:
    def __init__(self, work, approved):
        self.work = work
        self.approved = approved
        self.generation = self.instance = self.launch = None
        self.challenges = set()
        self.done = False
        self.count = 0

    def reserve(self, generation):
        require(
            self.generation is None and re.fullmatch("[a-f0-9]{64}", generation),
            "generation already reserved or invalid",
        )
        # A fresh observer for another check must never resume this launch.
        (self.work / ("used-" + generation)).mkdir(mode=0o700)
        self.generation = generation

    def query(self, request):
        require(request["schema_version"] == 1 and not self.done, "closed observation")
        compute = request["compute"]
        generation = compute["generation"]
        challenge = request["challenge"]
        require(
            re.fullmatch("[a-f0-9]{64}", generation)
            and re.fullmatch("[a-f0-9]{64}", challenge)
            and challenge not in self.challenges,
            "invalid or repeated challenge",
        )
        self.challenges.add(challenge)
        ref = self.approved
        require(
            compute["target"] == ref["target"]
            and compute["plan"] == ref["plan"]
            and request["image_id"] == ref["archive"]
            and request["owner"] == generation[:56]
            and request["sandbox_name"] == "lady-check-" + generation[56:],
            "unknown host plan, image or generation",
        )
        driver = ref["driver"]
        require(
            Path(f"/proc/{driver}/stat").read_text().split()[21] == ref["driver_start"]
            and Path(f"/proc/{driver}/exe").samefile(DRIVER),
            "driver changed",
        )
        expected = f"OPENSHELL_VM_RUNTIME_DIR={self.work}/runtime".encode()
        require(
            expected in Path(f"/proc/{driver}/environ").read_bytes().split(b"\0"),
            "driver did not select the approved runtime",
        )
        for path, previous in ref["stamps"].items():
            require(stamp(Path(path)) == previous, "approved input changed: " + path)
        action = request["action"]
        if action == "preflight":
            self.reserve(generation)
            return {"ready": True, "vm_runtime_sha256": ref["target"]["vm_runtime_sha256"]}
        require(self.generation == generation, "unreserved generation")
        if action == "observe":
            return self.observe(request)
        require(action == "removal", "unexpected observation")
        return self.removal(request)

    def observe(self, request):
        name = request["sandbox_name"]
        state = gateway("sandbox", "get", name)
        identity = state["id"]
        require(
            re.fullmatch("[0-9a-f-]{36}", identity)
            and identity == request["sandbox_id"]
            and state["phase"] == "Ready"
            and state["labels"]["ladyshell.owner"] == request["owner"]
            and state["annotations"][RUNTIME] == request["gateway_generation"]
            and state["configuration_admission"]["state"] == "accepted"
            and state["configuration_admission"]["policy_hash"] == request["policy_hash"],
            "gateway identity mismatch",
        )
        effective = gateway("policy", "get", name, "--full")
        policy = effective["policy"]
        require(
            effective["hash"] == request["policy_hash"]
            and effective["status"] == "effective"
            and policy["landlock"]["compatibility"] == "hard_requirement"
            and policy.get("network_policies", {}) == {}
            and gateway("sandbox", "provider", "list", name)
            == {"providers": [], "next_page_token": ""},
            "policy or providers changed",
        )
        job = self.work / identity
        meta = json.loads((job / "launch.json").read_text())
        ref = self.approved
        overlay = self.work / "gateway/vm/sandboxes" / identity / "overlay.ext4"
        control = Path(meta["control"])
        require(
            control.parent.name == identity
            and control.name == "control.sock"
            and control.is_socket()
            and overlay.stat().st_size == 96 * 1024**2
            and overlay.stat().st_nlink == 1
            and not overlay.is_symlink(),
            "invalid private disk or transport",
        )
        pid = meta["pid"]
        proc = Path("/proc") / str(pid)
        settings = ref["settings"]
        expected = arguments(settings, job, ref["root"], str(overlay), ref["image"], str(control))
        require(
            (proc / "cmdline").read_bytes().split(b"\0")
            == [os.fsencode(v) for v in expected] + [b""]
            and (proc / "exe").samefile(settings["qemu"])
            and driver_pid(pid) == ref["driver"],
            "unapproved VM or launch parameters",
        )
        boundary = (overlay.parent / "boundary-generation").read_text().strip()
        require(re.fullmatch("[a-f0-9]{64}", boundary), "missing channel generation")
        connected(control, pid)
        port = job / "observer"
        port_info = port.lstat()
        require(stat.S_ISSOCK(port_info.st_mode), "unexpected observer endpoint")
        tasks = outer(port, request["challenge"], pid, ref["plan"])
        instance = (
            identity,
            request["gateway_generation"],
            request["policy_hash"],
            boundary,
            pid,
            overlay.stat().st_ino,
            control.stat().st_ino,
            port_info.st_ino,
            tasks,
        )
        if self.instance is None:
            self.instance = instance
            self.launch = meta
            self.port = port
            self.port_info = port_info
        require(self.instance == instance, "VM or control channel replaced")
        self.count += 1
        return {
            "plan": ref["plan"],
            "generation": self.generation,
            "sandbox_id": identity,
            "kvm": True,
            "jailer": True,
            "seccomp": True,
            "landlock": True,
            "read_only_root": True,
            "private_disk": True,
            "limits_enforced": True,
            "authenticated_vsock": True,
            "channel_generation": self.generation,
            "network_interfaces": 0,
            "host_shares": 0,
            "providers": 0,
        }

    def removal(self, request):
        require(self.instance and self.instance[0] == request["sandbox_id"], "unknown teardown")
        meta = self.launch
        paths = [Path("/proc") / str(meta["pid"]), Path(meta["control"]), Path(meta["overlay"])]
        deadline = time.monotonic() + 2
        while any(os.path.lexists(p) for p in paths) and time.monotonic() < deadline:
            time.sleep(0.05)
        require(all(not os.path.lexists(p) for p in paths), "incomplete VM teardown")
        # SIGKILL can leave QEMU's observer listener in the private job
        # directory. Only unlink the attested socket after proven VM exit.
        if os.path.lexists(self.port):
            require(os.path.samestat(self.port_info, self.port.lstat()), "replaced observer socket")
            self.port.unlink()
        self.done = True
        return {
            "generation": self.generation,
            "terminated": True,
            "socket_removed": True,
            "disk_removed": True,
        }


def serve(observer, sock, client):
    while client.poll() is None:
        if not select.select([sock], [], [], 0.1)[0]:
            continue
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(3)
            pid, uid, _ = credentials(conn)
            require(pid == client.pid and uid == 0, "untrusted observer client")
            with conn.makefile("rb") as stream:
                raw = stream.read(16385)
            require(len(raw) <= 16384, "oversize observation")
            request = json.loads(raw)
            result = observer.query(request)
            conn.sendall(json.dumps({"request_sha256": sha(raw), "result": result}).encode())
            print("Observed", request["action"], observer.count, flush=True)


def main():
    require(
        os.geteuid() == 0
        and all(
            int(row.split()[1]) > 0 for row in Path("/proc/self/uid_map").read_text().splitlines()
        ),
        "expected private user namespace",
    )
    work = Path.cwd()
    observer = Observer(work, json.load(sys.stdin))
    SOCKET.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(SOCKET))
        SOCKET.chmod(0o600)
        sock.listen(1)
        with subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL) as client:
            serve(observer, sock, client)
            require(
                observer.done and observer.count > 1,
                "incomplete Ladyshell publication check",
            )
    SOCKET.unlink()
    sys.exit(client.returncode)


if __name__ == "__main__":
    main()
