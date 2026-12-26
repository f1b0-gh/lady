"""One local unjailed VMM. Only internally built fixture images may be used."""

import http.client
import json
import os
import select
import shutil
import socket
import subprocess
import time
from contextlib import closing, contextmanager
from pathlib import Path

from image import ENV, PIN, command, digest, require

BOOT = "console=ttyS0 reboot=k panic=1 pci=off ipv6.disable=1 quiet loglevel=0 init=/init ro"
MACHINE = {"vcpu_count": 1, "mem_size_mib": 128, "smt": False}
PARTS = ("memory", "state", "disk", "root.ext4", "vmlinux", "firecracker")


def prepare(work, inputs, *, root_mib=24):
    for name, pin in PIN.items():
        shutil.copy(inputs / name, work / name)
        require(digest(work / name) == pin, "unexpected " + name)
    root = work / "root.ext4"
    epoch = "1700000000"
    env = {**ENV, "E2FSPROGS_FAKE_TIME": epoch}
    ident = "12345678-1234-4321-8000-0123456789ab"
    subprocess.run(
        [
            "mkfs.ext4",
            "-Fq",
            "-U",
            ident,
            "-E",
            f"hash_seed={ident}",
            "-O",
            "^has_journal",
            "-d",
            work / "root",
            root,
            f"{root_mib}M",
        ],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
    )
    fields = "".join(
        f"set_inode_field /{path.relative_to(work / 'root')} {field} @{epoch}\n"
        for path in sorted((work / "root").rglob("*"))
        for field in ("atime", "mtime", "ctime", "crtime")
    )
    subprocess.run(
        ["debugfs", "-w", "-f", "-", root],
        input=fields.encode(),
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    command("mkfs.ext4", "-Fq", work / "blank", "8M")


def bindings(work):
    return {name: digest(work / name) for name in PARTS}


def read_line(stream):
    line = bytearray()
    deadline = time.monotonic() + 15
    while len(line) < 1024:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            raise TimeoutError("guest response")
        byte = os.read(stream.fileno(), 1)
        if not byte:
            raise EOFError("guest disconnected")
        if byte == b"\n":
            return line.decode().rstrip("\r")
        line.extend(byte)
    raise ValueError("oversized response")


def peak(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) * 1024
    raise ValueError("missing peak RSS")


class LocalAPI(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


class Firecracker:
    def __init__(self, work, name):
        self.work = work
        self.folder = work / name
        self.folder.mkdir()
        self.drive = self.folder / "work.ext4"

    def request(self, route, data):
        with closing(LocalAPI(str(self.folder / "api"), timeout=15)) as api:
            method = "PATCH" if route == "/vm" else "PUT"
            api.request(method, route, json.dumps(data), {"Content-Type": "application/json"})
            response = api.getresponse()
            require(response.status == 204, f"{route} {response.read(2048)!r}")

    def boot(self):
        self.request("/machine-config", MACHINE)
        self.request(
            "/boot-source",
            {
                "kernel_image_path": str(self.work / "vmlinux"),
                "boot_args": BOOT,
            },
        )
        for name, path in (("root", self.work / "root.ext4"), ("work", self.drive)):
            self.request(
                f"/drives/{name}",
                {
                    "drive_id": name,
                    "path_on_host": str(path),
                    "is_root_device": name == "root",
                    "is_read_only": name == "root",
                    "cache_type": "Unsafe" if name == "root" else "Writeback",
                },
            )
        self.request("/entropy", {})
        self.request("/vsock", {"guest_cid": 3, "uds_path": "channel"})
        self.request("/actions", {"action_type": "InstanceStart"})
        for _ in range(32):
            line = read_line(self.proc.stdout)
            if line == "LAB listening":
                return
            if "panic" in line:
                raise RuntimeError(line)
        raise ValueError("missing listening event")

    def snapshot(self):
        self.request("/vm", {"state": "Paused"})
        self.request(
            "/snapshot/create",
            {
                "snapshot_type": "Full",
                "snapshot_path": str(self.work / "state"),
                "mem_file_path": str(self.work / "memory"),
            },
        )
        shutil.copyfile(self.drive, self.work / "disk")
        return bindings(self.work)

    def restore(self):
        self.request(
            "/snapshot/load",
            {
                "snapshot_path": str(self.work / "state"),
                "mem_backend": {"backend_type": "File", "backend_path": str(self.work / "memory")},
                "drive_overrides": [{"drive_id": "work", "path_on_host": str(self.drive)}],
                "resume_vm": True,
            },
        )

    @contextmanager
    def run(self, checkpoint=None):
        if checkpoint is not None:
            require(bindings(self.work) == checkpoint, "changed snapshot")
            shutil.copyfile(self.work / "disk", self.drive)
        elif not self.drive.exists():
            shutil.copyfile(self.work / "blank", self.drive)
        self.started = time.monotonic()
        self.proc = subprocess.Popen(
            [self.work / "firecracker", "--api-sock", "api", "--level", "Error"],
            cwd=self.folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=ENV,
            bufsize=0,
        )
        try:
            deadline = time.monotonic() + 10
            while not (self.folder / "api").is_socket():
                if self.proc.poll() is not None:
                    raise RuntimeError(self.proc.stdout.read(1024))
                if time.monotonic() > deadline:
                    raise TimeoutError("API")
                time.sleep(0.005)
            if checkpoint is None:
                self.boot()
            else:
                self.restore()
            yield
        finally:
            self.proc.kill()
            self.proc.wait(timeout=10)
            self.proc.stdout.close()
            for name in ("api", "channel"):
                (self.folder / name).unlink(missing_ok=True)

    @contextmanager
    def connect(self):
        with socket.socket(socket.AF_UNIX) as link:
            link.settimeout(15)
            link.connect(str(self.folder / "channel"))
            link.sendall(b"CONNECT 8050\n")
            require(read_line(link).startswith("OK "), "vsock connect")
            yield link, link.sendall
