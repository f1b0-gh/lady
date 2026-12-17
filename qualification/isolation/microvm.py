"""One private, temporary 0.1.10 MicroVM gateway with no host egress."""

import json
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from docker import DOCKER
from firecracker import peak
from image import ENV, command, digest, require
from workload import millis

UBUNTU = "sha256:d9b8c34d61a9b9a3c44cab883d7d2f2619d674966ab520186f799cf32e3e0377"
POLICY = {
    "version": 1,
    "landlock": {"compatibility": "hard_requirement"},
    "process": {"run_as_user": "sandbox", "run_as_group": "sandbox"},
    "filesystem_policy": {
        "include_workdir": False,
        "read_only": ["/bin", "/lib", "/lib64", "/etc", "/proc", "/dev/urandom"],
        "read_write": ["/sandbox", "/tmp", "/dev/null"],
    },
}


def verify_offline(state, actual, providers, identity, owner):
    admitted = state["configuration_admission"]
    require(
        state["id"] == identity
        and state["labels"]["owner"] == owner
        and state["phase"] == "Ready"
        and admitted["state"] == "accepted"
        and actual["status"] == "effective"
        and admitted["policy_hash"] == actual["hash"]
        and actual["policy"] == POLICY,
        "unexpected effective policy or owner",
    )
    require(providers == {"providers": [], "next_page_token": ""}, "provider discovery")


class Gateway:
    def __init__(self, work):
        self.home = work / "gateway"
        self.home.mkdir(mode=0o700)
        self.owner = secrets.token_hex(16)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = str(sock.getsockname()[1])
        self.env = {**ENV, "HOME": self.home, "OPENSHELL_LOCAL_TLS_DIR": self.home / "tls"}
        for suffix in ("CONFIG_HOME", "STATE_HOME", "DATA_HOME", "CACHE_HOME", "RUNTIME_DIR"):
            self.env["XDG_" + suffix] = self.home
        self.policy = self.home / "offline.yaml"
        self.policy.write_text(json.dumps({**POLICY, "network_policies": {}}))
        (self.home / "config.toml").write_text(f"""
[openshell]
version = 2
[openshell.gateway]
guest_tls_ca = "{self.home}/tls/ca.crt"
[openshell.drivers.vm]
allow_driver_config = true
vcpus = 1
mem_mib = 128
overlay_disk_mib = 32
state_dir = "{self.home}/vm"
bootstrap_image = "ubuntu:24.04"
rootfs_tar_staging_dir = "{self.home}/staging"
""")
        subprocess.run(
            [
                "openshell-gateway",
                "generate-certs",
                "--output-dir",
                "tls",
                "--server-san",
                "127.0.0.1",
            ],
            cwd=self.home,
            env=self.env,
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=15,
        )
        self.log = self.home / "output"
        self.client = ["openshell", "-g", "openshell"]
        self.proc = None

    def call(self, *args):
        return subprocess.check_output(
            [*self.client, *args], env=self.env, cwd=self.home, timeout=90
        ).decode()

    def start(self):
        with self.log.open("ab") as log:
            self.proc = subprocess.Popen(
                [
                    "openshell-gateway",
                    "--config",
                    "config.toml",
                    "--compute-driver",
                    "vm",
                    "--bind-address",
                    "127.0.0.1",
                    "--port",
                    self.port,
                    "--tls-cert",
                    "tls/server/tls.crt",
                    "--tls-key",
                    "tls/server/tls.key",
                    "--tls-client-ca",
                    "tls/ca.crt",
                    "--enable-mtls-auth",
                    "true",
                    "--enable-operator-auth",
                    "true",
                ],
                cwd=self.home,
                env=self.env,
                stdout=log,
                stderr=log,
            )
        deadline = time.monotonic() + 15
        while self.proc.poll() is None and time.monotonic() < deadline:
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", int(self.port))) == 0:
                    return
            time.sleep(0.1)
        raise TimeoutError("local gateway")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
                raise

    def state(self):
        return json.loads(self.call("sandbox", "get", "probe", "-o", "json"))

    def wait(self, phase, identity):
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            state = self.state()
            require(
                state["id"] == identity and state["labels"]["owner"] == self.owner,
                "changed VM identity",
            )
            if state["phase"] == phase:
                return
            time.sleep(0.25)
        raise TimeoutError("VM " + phase + ", last phase " + state["phase"])

    def sample(self, workload, patch, start, identity, replay=False):
        self.wait("Ready", identity)
        actual = json.loads(self.call("policy", "get", "probe", "--full", "-o", "json"))
        providers = json.loads(self.call("sandbox", "provider", "list", "probe", "-o", "json"))
        state = self.state()
        verify_offline(state, actual, providers, identity, self.owner)
        require("image_identity=" + UBUNTU in self.log.read_text(), "wrong bootstrap")
        with subprocess.Popen(
            [
                *self.client,
                "sandbox",
                "exec",
                "--no-login-shell",
                "--no-tty",
                "probe",
                "--",
                "/bin/guest",
                "/sandbox",
            ],
            cwd=self.home,
            env=self.env,
            bufsize=0,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            try:
                row = workload.verify(proc.stdout, proc.stdin.write, patch, start, recovered=replay)
                proc.stdin.write(b"end\n")
                require(proc.wait(timeout=15) == 0, "VM guest failed")
            finally:
                proc.kill()
        log = self.log.read_text()
        pid = re.findall(r"launcher_pid=(\d+)", log)[-1]
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
        rss = [peak(worker) for worker in children]
        row.update(
            launcher_rss_bytes=peak(pid),
            worker_rss_bytes=rss,
            peak_rss_bytes=max(rss + [peak(pid)]),
            policy=actual["hash"],
            sandbox=identity,
            runtime=state["annotations"]["internal.openshell.ai/runtime-generation"],
        )
        return row

    def delete(self):
        self.call("sandbox", "delete", "probe")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            result = subprocess.run(
                [*self.client, "sandbox", "get", "probe"],
                env=self.env,
                cwd=self.home,
                timeout=10,
                capture_output=True,
                check=False,
            )
            if result.returncode and b"sandbox not found" in result.stderr:
                return
            time.sleep(0.25)
        raise TimeoutError("incomplete deletion")


def benchmark(archive, workload, *, repeats=1):
    require(
        command(*DOCKER, "image", "inspect", "-f", "{{.Id}}", "ubuntu:24.04") == UBUNTU,
        "unapproved bootstrap",
    )
    require(command("openshell", "--version") == "openshell 0.1.10", "unexpected CLI")
    with tempfile.TemporaryDirectory(prefix="lady-vm-stock-", dir="/tmp") as name:
        print("Gateway scratch", name, flush=True)
        return measure(Gateway(Path(name)), archive, workload, repeats)


def measure(gateway, archive, workload, repeats):
    rows = []
    try:
        gateway.start()
        gateway.call(
            "gateway", "add", "--local", "--name", "openshell", "https://127.0.0.1:" + gateway.port
        )
        info = gateway.call("gateway", "info")
        require(
            "Driver name: openshell-driver-vm" in info
            and "Driver version: 0.1.10" in info
            and "Version: 0.1.10" in info,
            "wrong driver",
        )
        for patch in ("add", "off-by-one") * repeats:
            start = time.monotonic()
            try:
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
                row = gateway.sample(workload, patch, start, identity)
                row["completed_ms"] = millis(start)
                if not rows:
                    restart = time.monotonic()
                    gateway.call("sandbox", "stop", "probe")
                    gateway.wait("Stopped", identity)
                    stop_ms = millis(restart)
                    reset = time.monotonic()
                    gateway.stop()
                    gateway.start()
                    gateway.wait("Stopped", identity)
                    gateway_ms = millis(reset)
                    restart = time.monotonic()
                    gateway.call("sandbox", "start", "probe")
                    recovery = gateway.sample(workload, patch, restart, identity, True)
                    recovery.update(stop_ms=stop_ms, gateway_ms=gateway_ms)
                    require(
                        recovery["result"] == row["result"]
                        and recovery["runtime"] != row["runtime"],
                        "bad recovery",
                    )
            finally:
                teardown = time.monotonic()
                gateway.delete()
            row["remove_ms"] = millis(teardown)
            rows.append(row)
            if repeats > 1:
                print("Verified stock launch", len(rows), flush=True)
    finally:
        gateway.stop()
    return {
        "samples": rows,
        "recovery": recovery,
        "bootstrap": UBUNTU,
        "version": "0.1.10",
        "gateway": digest(Path("/usr/bin/openshell-gateway")),
        "cli": digest(Path("/usr/bin/openshell")),
        "driver": digest(Path("/usr/libexec/openshell/openshell-driver-vm")),
    }
