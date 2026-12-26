"""Disposable local Docker baseline. No bind mounts, adapters or image pulls."""

import secrets
import subprocess
import time
from pathlib import Path

from firecracker import peak
from image import ENV, command, require
from workload import millis

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")


def benchmark(archive, workload, *, repeats=1):
    tag = "lady-fixture:" + secrets.token_hex(16)
    image = command(*DOCKER, "image", "import", archive, tag)
    rows = []
    try:
        cases = [("add", "complete"), ("off-by-one", "complete")] * repeats
        for patch, cut in [("add", "before"), *cases]:
            start = time.monotonic()
            container = command(
                *DOCKER,
                "create",
                "-i",
                "--network=none",
                "--read-only",
                "--tmpfs=/work:rw,nosuid,nodev,exec,size=8m,mode=1777",
                "--memory=128m",
                "--memory-swap=128m",
                "--cpus=1",
                "--pids-limit=32",
                "--user=65534:65534",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pull=never",
                image,
                "/bin/guest",
            )
            try:
                with subprocess.Popen(
                    [*DOCKER, "start", "-ai", container],
                    env=ENV,
                    bufsize=0,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                ) as proc:
                    try:
                        row = workload.verify(proc.stdout, proc.stdin.write, patch, start, cut)
                        pid = command(*DOCKER, "inspect", "-f", "{{.State.Pid}}", container)
                        row["peak_rss_bytes"] = peak(pid)
                        cgroup = (
                            Path(f"/proc/{pid}/cgroup").read_text().strip().removeprefix("0::/")
                        )
                        require(container in cgroup and ".." not in cgroup, "unexpected cgroup")
                        group = Path("/sys/fs/cgroup") / cgroup
                        row["cgroup_peak_bytes"] = int((group / "memory.peak").read_text())
                        row["completed_ms"] = millis(start)
                        stop = time.monotonic()
                        if cut == "before":
                            command(*DOCKER, "kill", container)
                            require(proc.wait(timeout=10) == 137, "Docker kill")
                        else:
                            proc.stdin.write(b"end\n")
                            require(proc.wait(timeout=10) == 0, "Docker guest failed")
                    finally:
                        proc.kill()
            finally:
                command(*DOCKER, "rm", "-f", container)
            row["remove_ms"] = millis(stop)
            rows.append(row)
    finally:
        command(*DOCKER, "image", "rm", "--no-prune", tag)
    return {
        "image": image,
        "interrupted": rows[0],
        "samples": rows[1:],
        "version": command(*DOCKER, "version", "--format", "{{.Server.Version}}"),
    }
