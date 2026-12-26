"""Probe the pinned jailer in a supplied isolated, non-host-root user namespace."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from image import ENV, PIN, digest, require

ARCHIVE = "400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a"
JAILER = "774afbfb220a3eceadaf33175076ae7cfcfb00ddef9d862091b0f56ab1eb51d6"


def install(archive, work):
    require(digest(archive) == ARCHIVE, "unexpected Firecracker release")
    with tarfile.open(archive, "r:gz") as release:
        for name, pin in (("jailer", JAILER), ("firecracker", PIN["firecracker"])):
            member = release.getmember(f"release-v1.19.0-x86_64/{name}-v1.19.0-x86_64")
            require(member.isfile() and member.size <= 8 * 1024**2, "unexpected release member")
            with release.extractfile(member) as stream:
                data = stream.read()
            require(hashlib.sha256(data).hexdigest() == pin, "unexpected release binary")
            path = work / name
            path.write_bytes(data)
            path.chmod(0o700)


def probe(archive):
    mapping = Path("/proc/self/uid_map").read_text().splitlines()
    require(
        os.geteuid() == 0 and all(int(row.split()[1]) > 0 for row in mapping),
        "require an isolated user namespace without host root",
    )
    require(socket.if_nameindex() == [(1, "lo")], "require private network namespace")
    with tempfile.TemporaryDirectory(prefix="lady-vm-jailer-", dir="/tmp") as name:
        print("Jailer scratch", name, file=sys.stderr)
        work = Path(name)
        install(archive, work)
        (work / "jails").mkdir()
        result = subprocess.run(
            [
                work / "jailer",
                "--uid",
                "65534",
                "--gid",
                "65534",
                "--exec-file",
                work / "firecracker",
                "--id",
                "fixture",
                "--chroot-base-dir",
                work / "jails",
                "--",
                "--version",
            ],
            check=False,
            capture_output=True,
            timeout=15,
            cwd=work,
            env=ENV,
        )
    observed = result.returncode == 0 and b"Firecracker v1.19.0" in result.stdout
    print(
        json.dumps(
            {
                "jailer_sha256": JAILER,
                "vmm_sha256": PIN["firecracker"],
                "version_observed": observed,
                "exit": result.returncode,
                "reason": result.stderr[:512].decode(errors="replace").replace(name, "$TEMP"),
                "cleaned": not work.exists(),
            }
        )
    )
    return observed and not work.exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    sys.exit(0 if probe(parser.parse_args().archive) else 1)
