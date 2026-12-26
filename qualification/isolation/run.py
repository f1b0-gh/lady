"""Opt-in local isolation comparison. Has no production or Cargo entry point."""

import argparse
import json
import os
import platform
import re
import signal
import socket
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import branches
import docker
import evidence
import firecracker
import microvm
from image import ENV, build, command, digest, require
from workload import PATCHES, Workload, millis


def campaign(inputs, work, report):
    require(
        platform.machine() == "x86_64" and os.access("/dev/kvm", os.R_OK | os.W_OK),
        "x86-64 KVM is required",
    )
    require(socket.if_nameindex() == [(1, "lo")], "run in an isolated network namespace")
    ENV["TMPDIR"] = work
    workload = Workload()
    archive = build(work)
    firecracker.prepare(work, inputs)
    report.update(
        image=digest(archive),
        guest=digest(work / "root/bin/guest"),
        kernel=platform.release(),
        cpu=next(
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        vmm=command(work / "firecracker", "--version"),
        patch_sha256={patch: evidence.expected(patch) for patch in PATCHES},
        machine=firecracker.MACHINE,
        boot=firecracker.BOOT,
        assembler=command("as", "--version").splitlines()[0],
        linker=command("ld", "--version").splitlines()[0],
    )
    for name in ("docker", "microvm", "firecracker"):
        report["phase"] = name
        start = time.monotonic()
        load = os.getloadavg()
        print(name, "load", load, flush=True)
        if name == "firecracker":
            data = branches.campaign(work, workload)
        elif name == "docker":
            data = docker.benchmark(archive, workload)
        else:
            data = microvm.benchmark(archive, workload)
        report[name] = dict(data, elapsed_ms=millis(start), load=load)
    del report["phase"]


def interrupted(*_):
    raise InterruptedError("campaign interrupted")


def run(args):
    signal.signal(signal.SIGTERM, interrupted)
    require(re.fullmatch("[0-9a-f]{40}", args.revision), "expected full Jujutsu commit ID")
    report = {
        "revision": args.revision,
        "sources": evidence.sources(),
        "utc": datetime.now(UTC).isoformat(),
    }
    with args.output.open("xb") as stream:
        try:
            with tempfile.TemporaryDirectory(prefix="lady-vm-", dir="/tmp") as name:
                print("Scratch", name, flush=True)
                campaign(args.inputs, Path(name), report)
            report["status"] = "complete"
            evidence.check(report)
        except BaseException as error:
            report.update(status="incomplete", failure=type(error).__name__)
            raise
        finally:
            stream.write(json.dumps(report, indent=2, sort_keys=True).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
    print(digest(args.output), args.output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True)
    live = modes.add_parser("run")
    live.add_argument("--inputs", type=Path, required=True)
    live.add_argument("--revision", required=True)
    live.add_argument("--output", type=Path, required=True)
    live.set_defaults(action=run)
    check = modes.add_parser("check")
    check.add_argument("report", type=Path)
    check.add_argument("--sha256", required=True)
    check.set_defaults(action=lambda args: evidence.review(args.report, args.sha256))
    options = parser.parse_args()
    options.action(options)
