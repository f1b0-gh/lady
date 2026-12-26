"""One reproducible phase of the trusted C qualification campaign."""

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

import docker
import firecracker
import microvm
from image import ENV, HERE, build, command, digest, require
from workload import PATCHES, Workload, millis

TRIALS = 30
BATCHES = 3
TRACKS = ("microvm", "docker", "firecracker")


def sources(track):
    files = (
        "image.py",
        "firecracker.py",
        "workload.py",
        "guest.c",
        "check",
        "scale/aggregate.c",
        "scale/probe.c",
        "scale/compile",
        "scale/measure.py",
    )
    extra = {
        "microvm": ("microvm.py", "docker.py"),
        "docker": ("docker.py",),
        "firecracker": ("branches.py", "scale/clones.py"),
    }
    return {f: digest(HERE / f) for f in files + extra[track]}


def batch(track, trial, work, archive, inputs):
    if track == "microvm":
        return microvm.benchmark(archive, trial, repeats=TRIALS // BATCHES // len(PATCHES))
    if track == "docker":
        return docker.benchmark(archive, trial, repeats=TRIALS // len(PATCHES))
    from clones import experiment

    firecracker.prepare(work, inputs, root_mib=72)
    return experiment(work, trial, TRIALS)


def campaign(args, report):
    require(platform.machine() == "x86_64", "requires x86-64")
    require(socket.if_nameindex() == [(1, "lo")], "requires a new network namespace")
    require(args.track == "docker" or os.access("/dev/kvm", os.R_OK | os.W_OK), "requires KVM")
    require(args.track != "firecracker" or args.inputs, "provide pinned input directory")
    trial = Workload(compiler=True)
    with tempfile.TemporaryDirectory(prefix="lady-vm-scale-", dir="/tmp") as name:
        print("Fixture scratch", name, flush=True)
        work = Path(name)
        ENV["TMPDIR"] = work
        archive = build(work, compiler=True)
        report.update(
            image=digest(archive),
            guest=digest(work / "root/bin/guest"),
            compiler=digest(work / "root/bin/cc1"),
            toolchain=command("gcc", "--version").splitlines()[0],
            vcpus=1,
            memory_mib=128,
            batches=[],
        )
        for number in range(BATCHES if args.track == "microvm" else 1):
            start = time.monotonic()
            load = os.getloadavg()
            print(args.track, number + 1, "load", load, flush=True)
            data = batch(args.track, trial, work, archive, args.inputs)
            data.update(elapsed_ms=millis(start), load=load)
            report["batches"].append(data)
            save(args.output / f"batch-{number + 1}.json", data)


def save(path, data):
    with path.open("xb") as stream:
        stream.write(json.dumps(data, sort_keys=True, indent=2).encode() + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def interrupted(*_):
    raise InterruptedError("campaign interrupted")


def measure(args):
    signal.signal(signal.SIGTERM, interrupted)
    require(re.fullmatch("[0-9a-f]{40}", args.revision), "expected Jujutsu commit ID")
    report = {
        "track": args.track,
        "sources": sources(args.track),
        "revision": args.revision,
        "utc": datetime.now(UTC).isoformat(),
        "kernel": platform.release(),
        "cpu": next(
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
    }
    args.output.mkdir(mode=0o700)
    path = args.output / "report.json"
    try:
        campaign(args, report)
        require(sources(args.track) == report["sources"], "sources changed")
        report["status"] = "complete"
    except BaseException as error:
        report.update(status="incomplete", failure=type(error).__name__)
        raise
    finally:
        save(path, report)
    print(digest(path), path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("track", choices=TRACKS)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    measure(parser.parse_args())
