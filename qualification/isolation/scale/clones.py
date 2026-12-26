"""Compare serial work and synchronized groups of clean boots and restores."""

import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import branches
from firecracker import Firecracker, bindings
from image import require
from workload import PATCHES, Workload, millis

WIDTHS = (1, 4, 8, 16, 32)
MIB = 1024**2


def kib(path, key):
    for line in path.read_text().splitlines():
        if line.startswith(key + ":"):
            return int(line.split()[1])
    raise ValueError(f"{path} lacks {key}")


def available_mib():
    available = kib(Path("/proc/meminfo"), "MemAvailable") // 1024
    hierarchy = Path("/proc/self/cgroup").read_text().strip()
    require(hierarchy.startswith("0::/") and ".." not in hierarchy, "need cgroup v2")
    root = Path("/sys/fs/cgroup")
    current = root / hierarchy[4:]
    while current != root:
        limit = (current / "memory.max").read_text().strip()
        if limit != "max":
            used = int((current / "memory.current").read_text())
            available = min(available, (int(limit) - used) // MIB)
        current = current.parent
    return available


def eligible(width, available, space):
    require(width in WIDTHS, "unsupported concurrency")
    # 128 MiB of guest RAM and 32 MiB of host overhead per guest.
    return available >= 1536 + width * 160 and space >= 1024 + width * 8


def memory(guests):
    procs = [Path(f"/proc/{vm.proc.pid}") for vm in guests]
    resident = sum(kib(path / "status", "VmRSS") for path in procs)
    try:
        proportional = sum(kib(path / "smaps_rollup", "Pss") for path in procs)
    except PermissionError:
        proportional = None
    return {"rss_kib": resident, "pss_kib": proportional}


def group(work, width, checkpoint):
    kind = "restore" if checkpoint else "boot"
    guests = [Firecracker(work, f"{kind}-{width}-{i}") for i in range(width)]
    data = {"load": os.getloadavg()}
    start = time.monotonic()

    def sample(stage):
        data[stage + "_ms"] = millis(start)
        data[stage + "_memory"] = memory(guests)

    # Work cannot start until every guest is authorized. Keep all guests
    # alive through the second memory observation, including the first to finish.
    ready = threading.Barrier(width, action=lambda: sample("ready"), timeout=60)
    finish = threading.Barrier(width, action=lambda: sample("finish"), timeout=60)

    def launch(index):
        vm = guests[index]
        patch = tuple(PATCHES)[index % len(PATCHES)]
        try:
            with branches.guest(vm, checkpoint) as (row, reader, send):
                job = Workload(compiler=True).session(reader, send, patch, vm.started)
                next(job)
                ready.wait()
                next(job)
                row.update(next(job))
                finish.wait()
            vm.drive.unlink()
            return row
        except BaseException:
            ready.abort()
            finish.abort()
            raise

    with ThreadPoolExecutor(max_workers=width) as pool:
        jobs = [pool.submit(launch, index) for index in range(width)]
    # A peer may reach a broken barrier before we collect the original error.
    for job in jobs:
        failure = job.exception()
        if failure and not isinstance(failure, threading.BrokenBarrierError):
            raise failure
    data["samples"] = [job.result() for job in jobs]
    data["elapsed_ms"] = millis(start)
    return data


def series(work, trial, width, count):
    parent = Firecracker(work, f"source-{width}")
    start = time.monotonic()
    with parent.run():
        boot_ms = millis(start)
        save = time.monotonic()
        checkpoint = parent.snapshot()
        save_ms = millis(save)
    parent.drive.unlink()
    data = {
        "width": width,
        "checkpoint": checkpoint,
        "checkpoint_bytes": sum((work / p).stat().st_size for p in ("disk", "memory", "state")),
        "parent_ms": boot_ms,
        "save_ms": save_ms,
        "prepare_ms": millis(start),
        "boot": [],
        "restore": [],
    }
    for i in range(count):
        patch = tuple(PATCHES)[i % len(PATCHES)]
        order = ["boot", "restore"] if i % 2 == 0 else ["restore", "boot"]
        for kind in order:
            vm = Firecracker(work, f"serial-{kind}-{width}-{i}")
            row = branches.attempt(
                trial, vm, patch, "complete", checkpoint if kind == "restore" else None
            )
            data[kind].append(row)
        require(data["restore"][-1]["result"] == data["boot"][-1]["result"], "serial divergence")
    for kind in ("boot", "restore"):
        available = available_mib()
        space = shutil.disk_usage(work).free // MIB
        print(kind, "branches", width, "available MiB", available, flush=True)
        if eligible(width, available, space):
            group_data = group(work, width, checkpoint if kind == "restore" else None)
            group_data["status"] = "complete"
        else:
            group_data = {"status": "insufficient resources"}
        group_data.update(available_mib=available, disk_free_mib=space)
        data["parallel_" + kind] = group_data
        require(bindings(work) == checkpoint, "altered checkpoint")
    for part in ("memory", "state", "disk"):
        (work / part).unlink()
    return data


def experiment(work, trial, trials):
    require(trials % len(WIDTHS) == 0, "uneven samples")
    groups = []
    for width in WIDTHS:
        groups.append(series(work, trial, width, trials // len(WIDTHS)))
    print("Checking interrupted runs and independent replay", flush=True)
    return {"groups": groups, "faults": branches.campaign(work, trial)}
