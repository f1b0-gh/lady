"""Compare each interrupted branch with the same commands from a new boot."""

import errno
import socket
import time
from contextlib import contextmanager

from firecracker import Firecracker, bindings, peak
from image import digest, require
from workload import PATCHES, millis

CUTS = ("complete", "before", "after", "lost")


@contextmanager
def guest(vm, checkpoint):
    start = time.monotonic()
    with vm.run(checkpoint):
        row = {"prepare_ms": round((vm.started - start) * 1000, 3)}
        with vm.connect() as (reader, send):
            yield row, reader, send
            row["peak_rss_bytes"] = peak(vm.proc.pid)
            row["completed_ms"] = millis(start)
            stop = time.monotonic()
            vm.proc.kill()
    row["remove_ms"] = millis(stop)
    with socket.socket(socket.AF_UNIX) as stale:
        require(
            stale.connect_ex(str(vm.folder / "channel")) == errno.ENOENT,
            "cancelled channel is still reachable",
        )
    row["disk"] = digest(vm.drive)


def attempt(workload, vm, patch, cut, checkpoint=None):
    with guest(vm, checkpoint) as (row, reader, send):
        row.update(workload.verify(reader, send, patch, vm.started, cut))
    if cut != "complete":
        previous = vm.drive
        vm = Firecracker(vm.work, vm.folder.name + "-recovery")
        previous.rename(vm.drive)
        with guest(vm, None) as (retry, reader, send):
            retry.update(
                workload.verify(reader, send, patch, vm.started, recovered=cut != "before")
            )
        require(retry["result"] == row["result"], "recovery divergence")
        row["recovery"] = retry
    vm.drive.unlink()
    return row


def projection(row):
    events = row["events"]
    if "recovery" in row:
        events = events + ["REBOOT"] + row["recovery"]["events"]
    require(events.count("STORED") == 1, "wrong receipt count")
    return row["result"], events


def campaign(work, workload):
    parent = Firecracker(work, "parent")
    with parent.run():
        start = time.monotonic()
        checkpoint = parent.snapshot()
        save_ms = millis(start)
        # Keep a sibling alive across a cancellation. Each owns a fresh
        # channel and disk, while the parent remains paused and unchanged.
        sibling = Firecracker(work, "sibling")
        with guest(sibling, checkpoint) as (survivor, reader, send):
            victim = Firecracker(work, "cancel")
            with guest(victim, checkpoint) as (cancel, other, write):
                cancel.update(workload.verify(other, write, "off-by-one", victim.started, "before"))
            victim.drive.unlink()
            survivor.update(workload.verify(reader, send, "add", sibling.started))
        sibling.drive.unlink()
        require(digest(parent.drive) == checkpoint["disk"], "parent disk changed")
    rows = []
    for patch in PATCHES:
        for cut in CUTS:
            vm = Firecracker(work, f"restore-{patch}-{cut}")
            child = attempt(workload, vm, patch, cut, checkpoint)
            rows.append(child)
    require(bindings(work) == checkpoint, "snapshot changed")
    # Discard transient VM state before independent replay. Only source
    # bytes and the host-selected schedule inform the clean references.
    for name in ("memory", "state", "disk"):
        (work / name).unlink()
    references = []
    for row in rows:
        patch, cut = row["patch"], row["cut"]
        vm = Firecracker(work, f"boot-{patch}-{cut}")
        reference = attempt(workload, vm, patch, cut)
        require(projection(reference) == projection(row), f"divergence: {patch} {cut}")
        references.append(reference)
    require(survivor["result"] == references[0]["result"], "sibling diverged")
    return {
        "checkpoint": checkpoint,
        "save_ms": save_ms,
        "restored": rows,
        "replay": references,
        "cancelled": cancel,
        "survivor": survivor,
    }
