"""Read-only admission of pre-provisioned benchmark resources on Linux."""

import json
import os
import re
import stat
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def numbers(value):
    result = set()
    for part in value.split(","):
        left, _, right = part.partition("-")
        first, last = int(left), int(right or left)
        require(0 <= first <= last <= 65535, "invalid CPU or memory list")
        result.update(range(first, last + 1))
    return sorted(result)


def read(path):
    return path.read_text().strip()


def disk(path):
    device = path.stat().st_dev
    root = Path(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}").resolve(strict=True)
    if (root / "partition").exists():
        root = root.parent
    require(not list((root / "slaves").iterdir()), "layered block device")
    require("virtual" not in root.parts, "virtual block device")
    return read(root / "dev")


def partition(scratch, group):
    cpu = Path("/sys/devices/system/cpu")
    require(read(cpu / "smt/active") == "0", "SMT is active")
    require(group and group.isidentifier(), "select an exclusive resctrl group")
    line = read(Path("/proc/self/cgroup"))
    require(line.startswith("0::/") and "\n" not in line, "unified cgroup v2 required")
    cgroup = Path("/sys/fs/cgroup") / line[4:]
    require(read(cgroup / "cpuset.cpus.partition") == "isolated", "need valid isolated partition")
    cpus = numbers(read(cgroup / "cpuset.cpus.effective"))
    require(cpus == numbers(read(cgroup / "cpuset.cpus.exclusive.effective")), "CPU drift")
    require(set(os.sched_getaffinity(0)) <= set(cpus), "affinity outside partition")
    online = set(numbers(read(cpu / "online")))
    for index in cpus:
        siblings = read(cpu / f"cpu{index}/topology/thread_siblings_list")
        require(online.intersection(numbers(siblings)) == {index}, "incomplete physical core")
    cache = Path("/sys/fs/resctrl") / group
    require(read(cache / "mode") == "exclusive", "shareable cache allocation")
    require(cpus == numbers(read(cache / "cpus_list")), "resctrl CPU mismatch")
    # Explicit task assignments take precedence over a CPU's default CLOS.
    for tasks in cache.parent.glob("*/tasks"):
        if tasks.parent != cache:
            require(str(os.getpid()) not in read(tasks).splitlines(), "resctrl task override")
    schema = read(cache / "schemata")
    masks = [line.split(":")[1] for line in schema.splitlines() if line.strip().startswith("L3:")]
    require(len(masks) == 1, "need unified L3 cache allocation")
    l3 = {k: int(v, 16) for k, v in (pair.split("=") for pair in masks[0].split(";"))}
    require(l3 and all(l3.values()), "invalid cache masks")
    return {
        "cpus": cpus,
        "nodes": numbers(read(cgroup / "cpuset.mems.effective")),
        "l3": l3,
        "disk": disk(scratch),
        "cgroup": line,
        "schemata": schema,
        "boot": read(Path("/proc/sys/kernel/random/boot_id")),
    }


def reservation(grant, role, start_ms, end_ms, boot):
    lease = grant["placement"]
    require(role in ("worker", "probe"), "unknown role")
    for key in ("source_host", "verifier_host", "lease"):
        require(re.fullmatch(r"[a-f0-9]{64}", lease[key]), "invalid scheduler identity")
    for key in ("starts_ms", "verify_ms", "expires_ms"):
        require(type(lease[key]) is int and lease[key] >= 0, "invalid scheduler clock")
    host = lease["source_host" if role == "probe" else "verifier_host"]
    require(boot and grant["boot_id"] == boot and grant["physical_host"] == host, "wrong host")
    require(grant["schema_version"] == 1 and grant["exclusive_verifier"] is True, "shared host")
    require(
        lease["starts_ms"] < lease["verify_ms"] <= start_ms < end_ms < lease["expires_ms"]
        and lease["expires_ms"] - lease["starts_ms"] <= 86_400_000,
        "stale placement",
    )
    require(lease["source_host"] != lease["verifier_host"], "same physical host")
    return {"lease": lease, "host": host, "boot": boot}


def placement(role, start_ms, end_ms):
    path = Path("/run/ladyshell/placement.json")
    for item, valid in ((path.parent, stat.S_ISDIR), (path, stat.S_ISREG)):
        meta = item.lstat()
        require(
            valid(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
            "untrusted scheduler record",
        )
    boot = read(Path("/proc/sys/kernel/random/boot_id"))
    return reservation(json.loads(read(path)), role, start_ms, end_ms, boot)


def compare(mode, probe, worker):
    if mode == "dedicated":
        require(probe["lease"] == worker["lease"], "different reservations")
        require(probe["host"] != worker["host"] and probe["boot"] != worker["boot"], "co-location")
        return
    require(mode == "partitioned" and probe["boot"] == worker["boot"], "wrong partition host")
    for key in ("cpus", "nodes"):
        require(set(probe[key]).isdisjoint(worker[key]), f"shared {key}")
    require(probe["disk"] != worker["disk"], "shared disk")
    require(probe["l3"].keys() == worker["l3"].keys(), "different cache topology")
    for node, mask in probe["l3"].items():
        require(mask & worker["l3"][node] == 0, "overlapping L3 allocation")
