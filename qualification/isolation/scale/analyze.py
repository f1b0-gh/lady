"""Review three pinned local reports without executing their contents."""

import argparse
import hashlib
import itertools
import json
import math
import re
from collections import Counter
from pathlib import Path
from statistics import median

import evidence
from branches import CUTS
from clones import WIDTHS, eligible
from firecracker import PARTS
from image import PIN, require
from measure import BATCHES, TRACKS, TRIALS, sources
from microvm import UBUNTU
from workload import PATCHES


def load(root, track, sha256):
    with (root / track / "report.json").open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(
        len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == sha256,
        "changed or oversized report",
    )
    report = json.loads(raw)
    require(
        report["track"] == track
        and report["status"] == "complete"
        and report["sources"] == sources(track),
        "incomplete run or changed fixture",
    )
    require(len(report["batches"]) == (BATCHES if track == "microvm" else 1), "missing batch")
    return report


def quantiles(values):
    ordered = sorted(values)
    require(ordered and all(math.isfinite(x) and x >= 0 for x in ordered), "invalid observation")
    return {
        "p50": round(median(ordered), 3),
        "p95": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 3),
    }


def cycle(row):
    return row["completed_ms"] + row["remove_ms"]


def distribution(rows):
    for row in rows:
        require(
            row["completed_ms"] + 0.01
            >= row["ready_ms"] + row["work_ms"] + row.get("prepare_ms", 0)
            and row["remove_ms"] >= 0,
            "inconsistent phase timing",
        )
    return {
        "n": len(rows),
        "ready_ms": quantiles(r["ready_ms"] + r.get("prepare_ms", 0) for r in rows),
        "work_ms": quantiles(r["work_ms"] for r in rows),
        "remove_ms": quantiles(r["remove_ms"] for r in rows),
        "cycle_ms": quantiles(cycle(r) for r in rows),
        "peak_rss_mib": quantiles(r["peak_rss_bytes"] / 2**20 for r in rows),
    }


def describe(rows):
    require(len(rows) == TRIALS, "wrong sample count")
    return {
        **distribution(rows),
        "checks_per_s": round(1000 * len(rows) / sum(cycle(r) for r in rows), 3),
        "builds_per_s": round(1000 * len(rows) / sum(r["work_ms"] for r in rows), 3),
    }


def break_even(groups, fresh, restored):
    cost = median(g["prepare_ms"] for g in groups)
    saving = median(cycle(a) - cycle(b) for a, b in zip(fresh, restored, strict=True))
    return {
        "setup_ms": quantiles(g["prepare_ms"] for g in groups),
        "save_ms": quantiles(g["save_ms"] for g in groups),
        "median_paired_saving_ms": round(saving, 3),
        "serial_jobs": math.ceil(cost / saving) if saving > 0 else None,
    }


class Oracle:
    def __init__(self, backend):
        self.backend = backend
        self.seen = set()
        self.binaries = {}
        self.direct_ip = {}
        self.decisions = Counter()

    def visit(self, row, patch, cut="complete", replay=False):
        evidence.validate(row, patch, cut, replay, compiler=True)
        for key in ("nonce", "generation"):
            ident = row[key]
            require(
                re.fullmatch("[a-f0-9]{32}", ident) and ident not in self.seen,
                "invalid or repeated identity",
            )
            self.seen.add(ident)
        binary = row["result"]["binary"]
        require(binary == self.binaries.setdefault(patch, binary), "output divergence")
        observations = row["probes"]
        require(
            len(observations) == 4
            and observations[:3] == ["ipc-ok", "landlock-denied", "truncate-denied"]
            and observations[-1] in ("denied", "unreachable"),
            "missing control",
        )
        self.direct_ip.setdefault(self.backend, Counter())[observations[-1]] += 1
        self.decisions[patch] += 1

    def series(self, rows, expected):
        for row, patch in zip(rows, itertools.cycle(PATCHES)):
            self.visit(row, patch)
        require(len(rows) == expected, "wrong trial count")

    def faults(self, faults):
        for label in ("restored", "replay"):
            cases = itertools.product(PATCHES, CUTS)
            for row, (patch, cut) in zip(faults[label], cases, strict=True):
                self.visit(row, patch, cut)
                require(("recovery" in row) == (cut != "complete"), "wrong recovery count")
                if cut != "complete":
                    self.visit(row["recovery"], patch, replay=cut != "before")
        self.visit(faults["cancelled"], "off-by-one", "before")
        self.visit(faults["survivor"], "add")


def parallel(group, oracle):
    width = group["width"]
    rows = {}
    for kind in ("boot", "restore"):
        run = group["parallel_" + kind]
        allowed = eligible(width, run["available_mib"], run["disk_free_mib"])
        if not allowed:
            require(run["status"] == "insufficient resources", "resource refusal omitted")
            rows[kind] = None
            continue
        require(run["status"] == "complete", "incomplete group")
        oracle.series(run["samples"], width)
        require(
            0 < run["ready_ms"] < run["finish_ms"] <= run["elapsed_ms"]
            and max(map(cycle, run["samples"])) <= run["elapsed_ms"] + 0.01,
            "invalid group time",
        )
        for memory in (run["ready_memory"], run["finish_memory"]):
            require(
                memory["rss_kib"] > 0 and (memory["pss_kib"] is None or memory["pss_kib"] > 0),
                "missing group memory",
            )
        rows[kind] = {
            "ready_ms": run["ready_ms"],
            "elapsed_ms": run["elapsed_ms"],
            "checks_per_s": round(width * 1000 / run["elapsed_ms"], 3),
            "ready_memory": run["ready_memory"],
            "finish_memory": run["finish_memory"],
            "branches": distribution(run["samples"]),
        }
    if rows["boot"] and rows["restore"]:
        cost = group["prepare_ms"]
        saving = rows["boot"]["elapsed_ms"] - rows["restore"]["elapsed_ms"]
        rows["restored_with_setup_ms"] = round(cost + rows["restore"]["elapsed_ms"], 3)
        rows["saving_with_setup_ms"] = round(saving - cost, 3)
        rows["batches_to_break_even"] = math.ceil(cost / saving) if saving > 0 else None
    return rows


def recovery(stock, faults):
    retries = [
        row["recovery"]
        for kind in ("restored", "replay")
        for row in faults[kind]
        if "recovery" in row
    ]
    return {
        "stock_gateway_restart_ms": quantiles(b["recovery"]["gateway_ms"] for b in stock),
        "stock_ready_ms": quantiles(b["recovery"]["ready_ms"] for b in stock),
        "stock_hits": sum("HIT" in b["recovery"]["events"] for b in stock),
        "firecracker_recovery_cycle_ms": quantiles(cycle(r) for r in retries),
        "firecracker_rebuilt": sum("BUILT" in r["events"] for r in retries),
        "firecracker_hits": sum("HIT" in r["events"] for r in retries),
    }


def analyze(reports):
    for field in (
        "kernel",
        "cpu",
        "toolchain",
        "guest",
        "compiler",
        "image",
        "vcpus",
        "memory_mib",
    ):
        require(len({r[field] for r in reports.values()}) == 1, "mismatched " + field)
    (docker,) = reports["docker"]["batches"]
    stock = reports["microvm"]["batches"]
    (fc,) = reports["firecracker"]["batches"]
    oracle = Oracle("docker")
    oracle.series(docker["samples"], TRIALS)
    oracle.visit(docker["interrupted"], "add", "before")
    oracle.backend = "microvm"
    for field in ("cli", "driver", "gateway"):
        require(len({b[field] for b in stock}) == 1, "changed stock " + field)
    identities = [r for b in stock for r in b["samples"]]
    require(len({r["sandbox"] for r in identities}) == TRIALS, "reused stock sandbox")
    identities.extend(b["recovery"] for b in stock)
    require(len({r["runtime"] for r in identities}) == len(identities), "reused stock runtime")
    require(len({r["policy"] for r in identities}) == 1, "changed stock policy")
    for batch in stock:
        oracle.series(batch["samples"], TRIALS // BATCHES)
        first = batch["samples"][0]
        retry = batch["recovery"]
        require(
            batch["bootstrap"] == UBUNTU
            and batch["version"] == "0.1.10"
            and first["sandbox"] == retry["sandbox"],
            "bad restart",
        )
        oracle.visit(retry, "add", replay=True)
    groups = fc["groups"]
    oracle.backend = "firecracker"
    oracle.faults(fc["faults"])
    for item in [*groups, fc["faults"]]:
        bound = item["checkpoint"]
        require(
            set(bound) == set(PARTS)
            and all(bound[k] == v for k, v in PIN.items())
            and all(re.fullmatch("[0-9a-f]{64}", v) for v in bound.values())
            and bound["root.ext4"] == groups[0]["checkpoint"]["root.ext4"],
            "changed snapshot inputs",
        )
    branches = {}
    for group, width in zip(groups, WIDTHS, strict=True):
        require(group["width"] == width, "wrong branch count")
        for kind in ("boot", "restore"):
            oracle.series(group[kind], TRIALS // len(WIDTHS))
        branches[width] = parallel(group, oracle)
    fresh = [r for g in groups for r in g["boot"]]
    restored = [r for g in groups for r in g["restore"]]
    return {
        "docker": describe(docker["samples"]),
        "docker_cgroup_peak_mib": quantiles(
            r["cgroup_peak_bytes"] / 2**20 for r in docker["samples"]
        ),
        "microvm": describe([r for b in stock for r in b["samples"]]),
        "stock_cold_ready_ms": quantiles(b["samples"][0]["ready_ms"] for b in stock),
        "stock_cached_ready_ms": quantiles(r["ready_ms"] for b in stock for r in b["samples"][1:]),
        "boot": describe(fresh),
        "restore": describe(restored),
        "restore_after_prepare_ms": quantiles(r["ready_ms"] for r in restored),
        "checkpoint": break_even(groups, fresh, restored),
        "checkpoint_mib": quantiles(g["checkpoint_bytes"] / 2**20 for g in groups),
        "recovery": recovery(stock, fc["faults"]),
        "parallel": branches,
        "binary_digests": oracle.binaries,
        "decisions": oracle.decisions,
        "direct_ip": oracle.direct_ip,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    for name in TRACKS:
        parser.add_argument("--" + name, required=True, metavar="SHA256")
    args = parser.parse_args()
    reports = {k: load(args.directory, k, getattr(args, k)) for k in TRACKS}
    print(json.dumps(analyze(reports), indent=2))
