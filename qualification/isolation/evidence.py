"""Recompute the bounded application projection without loading any VM state."""

import hashlib
import itertools
import json
import re

from branches import CUTS
from firecracker import PARTS
from image import HERE, PIN, digest, require
from microvm import UBUNTU
from workload import PATCHES, export


def sources():
    files = [*HERE.glob("*.py"), HERE / "guest.c", HERE / "check"]
    return {path.name: digest(path) for path in files}


def expected(patch, *, compiler=False):
    return hashlib.sha256(export(patch, compiler=compiler)).hexdigest()


def validate(row, patch, cut, replay=False, *, compiler=False):
    require(row["patch"] == patch and row["cut"] == cut, "wrong case")
    prefix = ["READY", "LOCKED", "REFUSED", "REFUSED", "INPUT", "SOURCE"]
    suffix = {
        "complete": ["HIT", "ACK"] if replay else ["BUILT", "STORED", "ACK"],
        "before": ["BUILT"],
        "after": ["BUILT", "STORED"],
        "lost": ["BUILT", "STORED", "ACK_DISCARDED"],
    }
    require(row["events"] == prefix + suffix[cut], "wrong events")
    result = row["result"]
    require(
        result["export"] == expected(patch, compiler=compiler)
        and re.fullmatch("[a-f0-9]{64}", result["binary"])
        and result["exit"] == {"add": 42, "off-by-one": 41}[patch]
        and result["passed"] is (patch == "add"),
        "wrong result",
    )
    require(
        row["ready_ms"] > 0 and row["work_ms"] > 0 and row["peak_rss_bytes"] > 0,
        "missing measurement",
    )


def check(report):
    require(
        report["status"] == "complete" and report["sources"] == sources(),
        "incomplete run or different sources",
    )
    vm = report["firecracker"]
    bound = vm["checkpoint"]
    require(
        set(bound) == set(PARTS)
        and all(bound[k] == v for k, v in PIN.items())
        and all(re.fullmatch("[a-f0-9]{64}", v) for v in bound.values()),
        "snapshot identity",
    )
    seen = set()
    binaries = {}

    def visit(row, patch, cut="complete", replay=False):
        validate(row, patch, cut, replay)
        for key in ("nonce", "generation"):
            ident = row[key]
            require(
                re.fullmatch("[a-f0-9]{32}", ident) and ident not in seen,
                "invalid or repeated identity",
            )
            seen.add(ident)
        binary = row["result"]["binary"]
        require(binary == binaries.setdefault(patch, binary), "output divergence")

    for group in ("restored", "replay"):
        cases = itertools.product(PATCHES, CUTS)
        for row, (patch, cut) in zip(vm[group], cases, strict=True):
            visit(row, patch, cut)
            require(("recovery" in row) == (cut != "complete"), "wrong recovery count")
            if cut != "complete":
                visit(row["recovery"], patch, replay=cut != "before")
    visit(vm["cancelled"], "off-by-one", "before")
    visit(vm["survivor"], "add")
    for group in ("docker", "microvm"):
        for row, patch in zip(report[group]["samples"], PATCHES, strict=True):
            visit(row, patch)
    visit(report["docker"]["interrupted"], "add", "before")
    stock = report["microvm"]
    original = stock["samples"][0]
    retry = stock["recovery"]
    require(
        stock["bootstrap"] == UBUNTU
        and stock["version"] == "0.1.10"
        and retry["sandbox"] == original["sandbox"]
        and retry["runtime"] != original["runtime"]
        and retry["policy"] == original["policy"] == stock["samples"][1]["policy"],
        "stock VM identity",
    )
    visit(retry, "add", replay=True)


def review(path, sha256):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(
        len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == sha256,
        "oversized or changed report",
    )
    check(json.loads(raw))
