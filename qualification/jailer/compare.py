"""Recheck four retained reports without loading a snapshot or launching a VM."""

import argparse
import hashlib
import json
import re
from pathlib import Path

import nested
from image import HERE, PIN, digest, require
from workload import PATCHES


def compare_results(runs, binaries):
    require(set(runs) == set(binaries) == set(PATCHES), "wrong candidate set")
    identities = set()
    for patch, phases in runs.items():
        nested.validate(phases, patch)
        for phase in phases:
            row = phase["workload"]
            require(row["result"]["binary"] == binaries[patch], "jailed result differs")
            for key in ("nonce", "generation"):
                value = row[key]
                require(
                    re.fullmatch("[a-f0-9]{32}", value) and value not in identities,
                    "missing or repeated identity",
                )
                identities.add(value)


def main():
    # The scale suite is only needed for a full offline comparison.
    import analyze

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("jailed", type=Path)
    parser.add_argument("--sha256", required=True)
    for track in analyze.TRACKS:
        parser.add_argument("--" + track, required=True)
    args = parser.parse_args()
    with args.jailed.open("rb") as stream:
        raw = stream.read(65537)
    require(
        len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == args.sha256,
        "changed or oversized jailer report",
    )
    report = json.loads(raw)
    require(
        report["schema_version"] == 1
        and report["workflow_sha256"] == digest(Path(nested.__file__))
        and report["init_sha256"] == digest(nested.SCRIPT)
        and report["guest_sha256"] == digest(HERE / "guest.c")
        and report["config"] == nested.config()
        and report["limits"]
        == {
            "cpu_max": "50000 100000",
            "memory_max": 268435456,
            "pids_max": 24,
            "file_size": 8388608,
        }
        and report["inner"] == PIN
        and report["package_sha256"] == nested.PACKAGE
        and report["module_sha256"] == nested.MODULES
        and report["jailer_sha256"] == nested.JAILER,
        "unexpected jailer inputs",
    )
    inputs = (
        "image.py",
        "workload.py",
        "evidence.py",
        "firecracker.py",
        "check",
        "scale/aggregate.c",
        "scale/compile",
        "scale/probe.c",
        "scale/jailer_probe.py",
    )
    require(report["dependencies"] == {p: digest(HERE / p) for p in inputs}, "changed fixture")
    others = {
        name: analyze.load(args.directory, name, getattr(args, name)) for name in analyze.TRACKS
    }
    summary = analyze.analyze(others)
    compare_results(report["runs"], summary["binary_digests"])
    print(
        json.dumps(
            {
                "binary_digests": summary["binary_digests"],
                "direct_ip": summary["direct_ip"],
                "jailed_recoveries": len(report["runs"]),
                "jailed_direct_ip": "unreachable",
                "grants_permissions": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
