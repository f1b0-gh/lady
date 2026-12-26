"""Offline recovery invariants. Does not launch a VMM."""

import unittest
from copy import deepcopy

from evidence import expected
from nested import validate


def pair():
    phases = []
    for retry in (False, True):
        events = ["READY", "LOCKED", "REFUSED", "REFUSED", "INPUT", "SOURCE"]
        events += ["HIT", "ACK"] if retry else ["BUILT", "STORED"]
        phases.append(
            {
                "threads": 3,
                "cleanup": True,
                "peak_before_build": 200,
                "peak_bytes": 300,
                "workload": {
                    "generation": ("a" if retry else "b") * 32,
                    "nonce": ("c" if retry else "d") * 32,
                    "events": events,
                    "patch": "add",
                    "cut": "complete" if retry else "after",
                    "ready_ms": 1,
                    "work_ms": 1,
                    "peak_rss_bytes": 100,
                    "probes": ["ipc-ok", "landlock-denied", "truncate-denied", "unreachable"],
                    "result": {
                        "export": expected("add", compiler=True),
                        "binary": "e" * 64,
                        "exit": 42,
                        "passed": True,
                    },
                },
            }
        )
    return phases


class RecoveryTests(unittest.TestCase):
    def test_unjailed_and_jailed_binary_digests_must_agree_for_each_patch(self):
        from compare import compare_results

        runs = {"add": pair(), "off-by-one": pair()}
        for index, phase in enumerate(runs["off-by-one"]):
            phase["workload"]["patch"] = "off-by-one"
            phase["workload"]["result"].update(
                export=expected("off-by-one", compiler=True), binary="f" * 64, exit=41, passed=False
            )
            phase["workload"]["nonce"] = str(index + 1) * 32
            phase["workload"]["generation"] = str(index + 3) * 32
        binaries = {"add": "e" * 64, "off-by-one": "f" * 64}
        compare_results(runs, binaries)
        for replacement in ({}, {"add": runs["add"]}):
            with self.assertRaises(ValueError):
                compare_results(replacement, binaries)
        with self.assertRaises(ValueError):
            compare_results(runs, {**binaries, "add": "0" * 64})
        runs["off-by-one"][0]["workload"]["nonce"] = runs["add"][0]["workload"]["nonce"]
        with self.assertRaises(ValueError):
            compare_results(runs, binaries)

    def test_only_a_distinct_session_can_recover_the_exact_receipt(self):
        phases = pair()
        validate(phases, "add")
        for field in ("generation", "nonce"):
            changed = deepcopy(phases)
            changed[1]["workload"][field] = phases[0]["workload"][field]
            with self.assertRaises(ValueError):
                validate(changed, "add")
        for field, value in (("cleanup", False), ("threads", 1), ("peak_bytes", 268435457)):
            changed = deepcopy(phases)
            changed[0][field] = value
            with self.assertRaises(ValueError):
                validate(changed, "add")
        for mutation in ("duplicate", "changed", "truncated", "probe"):
            changed = deepcopy(phases)
            if mutation == "duplicate":
                changed[1]["workload"]["events"][-2] = "BUILT"
            if mutation == "changed":
                changed[1]["workload"]["result"]["binary"] = "0" * 64
            if mutation == "truncated":
                changed[0]["workload"]["events"].pop()
            if mutation == "probe":
                for phase in changed:
                    phase["workload"]["probes"][-1] = "connected"
            with self.assertRaises(ValueError):
                validate(changed, "add")
