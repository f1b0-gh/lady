"""No backend, guest execution or external inputs required."""

import tempfile
import unittest
from pathlib import Path

import analyze
import evidence
import jailer_probe
from clones import eligible
from workload import export


def observation():
    return {
        "patch": "add",
        "generation": "0" * 32,
        "nonce": "1" * 32,
        "ready_ms": 100,
        "remove_ms": 10,
        "work_ms": 10,
        "peak_rss_bytes": 1024,
        "events": [
            "READY",
            "LOCKED",
            "REFUSED",
            "REFUSED",
            "INPUT",
            "SOURCE",
            "BUILT",
            "STORED",
            "ACK",
        ],
        "probes": ["ipc-ok", "landlock-denied", "truncate-denied", "unreachable"],
        "result": {
            "export": evidence.expected("add", compiler=True),
            "binary": "2" * 64,
            "exit": 42,
            "passed": True,
        },
        "cut": "complete",
    }


class Measurements(unittest.TestCase):
    def test_patch_is_one_change_and_fits_transport(self):
        before = export("add", compiler=True)
        after = export("off-by-one", compiler=True)
        self.assertNotEqual(before, after)
        self.assertEqual(before.replace(b"(key / 32)", b"((key + 1) / 32)"), after)
        self.assertLess(len(after), 6000)

    def test_nearest_rank_and_median(self):
        self.assertEqual(analyze.quantiles(range(1, 31)), {"p50": 15.5, "p95": 29})
        for measurements in ([], [float("inf")], [-1]):
            with self.assertRaises(ValueError):
                analyze.quantiles(measurements)

    def test_break_even_accounts_for_parent(self):
        groups = [{"prepare_ms": 101, "save_ms": 1}]
        fresh = [{"completed_ms": 90, "remove_ms": 10}]
        restored = [{"completed_ms": 40, "remove_ms": 10}]
        self.assertEqual(analyze.break_even(groups, fresh, restored)["serial_jobs"], 3)
        self.assertIsNone(analyze.break_even(groups, fresh, fresh)["serial_jobs"])

    def test_gate_checks_reserve_before_launch(self):
        self.assertTrue(eligible(32, 6656, 1280))
        self.assertFalse(eligible(32, 6655, 1280))
        self.assertFalse(eligible(32, 6656, 1279))
        with self.assertRaises(ValueError):
            eligible(33, 100000, 100000)

    def test_group_savings_and_identity_checks(self):
        boot = dict(observation(), completed_ms=125)
        restore = dict(boot, nonce="3" * 32, generation="4" * 32)
        group = {
            "width": 1,
            "prepare_ms": 150,
            "parallel_boot": {
                "status": "complete",
                "available_mib": 2500,
                "disk_free_mib": 1200,
                "ready_ms": 105,
                "finish_ms": 125,
                "ready_memory": {"rss_kib": 1024, "pss_kib": 1000},
                "finish_memory": {"rss_kib": 1024, "pss_kib": 1000},
                "elapsed_ms": 250,
                "samples": [boot],
            },
        }
        group["parallel_restore"] = dict(group["parallel_boot"], samples=[restore], elapsed_ms=150)
        result = analyze.parallel(group, analyze.Oracle("firecracker"))
        self.assertEqual(result["saving_with_setup_ms"], -50)
        self.assertEqual(result["batches_to_break_even"], 2)
        self.assertEqual(result["boot"]["checks_per_s"], 4)
        group["parallel_restore"]["elapsed_ms"] = 250
        result = analyze.parallel(group, analyze.Oracle("firecracker"))
        self.assertIsNone(result["batches_to_break_even"])
        group["parallel_restore"]["samples"] = [boot]
        with self.assertRaises(ValueError):
            analyze.parallel(group, analyze.Oracle("firecracker"))

    def test_missing_control_or_connect_success_is_unqualified(self):
        for probes in ([], ["ipc-ok", "landlock-denied", "truncate-denied", "connected"]):
            with self.assertRaises(ValueError):
                analyze.Oracle("docker").visit({**observation(), "probes": probes}, "add")

    def test_refused_group_must_match_its_admission_readings(self):
        refusal = {"status": "insufficient resources", "available_mib": 5500, "disk_free_mib": 2048}
        group = {"width": 32, "parallel_boot": refusal, "parallel_restore": refusal}
        result = analyze.parallel(group, analyze.Oracle("firecracker"))
        self.assertEqual(result, {"boot": None, "restore": None})
        refusal["available_mib"] = 8192
        with self.assertRaises(ValueError):
            analyze.parallel(group, analyze.Oracle("firecracker"))

    def test_mutated_evidence_and_impossible_timing_are_refused(self):
        row = observation()
        row["events"].remove("REFUSED")
        with self.assertRaises(ValueError):
            analyze.Oracle("docker").visit(row, "add")
        with self.assertRaises(ValueError):
            analyze.distribution([dict(observation(), completed_ms=5)])

    def test_first_build_cannot_claim_cached_receipt(self):
        row = observation()
        row["events"][-3:] = ["HIT", "ACK"]
        with self.assertRaises(ValueError):
            analyze.Oracle("microvm").visit(row, "add")
        analyze.Oracle("microvm").visit(row, "add", replay=True)

    def test_no_reused_nonce_or_divergent_binary(self):
        oracle = analyze.Oracle("docker")
        oracle.visit(observation(), "add")
        row = observation()
        with self.assertRaises(ValueError):
            oracle.visit(row, "add")
        row.update(nonce="3" * 32, generation="4" * 32)
        row["result"]["binary"] = "5" * 64
        with self.assertRaises(ValueError):
            oracle.visit(row, "add")

    def test_jailer_requires_pinned_release(self):
        with tempfile.TemporaryDirectory(prefix="lady-vm-test-") as name:
            print("Scratch", name)
            root = Path(name)
            archive = root / "fake"
            archive.write_bytes(b"fixture")
            with self.assertRaises(ValueError):
                jailer_probe.install(archive, root)
            self.assertFalse((root / "jailer").exists())
