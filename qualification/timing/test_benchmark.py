"""Synthetic controls, paired trials and fail-closed hardware admission."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import benchmark
import placement


class TimingTests(unittest.TestCase):
    def test_scoring_never_uses_holdout_labels_to_choose_direction(self):
        count = benchmark.TRAIN + benchmark.TEST
        readings = [[[5] * 5, [3] * 5] for _ in range(count)]
        bits = [1] * benchmark.TRAIN + [0] * benchmark.TEST
        result = benchmark.score(bits, readings)
        self.assertEqual(result["hits"], 0)
        self.assertEqual(result["test_sessions"], benchmark.TEST)
        with self.assertRaises(ValueError):
            benchmark.score(bits[:-1], readings)

    def test_controls_and_underpowered_data(self):
        def row(n, successes):
            return {"test_sessions": n, "interval": benchmark.interval(successes, n)}

        signal = row(256, 243)
        quiet = row(256, 128)
        self.assertEqual(benchmark.decision(signal, quiet, signal), "detectable")
        self.assertTrue(benchmark.decision(signal, quiet, quiet).startswith("within"))
        for data in (
            (quiet, quiet, quiet),
            (signal, signal, quiet),
            (signal, quiet, row(256, 145)),
            (signal, quiet, row(20, 10)),
        ):
            self.assertEqual(benchmark.decision(*data), "inconclusive")

    def test_process_cleanup_and_local_modes(self):
        with tempfile.TemporaryDirectory() as root:
            with (
                tempfile.TemporaryFile(dir=root) as work,
                tempfile.TemporaryFile(dir=root) as public,
            ):
                for mode in benchmark.LOCAL:
                    sample = benchmark.trial(mode, 1, work.fileno(), public.fileno(), 22)
                    self.assertEqual(len(sample), len(benchmark.FEATURES))
                    self.assertTrue(all(x >= 0 for x in sample))
            self.assertFalse(list(Path(root).iterdir()))

    def test_host_or_partition_overlap_is_refused(self):
        a = {"cpus": [0], "nodes": [1], "boot": "abc", "l3": {"0": 15}, "disk": "8:0"}
        b = {"cpus": [3], "nodes": [0], "boot": "abc", "l3": {"0": 240}, "disk": "8:1"}
        placement.compare("partitioned", a, b)
        for key in ("cpus", "nodes", "l3", "disk"):
            with self.assertRaises(ValueError):
                placement.compare("partitioned", a, {**b, key: a[key]})
        first = {"lease": "id", "boot": "a", "host": "source"}
        other = {"lease": "id", "boot": "b", "host": "worker"}
        placement.compare("dedicated", first, other)
        for key, value in (("lease", "stale"), ("boot", "a"), ("host", "source")):
            with self.assertRaises(ValueError):
                placement.compare("dedicated", first, {**other, key: value})

    def test_malformed_resource_ranges(self):
        self.assertEqual(placement.numbers("2,4-6"), [2, 4, 5, 6])
        for value in ("", "a", "-1", "3-1", "1-999999"):
            with self.assertRaises(ValueError):
                placement.numbers(value)

    def test_dedicated_benchmark_must_fit_the_worker_reservation(self):
        lease = {
            "source_host": "1" * 64,
            "verifier_host": "2" * 64,
            "lease": "3" * 64,
            "starts_ms": 1,
            "verify_ms": 100,
            "expires_ms": 1000,
        }
        grant = {
            "schema_version": 1,
            "exclusive_verifier": True,
            "boot_id": "boot",
            "physical_host": lease["verifier_host"],
            "placement": lease,
        }
        record = placement.reservation(grant, "worker", 100, 999, "boot")
        self.assertEqual(record["lease"], lease)
        for start, end in [(99, 999), (100, 1000), (999, 100)]:
            with self.assertRaises(ValueError):
                placement.reservation(grant, "worker", start, end, "boot")
        for change in ({"lease": ""}, {"expires_ms": 86_400_002}, {"starts_ms": 100}):
            with self.assertRaises(ValueError):
                altered = {**grant, "placement": {**lease, **change}}
                placement.reservation(altered, "worker", 100, 999, "boot")

    def test_separate_training_hosts_and_unpaired_clocks(self):
        labels = [1] * (benchmark.TRAIN + benchmark.TEST)
        samples = [[[9] * 5, [3] * 5] for _ in labels]
        with tempfile.TemporaryDirectory() as root:

            def record(name, data):
                path = Path(root) / name
                path.write_text(json.dumps(data))
                return path

            def side(host, role, start):
                return record(
                    host,
                    {
                        "mode": "dedicated",
                        "role": role,
                        "start_ms": start,
                        "placement": {"host": host, "boot": host, "lease": str(start)},
                        "labels": labels,
                        "readings": samples,
                    },
                )

            control = {"labels": labels, "readings": samples}
            args = SimpleNamespace(
                worker=side("a", "worker", 100),
                probe=side("b", "probe", 100),
                controls=record("controls", {"shared": control, "negative": control}),
                train=(side("c", "worker", 200), side("d", "probe", 200)),
            )
            result = benchmark.join(args)
            self.assertTrue(result["separate_training_hosts"])
            self.assertEqual(result["decision"], "inconclusive")
            args.train = (args.worker, args.probe)
            with self.assertRaises(ValueError):
                benchmark.join(args)
            args.train = None
            args.probe = side("e", "probe", 300)
            with self.assertRaises(ValueError):
                benchmark.join(args)
            samples[-1][0][0] = 4 * benchmark.MS
            args.probe = side("e", "probe", 100)
            with self.assertRaisesRegex(ValueError, "missed probe slot"):
                benchmark.join(args)
