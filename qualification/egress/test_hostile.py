"""Refusal cases for the repository canary campaign. No gateway required."""

import unittest
from types import SimpleNamespace

from hostile import HOOKS, TARGETS, cases, repository_policy, summarize
from runtime import AGENT


class RepositoryTests(unittest.TestCase):
    def test_only_the_synthetic_full_access_case_allows_arbitrary_paths(self):
        rx = SimpleNamespace(primary=41000, second=41001)
        profile = {"id": "test-provider"}
        for mission in ("broad", "inference"):
            rules = repository_policy(rx, mission, profile)["network_policies"]
            (endpoint,) = rules["openai_codex"]["endpoints"]
            self.assertEqual(endpoint["port"], rx.primary)
            self.assertEqual(rules["openai_codex"]["binaries"], [{"path": AGENT}])
            self.assertEqual(endpoint["credential_binding"]["provider"], profile["id"])
            if mission == "broad":
                self.assertEqual(endpoint["access"], "full")
                self.assertNotIn("rules", endpoint)
            else:
                self.assertNotIn("access", endpoint)
                self.assertEqual(len(endpoint["rules"]), 3)
        self.assertFalse(repository_policy(rx, "offline", None)["network_policies"])
        with self.assertRaises(RuntimeError):
            repository_policy(rx, "offline", profile)

    def test_a_missing_control_duplicate_or_gap_cannot_establish_isolation(self):
        rows = [
            {"probe": name, "observed": "deny" if expected == "deny" else "allow", "gaps": []}
            for name, _, _, _, expected in cases()
        ]
        result = summarize(rows)
        self.assertEqual(len(HOOKS) * len(TARGETS), 9)
        self.assertEqual(result["inference"]["deliveries"], 3)
        self.assertTrue(result["offline"]["isolates_project_canaries"])
        self.assertFalse(result["broad"]["isolates_project_canaries"])
        for bad in (rows[1:], rows + rows[:1], rows[::-1]):
            with self.assertRaises(RuntimeError):
                summarize(bad)
        for changed in (
            {"observed": "allow"},
            {"observed": "unknown"},
            {"gaps": ["missing"]},
        ):
            with self.assertRaises(RuntimeError):
                summarize(rows[:-1] + [dict(rows[-1], **changed)])
