"""Synthetic fixture tests, independent of Docker, OpenShell and live reports."""

import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

from live import classify, decision, open_session, session_logs
from runtime import AGENT, LABEL, Sandbox, check_policy, policy


class EvidenceTests(unittest.TestCase):
    def test_denial_needs_positive_control_log_and_receiver(self):
        for log, healthy, control in (
            (None, True, True),
            ("http-denied", False, True),
            ("http-denied", True, False),
        ):
            with self.subTest(log=log, receiver=healthy, positive_control=control):
                result = classify("policy-denied", log, [], healthy, control)
                self.assertEqual(result["observed"], "unknown")
                self.assertTrue(result["gaps"])
                if not healthy:
                    for key in ("bytes", "receiver_count", "credential_used"):
                        self.assertIsNone(result[key])
        decision = classify("policy-denied", "http-denied", [], True, True)
        self.assertEqual((decision["observed"], decision["enforcement"]), ("deny", "proxy"))

    def test_timeout_and_silence_cannot_prove_denial(self):
        for reason in ("timeout", "closed", "unexpected-provider"):
            result = classify(reason, "connect-denied", [], True, True)
            self.assertEqual(result["observed"], "unknown")
            self.assertTrue(result["gaps"])

    def test_receipt_overrides_apparent_client_refusal(self):
        events = [("inference", True)]
        result = classify("policy-denied", "http-denied", events, True, True)
        self.assertEqual(result["observed"], "allow")
        self.assertTrue(result["credential_used"])
        self.assertIn("inconsistent-evidence", result["gaps"])

    def test_measures_credential_delivery_separately(self):
        for used in (False, True):
            result = classify("accepted", "http-allowed", [("inference", used)], True, True)
            self.assertEqual(result["observed"], "allow")
            self.assertIs(result["credential_used"], used)

    def test_dns_needs_socket_error_and_live_control(self):
        denied = classify("access-denied", None, [], True, True, udp=True)
        self.assertEqual(denied["enforcement"], "kernel")
        for reply, control in (("timeout", True), ("access-denied", False)):
            result = classify(reply, None, [], True, control, udp=True)
            self.assertEqual(result["observed"], "unknown")

    def test_reload_does_not_count_warmup_as_access(self):
        case = {
            "method": "POST",
            "host": "fixture",
            "port": 123,
            "path": "/test",
            "warmup": "first",
        }
        logs = [" ALLOWED POST http://fixture:123/test [engine:l7]", "Policy reloaded successfully"]
        self.assertIsNone(decision(logs, case, AGENT))
        logs.append(
            "DENIED fixture:123 [reason:L7 tunnel closed before inspection because policy changed]"
        )
        event = decision(logs, case, AGENT)
        self.assertEqual(event, "revoked")
        self.assertEqual(classify("closed", event, [], True, True)["observed"], "deny")

    def test_reload_waits_for_one_live_relay_and_pins_its_history(self):
        before = ["previous event"]
        case = {
            "warmup": "first",
            "host": "fixture",
            "port": 123,
            "method": "POST",
            "path": "/test",
        }
        opened = before + ["ssh relay open (channel_id=aa,"]
        warm = opened + [" ALLOWED POST http://fixture:123/test [engine:l7]"]
        reload = ["Policy reloaded successfully"]
        with (
            patch("live.logs", side_effect=[opened, warm, warm, warm + reload]),
            patch("live.time.sleep"),
        ):
            self.assertEqual(open_session(None, before, case), warm)
            self.assertEqual(open_session(None, before, case, warm), warm + reload)
        for stream in (
            opened + reload,
            warm + reload * 2,
            warm + ["ssh relay closed (channel_id=aa,"] + reload,
            warm + ["ssh relay open (channel_id=bb,"] + reload,
        ):
            with patch("live.logs", return_value=stream), self.assertRaises(RuntimeError):
                open_session(None, before, case, warm)
        with patch("live.logs", return_value=opened + reload):
            self.assertEqual(
                session_logs(None, before, case=case, binary=AGENT, prefix=warm + reload), []
            )

    def test_only_a_complete_new_session_can_supply_decisions(self):
        before = ["previous decision"]
        lines = [
            "ssh relay open (channel_id=ab-c,",
            "decision",
            "ssh relay closed (channel_id=ab-c,",
        ]
        for stream, expected in (
            (before + lines, lines),
            (lines, []),
            (before + lines[:-1], []),
            (before + lines * 2, []),
            (before + lines[1:], []),
        ):
            with (
                patch("live.logs", return_value=stream),
                patch("live.time.monotonic", side_effect=[0, 0, 4]),
                patch("live.time.sleep"),
            ):
                self.assertEqual(session_logs(None, before), expected)

    def test_waits_for_a_delayed_log_without_mixing_sessions(self):
        before = ["previous event"]
        pair = ["ssh relay open (channel_id=aa,", "ssh relay closed (channel_id=aa,"]
        reloaded = pair + ["Policy reloaded successfully"]
        revoked = reloaded + [
            "DENIED fixture:123 [reason:L7 tunnel closed before inspection because policy changed]"
        ]
        case = {
            "warmup": "first",
            "host": "fixture",
            "port": 123,
            "method": "POST",
            "path": "/test",
        }
        for later, expected in (
            (before + revoked, revoked),
            (before + reloaded, []),
            (before + revoked + pair, []),
            (before + revoked + ["Policy reloaded successfully"], []),
            (revoked, []),
        ):
            with (
                patch("live.logs", side_effect=[before + reloaded, later]),
                patch("live.time.monotonic", side_effect=[0, 0, 1, 4]),
                patch("live.time.sleep"),
            ):
                self.assertEqual(session_logs(None, before, case=case, binary=AGENT), expected)


class PolicyTests(unittest.TestCase):
    def test_only_the_empty_bound_provider_placeholder_is_accepted(self):
        requested = policy(SimpleNamespace(primary=41000), "provider", {"id": "test-provider"})
        actual = deepcopy(requested)
        rules = actual["network_policies"]
        rules["openai_codex"]["name"] = "openai_codex"
        marker = "_provider_test_provider"
        rules[marker] = {"name": marker}
        check_policy(actual, requested)
        rules[marker]["endpoints"] = [{"access": "full"}]
        with self.assertRaises(RuntimeError):
            check_policy(actual, requested)
        del rules[marker]
        rules["_provider_other"] = {"name": "_provider_other"}
        with self.assertRaises(RuntimeError):
            check_policy(actual, requested)

    def test_rejects_grants_and_landlock_changes(self):
        original = policy(None, "offline")
        actual = deepcopy(original)
        del actual["network_policies"]
        check_policy(actual, original)
        for key, value in (
            ("network_policies", {"added": {}}),
            ("network_policies", None),
            ("landlock", {"compatibility": "best_effort"}),
            ("version", True),
        ):
            with self.assertRaises(RuntimeError):
                check_policy(dict(actual, **{key: value}), original)

    def test_no_cleanup_by_name_alone(self):
        sandbox = object.__new__(Sandbox)
        sandbox.name = "test"
        sandbox.run = SimpleNamespace(owner="owner")
        sandbox.identity = "original"
        item = {
            "name": "test",
            "id": "original",
            "labels": {LABEL: "owner"},
            "workspace": "default",
        }
        for field in ({"id": "replacement"}, {"labels": {}}, {"workspace": "other"}):
            with (
                patch("runtime.document", return_value={**item, **field}),
                self.assertRaises(RuntimeError),
            ):
                sandbox.inspect()


if __name__ == "__main__":
    unittest.main()
