"""Portable refusal and attribution tests for Codex observations."""

import json
import subprocess
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import mock_open, patch

import client
from codex_gateway import gateway_summary
from codex_live import decisions, validate_turn
from guest import MODELS, RESPONSES, ROUTING

ORIGIN = "https://host.openshell.internal:42000"


def event(method, path, outcome="ALLOWED", origin=ORIGIN):
    return (
        f"HTTP:{method} [INFO] {outcome} {method} {origin}{path} "
        "[policy:openai_codex engine:l7] [http_event_kind:decision]"
    )


class CodexEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.requests = Counter(models=1, routing=1, responses=1)
        self.result = {"status": 0, "completed": True, "fixture_reply": True, "same_session": True}
        self.events = [
            event("GET", MODELS + "?client=discard-me"),
            event("GET", ROUTING),
            event("POST", RESPONSES),
            event("POST", RESPONSES + "/other", "DENIED"),
            "NET:OPEN [MED] DENIED target [reason:HTTP upgrade is not supported for REST endpoints]",
        ]

    def test_exact_origin_path_and_method(self):
        counts = decisions(self.events, ORIGIN)
        validate_turn("start", self.result, self.requests, counts)
        self.assertNotIn("discard-me", json.dumps(counts))
        for extra in (
            event("GET", MODELS + "/other"),
            event("GET", MODELS, origin=ORIGIN + "1"),
            event("POST", MODELS),
            event("GET", RESPONSES),
        ):
            with self.assertRaisesRegex(RuntimeError, "decision mismatch"):
                validate_turn(
                    "start", self.result, self.requests, decisions(self.events + [extra], ORIGIN)
                )

    def test_missing_receiver_or_decision_never_counts_as_success(self):
        for index in range(len(self.events)):
            incomplete = self.events.copy()
            del incomplete[index]
            with self.assertRaises(RuntimeError):
                validate_turn("start", self.result, self.requests, decisions(incomplete, ORIGIN))
        for missing in self.requests:
            incomplete = self.requests.copy()
            del incomplete[missing]
            with self.assertRaises(RuntimeError):
                validate_turn("start", self.result, incomplete, decisions(self.events, ORIGIN))
        with self.assertRaises(RuntimeError):
            validate_turn(
                "start",
                self.result,
                self.requests + Counter({"unexpected-credential": 1}),
                decisions(self.events, ORIGIN),
            )

    def test_resume_requires_same_thread_and_completed_turn(self):
        events = [
            {"type": "thread.started", "thread_id": "synthetic"},
            {"type": "item.completed", "item": {"text": client.REPLY}},
            {"type": "turn.completed"},
        ]
        parsed = client.parse_turn("\n".join(map(json.dumps, events)))
        self.assertEqual(parsed, (True, True, "synthetic"))
        for key in ("same_session", "fixture_reply", "completed"):
            with self.assertRaisesRegex(RuntimeError, "turn failed"):
                validate_turn(
                    "resume",
                    {**self.result, key: False},
                    self.requests,
                    decisions(self.events, ORIGIN),
                )

    def test_structured_turn_requires_an_identifiable_thread(self):
        body = [
            {"type": "item.completed", "item": {"text": client.REPLY}},
            {"type": "turn.completed"},
        ]
        with self.assertRaisesRegex(RuntimeError, "missing thread ID"):
            client.parse_turn("\n".join(map(json.dumps, body)))
        for invalid in (None, " ", 42):
            start = {"type": "thread.started", "thread_id": invalid}
            with self.assertRaisesRegex(RuntimeError, "missing thread ID"):
                client.parse_turn("\n".join(map(json.dumps, [start, *body])))
        with self.assertRaisesRegex(RuntimeError, "turn failed"):
            validate_turn("structured", self.result, self.requests, decisions(self.events, ORIGIN))
        validate_turn(
            "structured",
            {**self.result, "same_session": False},
            self.requests,
            decisions(self.events, ORIGIN),
        )

    def test_receiver_checks_schema_before_returning_a_structured_reply(self):
        def encoded(schema):
            return json.dumps(
                {"text": {"format": {"type": "json_schema", "schema": schema}}}
            ).encode()

        self.assertTrue(client.has_schema(encoded(client.SCHEMA), "identity"))
        for raw in (encoded({}), b"{}", b"[]", b"malformed", b'{"text":null}'):
            self.assertFalse(client.has_schema(raw, "identity"))
        self.assertFalse(client.has_schema(encoded(client.SCHEMA), "unrecognized"))

    @unittest.skipUnless(Path("/usr/bin/zstd").is_file(), "zstd unavailable")
    def test_receiver_bounds_compressed_schema_requests(self):
        schema = {"text": {"format": {"type": "json_schema", "schema": client.SCHEMA}}}
        body = json.dumps(schema).encode()
        for data, accepted in [(body, True), (body + b" " * client.MAX_BODY, False)]:
            encoded = subprocess.check_output(["/usr/bin/zstd", "-c"], input=data, timeout=5)
            self.assertIs(client.has_schema(encoded, "zstd"), accepted)

    def test_gateway_summary_retains_only_known_counters(self):
        text = (
            'path="/discard-me" rpc.method="GetSandbox"\n'
            'rpc.method="PushSandboxLogs" otel.status_code="ERROR"\n'
            'rpc.method="DeleteSandbox"\n'
            'rpc.method="GetSandbox" otel.status_code="ERROR"\n'
            'rpc.method="discard-me"\nShutdown signal received\n'
        )
        with patch.object(Path, "open", mock_open(read_data=text)):
            counts = gateway_summary(Path("unused"))
        self.assertEqual(
            counts,
            {
                "GetSandbox-response": 1,
                "PushSandboxLogs-error": 1,
                "DeleteSandbox-response": 1,
                "GetSandbox-error-after-delete": 1,
                "shutdown": 1,
            },
        )


if __name__ == "__main__":
    unittest.main()
