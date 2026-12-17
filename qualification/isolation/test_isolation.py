"""Portable refusal tests. No KVM, Docker or gateway use."""

import socket
import tempfile
import time
import unittest
from copy import deepcopy
from pathlib import Path

import evidence
from firecracker import PARTS, Firecracker, bindings, read_line
from microvm import POLICY, verify_offline
from workload import Workload


class Transport(unittest.TestCase):
    def setUp(self):
        self.peer, self.guest = socket.socketpair()
        self.addCleanup(self.peer.close)
        self.addCleanup(self.guest.close)

    def test_short_and_oversized_lines_fail(self):
        self.guest.sendall(b"x" * 1024 + b"short")
        self.guest.shutdown(socket.SHUT_WR)
        with self.assertRaises(ValueError):
            read_line(self.peer)
        with self.assertRaises(EOFError):
            read_line(self.peer)

    def test_accepted_stale_generation_stops_before_install(self):
        self.guest.sendall(b"READY " + b"1" * 32 + b"\nLOCKED\nINPUT\n")
        sent = []
        with self.assertRaisesRegex(ValueError, "REFUSED"):
            Workload().verify(self.peer, sent.append, "add", time.monotonic())
        self.assertEqual(len(sent), 2)

    def test_repeated_nonce_and_short_form_fail(self):
        workload = Workload()
        nonce = "READY " + "1" * 32
        workload.seen.add(nonce)
        for value in (nonce, nonce[:-1]):
            self.guest.sendall((value + "\n").encode())
            with self.assertRaises(ValueError):
                workload.verify(self.peer, self.fail, "add", time.monotonic())


class Evidence(unittest.TestCase):
    def test_every_bound_part_is_checked_before_vmm_start(self):
        with tempfile.TemporaryDirectory(prefix="lady-vm-test-") as name:
            print("Scratch", name)
            root = Path(name)
            for part in PARTS:
                (root / part).write_bytes(b"fixture")
            original = bindings(root)
            for part in PARTS:
                with self.subTest(part=part):
                    (root / part).write_bytes(b"altered")
                    vm = Firecracker(root, "branch-" + part)
                    with self.assertRaisesRegex(ValueError, "changed snapshot"), vm.run(original):
                        self.fail("loaded altered checkpoint")
                    self.assertFalse(vm.drive.exists())
                    (root / part).write_bytes(b"fixture")

    def test_stock_vm_requires_offline_admission(self):
        state = {
            "id": "id",
            "labels": {"owner": "mine"},
            "phase": "Ready",
            "configuration_admission": {"state": "accepted", "policy_hash": "digest"},
        }
        policy = {"policy": deepcopy(POLICY), "status": "effective", "hash": "digest"}
        empty = {"providers": [], "next_page_token": ""}
        verify_offline(state, policy, empty, "id", "mine")
        for bad in (
            {},
            {"providers": []},
            dict(empty, next_page_token="more"),
            dict(empty, providers=["unexpected"]),
        ):
            with self.assertRaises(ValueError):
                verify_offline(state, policy, bad, "id", "mine")
        with self.assertRaises(ValueError):
            verify_offline(state, policy, empty, "replacement", "mine")
        with self.assertRaises(ValueError):
            verify_offline(state, policy, empty, "id", "foreign")
        policy["policy"]["network_policies"] = {"added": {}}
        with self.assertRaises(ValueError):
            verify_offline(state, policy, empty, "id", "mine")

    def test_committed_retry_requires_exact_hit(self):
        prefix = ["READY", "LOCKED", "REFUSED", "REFUSED", "INPUT", "SOURCE"]
        row = {
            "patch": "add",
            "cut": "complete",
            "ready_ms": 10,
            "work_ms": 1,
            "peak_rss_bytes": 1,
            "events": prefix + ["HIT", "ACK"],
            "result": {
                "export": evidence.expected("add"),
                "binary": "0" * 64,
                "exit": 42,
                "passed": True,
            },
        }
        evidence.validate(row, "add", "complete", True)
        for events in (["BUILT", "STORED", "ACK"], ["HIT"], ["HIT", "STORED", "ACK"]):
            with self.assertRaises(ValueError):
                evidence.validate(dict(row, events=prefix + events), "add", "complete", True)
        with self.assertRaises(ValueError):
            evidence.validate(row, "off-by-one", "complete", True)
