"""Refusals before any guest is launched or trusted."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import launch
import observer


class RuntimeTests(unittest.TestCase):
    def test_denies_unsupported_abi_inputs_before_staging(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            (work / "settings.json").write_text("{}")
            with patch.object(launch, "HERE", work):
                for args in [
                    ("", "", "AWS_SECRET_ACCESS_KEY=synthetic"),
                    ("", "", "HOME=/", "HOME=/other"),
                    ("", "/socket", "OPENSHELL_VM_INIT_MODE=image-prep"),
                    ("image", "", "OPENSHELL_SANDBOX_ID=fixture"),
                    ("image", "/socket", "OPENSHELL_SANDBOX_ID=../wrong"),
                ]:
                    with self.assertRaises(ValueError):
                        launch.main("root", "overlay", *args, "KRUN_INIT_PID1=1")
            self.assertEqual(list(work.iterdir()), [work / "settings.json"])

    def test_binds_challenge_and_boot_measurements_to_live_tasks(self):
        plan = {field + "_sha256": "a" * 64 for field in ("vmm", "jailer", "kernel", "config")}
        digest = observer.sha((("a" * 64 + "\n") * 4).encode())
        reply = f"OBSERVED challenge {digest} 123 234\n".encode()
        self.assertEqual(observer.check_reply(reply, "challenge", plan), ["123", "234"])
        for bad in [reply[:-1], reply.replace(b"challenge", b"stale"), reply + b"more\n"]:
            with self.assertRaises(ValueError):
                observer.check_reply(bad, "challenge", plan)
        for key in plan:
            with self.assertRaises(ValueError):
                observer.check_reply(reply, "challenge", {**plan, key: "b" * 64})

    def test_control_channel_and_disk_access_are_fixed(self):
        settings = {"qemu": "qemu", "firmware": "firmware", "kernel": "kernel", "initrd": "initrd"}
        args = launch.arguments(settings, Path("/job"), "/root", "/overlay", "/image", "/control")
        self.assertIn("-nodefaults", args)
        self.assertEqual(args[args.index("-nic") + 1], "none")
        self.assertEqual(
            [a for a in args if a.startswith("file=")],
            [
                "file=/root,if=virtio,format=raw,readonly=on",
                "file=/overlay,if=virtio,format=raw,readonly=off",
                "file=/image,if=virtio,format=raw,readonly=on",
            ],
        )
        self.assertEqual(args.count("-chardev"), 1)
        self.assertNotIn("-virtfs", args)

    def test_rejects_replayed_or_mismatched_host_request_before_provisioning(self):
        ref = {
            "target": {"vm_runtime_sha256": "a" * 64},
            "plan": {"memory_mib": 384},
            "archive": "/approved",
        }
        generation = "c" * 64
        valid = {
            "schema_version": 1,
            "challenge": "d" * 64,
            "owner": generation[:56],
            "sandbox_name": "lady-check-" + generation[56:],
            "image_id": ref["archive"],
            "action": "preflight",
            "compute": {"plan": ref["plan"], "target": ref["target"], "generation": generation},
        }
        for key in ("image_id", "sandbox_name", "owner", "plan", "target"):
            request = json.loads(json.dumps(valid))
            if key in request:
                request[key] = "changed"
            else:
                request["compute"][key] = {}
            service = observer.Observer(Path("/private"), ref)
            with self.assertRaisesRegex(ValueError, "unknown host plan"):
                service.query(request)
            self.assertIsNone(service.generation)
        service.challenges.add(valid["challenge"])
        with self.assertRaisesRegex(ValueError, "repeated challenge"):
            service.query(valid)

    def test_cannot_reuse_generation_after_observer_restart(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            old = observer.Observer(work, {})
            old.reserve("a" * 64)
            with self.assertRaises(ValueError):
                old.reserve("b" * 64)
            fresh = observer.Observer(work, {})
            with self.assertRaises(FileExistsError):
                fresh.reserve("a" * 64)
            fresh.reserve("b" * 64)

    def test_refuses_partial_teardown_or_wrong_identity(self):
        service = observer.Observer(Path("/private"), {})
        service.instance = ("fixture",)
        service.launch = {
            "pid": os.getpid(),
            "control": "/missing-socket",
            "overlay": "/missing-disk",
        }
        with self.assertRaisesRegex(ValueError, "unknown teardown"):
            service.removal({"sandbox_id": "other"})
        with (
            patch.object(observer.time, "monotonic", side_effect=[0, 3]),
            self.assertRaisesRegex(ValueError, "incomplete VM teardown"),
        ):
            service.removal({"sandbox_id": "fixture"})
        self.assertFalse(service.done)
