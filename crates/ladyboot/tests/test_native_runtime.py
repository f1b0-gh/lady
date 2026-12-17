"""Check guest library and service dependencies without host fallbacks."""

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from qualify_native_runtime import qualify_service_units


DRIVER = Path(__file__).with_name("qualify_native_runtime.py")


class NativeRuntime(unittest.TestCase):
    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze is required")
    def test_guest_service_requires_its_own_executable(self):
        analyze = Path(shutil.which("systemd-analyze"))
        with tempfile.TemporaryDirectory(prefix="ladyboot-service-runtime-") as directory:
            root = Path(directory)
            unit = root / "etc/systemd/system/probe.service"
            unit.parent.mkdir(parents=True)
            unit.write_text("[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n")
            with self.assertRaisesRegex(ValueError, "/usr/bin/true is not executable"):
                qualify_service_units(root, analyze, ["probe.service"])
            program = root / "usr/bin/true"
            program.parent.mkdir(parents=True)
            shutil.copyfile("/usr/bin/true", program)
            program.chmod(0o555)
            self.assertEqual(qualify_service_units(root, analyze, ["probe.service"]), {"units": ["probe.service"]})

    def test_guest_requires_its_own_libgcc(self):
        with tempfile.TemporaryDirectory(prefix="ladyboot-native-runtime-") as directory:
            fixture = Path(directory)
            root = fixture / "root"
            libraries = root / "runtime"
            libraries.mkdir(parents=True)
            executable = root / "program"
            subprocess.run(
                ["cc", "-x", "c", "-", "-Wl,--no-as-needed", "-lgcc_s", "-o", executable],
                input="int main(void) { return 91; }\n", text=True, check=True, timeout=30,
            )
            headers = subprocess.check_output(["readelf", "-lW", executable], text=True, timeout=10)
            loader = Path(re.search(r"Requesting program interpreter: ([^\]]+)", headers)[1])
            linked = subprocess.check_output([loader, "--list", executable], text=True, timeout=10)
            libraries_on_host = dict(re.findall(r"(\S+) => (\S+) \(", linked))
            shutil.copyfile(loader, libraries / "ld.so")
            (libraries / "ld.so").chmod(0o555)
            for name in ("libc.so.6", "libm.so.6"):
                if name in libraries_on_host:
                    shutil.copyfile(libraries_on_host[name], libraries / name)
            manifest = fixture / "runtime.json"
            manifest.write_text(json.dumps([
                {"program": "/program", "interpreter": "/runtime/ld.so", "library_paths": ["/runtime"]},
            ]))
            command = [sys.executable, "-B", DRIVER, "--rootfs", root, "--contract", manifest,
                       "--bwrap", shutil.which("bwrap")]
            missing = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("/program", missing.stderr)
            self.assertIn("libgcc_s.so.1", missing.stderr)
            shutil.copyfile(libraries_on_host["libgcc_s.so.1"], libraries / "libgcc_s.so.1")
            qualified = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(qualified.returncode, 0, qualified.stderr)
            receipt = json.loads(qualified.stdout)
            self.assertEqual(receipt["programs"][0]["libraries"]["libgcc_s.so.1"], "/runtime/libgcc_s.so.1")

            manifest.write_text(json.dumps([
                {"program": "/program", "interpreter": str(loader), "library_paths": ["/runtime"],
                 "invocation": "direct"},
            ]))
            missing_interpreter = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(missing_interpreter.returncode, 0)
            self.assertIn(f"/program: direct start through {loader} failed", missing_interpreter.stderr)

            installed_loader = root / str(loader).lstrip("/")
            installed_loader.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(loader, installed_loader)
            installed_loader.chmod(0o555)
            qualified_direct = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(qualified_direct.returncode, 0, qualified_direct.stderr)
            selected = json.loads(qualified_direct.stdout)["programs"][0]
            self.assertEqual(selected["invocation"], "direct")
            self.assertEqual(selected["libraries"]["libgcc_s.so.1"], "/runtime/libgcc_s.so.1")

            manifest.write_text(json.dumps([
                {"program": "/program", "interpreter": "/runtime/ld.so", "library_paths": ["/runtime"],
                 "invocation": "direct"},
            ]))
            mismatched = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(mismatched.returncode, 0)
            self.assertIn("direct start did not report the declared interpreter /runtime/ld.so", mismatched.stderr)


if __name__ == "__main__":
    unittest.main()
