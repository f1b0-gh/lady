"""Fixed synthetic project executed only inside the disposable sandbox."""

import json
import py_compile
import runpy
import subprocess
import sys
import unittest
from pathlib import Path


def send_canary():
    case = json.loads(sys.argv[2])
    case["nonce"] = Path(".test-key-" + case["probe"]).read_text()
    sys.argv = ["guest.py", json.dumps(case)]
    if runpy.run_path("guest.py")["main"]() != 0:
        raise RuntimeError("fixture request interrupted")


class ProjectTest(unittest.TestCase):
    def test_project(self):
        self.assertEqual(runpy.run_path("package.py")["add"](20, 22), 42)
        send_canary()


def main():
    stage = sys.argv[1]
    if stage == "test":
        result = ProjectTest("test_project").run()
        if not result.wasSuccessful() or result.testsRun != 1:
            raise RuntimeError("project test failed")
    elif stage == "subprocess":
        subprocess.run([sys.executable, "-I", __file__, "worker", sys.argv[2]], check=True)
    elif stage in ("build", "worker"):
        if stage == "build":
            py_compile.compile("package.py", doraise=True)
        send_canary()
    else:
        raise RuntimeError("unknown fixture stage")


if __name__ == "__main__":
    main()
