"""A tool bundle is host-selected data, never executed during staging."""

import tempfile
import unittest
from pathlib import Path

from nested import stage_tools


class ToolTests(unittest.TestCase):
    def test_only_new_regular_tools_fit_the_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "bin").mkdir(parents=True)
            tool = Path(tmp) / "tool"
            tool.write_bytes(b"fixture")
            self.assertEqual(stage_tools(root, tool, [tool]), 14)
            self.assertEqual((root / "bin/tool").read_bytes(), b"fixture")
            self.assertTrue((root / "bin/tool").stat().st_mode & 0o111)

    def test_refuse_collisions_links_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "bin").mkdir(parents=True)
            tool = Path(tmp) / "tool"
            tool.write_bytes(b"fixture")
            (root / "bin/tool").symlink_to(tool)
            link = Path(tmp) / "link"
            link.symlink_to(tool)
            large = Path(tmp) / "large"
            with large.open("wb") as stream:
                stream.truncate(49 * 1024 * 1024)
            for item in (tool, link, large, root):
                (root / "bin/verify").unlink(missing_ok=True)
                with self.assertRaises(ValueError):
                    stage_tools(root, tool, [item])
            self.assertEqual(tool.read_bytes(), b"fixture")
