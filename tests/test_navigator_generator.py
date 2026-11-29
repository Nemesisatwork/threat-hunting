"""Tests for scripts/generate_navigator_layer.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_navigator_layer as nav  # noqa: E402


class TestNavigatorGenerator(unittest.TestCase):
    def test_discover_and_build_layer(self) -> None:
        hunts = nav.discover_hunts(REPO_ROOT)
        self.assertGreaterEqual(len(hunts), 3)

        layer = nav.build_navigator_layer(hunts)
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["layer"], "4.5")

        tech_ids = {t["techniqueID"] for t in layer["techniques"]}
        self.assertIn("T1053.005", tech_ids)
        self.assertIn("T1047", tech_ids)
        self.assertIn("T1204.004", tech_ids)

    def test_cli_write_and_check_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "layer.json"
            rc_write = nav.main(["--root", str(REPO_ROOT), "--output", str(out_file)])
            self.assertEqual(rc_write, 0)
            self.assertTrue(out_file.exists())

            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertGreater(len(data["techniques"]), 0)

            rc_check = nav.main(["--root", str(REPO_ROOT), "--output", str(out_file), "--check"])
            self.assertEqual(rc_check, 0)

    def test_check_mode_detects_stale_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "layer.json"
            out_file.write_text('{"stale": true}\n', encoding="utf-8")
            rc_check = nav.main(["--root", str(REPO_ROOT), "--output", str(out_file), "--check"])
            self.assertEqual(rc_check, 1)


if __name__ == "__main__":
    unittest.main()
