#!/usr/bin/env python3
"""Offline tests for BAR1 setup and engine dispatch/live binary oracle scripts."""
from __future__ import annotations

import ast
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import _gpu_bar1_engine_oracle_check as helper  # noqa: E402

SCRIPTS = (
    "tools/check_gpu_bar1_setup_binary.py",
    "tools/check_gpu_engine_dispatch_binary.py",
    "tools/check_gpu_engine_live_binary.py",
)


class GpuBar1EngineBinaryOraclesTests(unittest.TestCase):
    def test_no_elidable_asserts_and_check_wired(self) -> None:
        for rel in ("tools/check_rmapi_binary.py", "tools/check_gpu_bar2_setup_binary.py", *SCRIPTS):
            src = (ROOT / rel).read_text()
            tree = ast.parse(src, filename=rel)
            asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], f"{rel} still contains assert at lines {asserts}")
        for rel in SCRIPTS:
            src = (ROOT / rel).read_text()
            tree = ast.parse(src, filename=rel)
            self.assertIn("--check", src, f"{rel} missing --check flag")
            self.assertIn("write_or_check_text", src, f"{rel} missing write_or_check_text")
        for rel in (
            "tools/check_gpu_bar1_setup_binary.py",
            "tools/check_gpu_engine_live_binary.py",
        ):
            self.assertIn("write_or_check_json", (ROOT / rel).read_text())

    def test_helpers_under_optimize(self) -> None:
        helper.require(True)
        with self.assertRaises(AssertionError) as ctx:
            helper.require(False, "bar1 mismatch")
        self.assertIn("bar1 mismatch", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            txt = pathlib.Path(tmp) / "sub" / "oracle.txt"
            rep = pathlib.Path(tmp) / "rep" / "report.json"

            with self.assertRaises(SystemExit):
                helper.write_or_check_text(txt, "line1\n", check=True)
            self.assertFalse(txt.parent.exists())

            helper.write_or_check_text(txt, "line1\n", check=False)
            helper.write_or_check_text(txt, "line1\n", check=True)
            with self.assertRaises(SystemExit):
                helper.write_or_check_text(txt, "line2\n", check=True)
            self.assertEqual(txt.read_text(), "line1\n")

            helper.write_or_check_json(rep, {"completed": False, "count": 0}, check=False)
            helper.write_or_check_json(rep, {"count": 0, "completed": False}, check=True)
            with self.assertRaises(SystemExit):
                helper.write_or_check_json(rep, {"completed": 0, "count": 0}, check=True)
            self.assertIs(json.loads(rep.read_text())["completed"], False)


if __name__ == "__main__":
    unittest.main()
