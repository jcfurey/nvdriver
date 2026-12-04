#!/usr/bin/env python3
"""Offline tests for generate_private_policy, generate_resources,
generate_rmapi_class_db, generate_software_control_replay,
generate_trace_fixtures, and generate_transport_trace.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TraceAndResourceGeneratorsTest(unittest.TestCase):
    def test_all_six_generators_are_import_safe(self):
        for rel in (
            "tools/generate_private_policy.py",
            "tools/generate_resources.py",
            "tools/generate_rmapi_class_db.py",
            "tools/generate_software_control_replay.py",
            "tools/generate_trace_fixtures.py",
            "tools/generate_transport_trace.py",
        ):
            self.assertNotIn("/home/geodd", (ROOT / rel).read_text(encoding="utf-8"), rel)
            mod = _load(Path(rel).stem, rel)
            self.assertTrue(callable(mod.main))
            if hasattr(mod, "DEFAULT_ANALYSIS_ROOT"):
                self.assertEqual(
                    mod.DEFAULT_ANALYSIS_ROOT,
                    Path.home() / "nvidia-driver/analysis-580.178.04",
                )

    def test_rmapi_class_db_check_fails_under_O_and_rejects_bad_cli(self):
        mod = _load("generate_rmapi_class_db", "tools/generate_rmapi_class_db.py")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                mod.main(["--bogus"])
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "record.txt"
            rec.write_text("header only\n", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "no 'descriptors ' line"):
                mod.main(["--record", str(rec), "--check"])

            rec.write_text("descriptors f:7ef3cb00 c3c0:d334df00\n", encoding="utf-8")
            target = t / "class_db_gv100.rs"
            target.write_text("// stale\n", encoding="utf-8")
            with mock.patch.object(mod, "TARGET", target):
                with self.assertRaisesRegex(SystemExit, "differs from the oracle record"):
                    mod.main(["--record", str(rec), "--check"])
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.main(["--record", str(rec)])
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.main(["--record", str(rec), "--check"])

    def test_transport_trace_rejects_mismatched_lengths_under_O(self):
        mod = _load("generate_transport_trace", "tools/generate_transport_trace.py")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.jsonl"
            bad.write_text(
                json.dumps({
                    "request": "0xc020462a",
                    "before": "0000",
                    "after": "00000000",
                    "params_before": "",
                    "params_after": "",
                }) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(SystemExit, "mismatched before/after lengths"):
                mod.main(["--input", str(bad)])

    def test_resources_rejects_wrong_count_under_O(self):
        mod = _load("generate_resources", "tools/generate_resources.py")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "res.json"
            bad.write_text(json.dumps({"input_sha256": "0" * 64, "scope": "test", "resources": []}), encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "expected 279"):
                mod.main(["--input", str(bad)])

    def test_portable_rustfmt_resolution(self):
        for rel in (
            "tools/generate_private_policy.py",
            "tools/generate_resources.py",
            "tools/generate_trace_fixtures.py",
        ):
            mod = _load(Path(rel).stem, rel)
            with mock.patch.dict(os.environ, {"RUSTFMT": "/custom/rustfmt"}, clear=True):
                self.assertEqual(mod.find_rustfmt(), "/custom/rustfmt")
            with tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "bin/rustfmt"
                fake.parent.mkdir(parents=True)
                fake.write_text("", encoding="utf-8")
                with (
                    mock.patch.dict(os.environ, {"CARGO_HOME": tmp}, clear=True),
                    mock.patch.object(shutil, "which", return_value=None),
                ):
                    self.assertEqual(mod.find_rustfmt(), str(fake))


if __name__ == "__main__":
    unittest.main()
