#!/usr/bin/env python3
"""Offline tests for generate_rmapi_tables, generate_pf_board_ids,
generate_engine_discovery_tables, gpu_generate_legacy_hal_data,
gpu_check_lpwr108, and gpu_error_policy_table.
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


class TableGeneratorsAndLpwrCheckTest(unittest.TestCase):
    def test_all_six_scripts_are_import_safe(self):
        for rel in (
            "tools/generate_rmapi_tables.py",
            "tools/generate_pf_board_ids.py",
            "tools/generate_engine_discovery_tables.py",
            "tools/gpu_generate_legacy_hal_data.py",
            "tools/gpu_check_lpwr108.py",
            "tools/gpu_error_policy_table.py",
        ):
            mod = _load(Path(rel).stem, rel)
            self.assertTrue(callable(mod.main))

    def test_generate_rmapi_tables_check_fails_under_O_and_rejects_bad_cli(self):
        mod = _load("generate_rmapi_tables", "tools/generate_rmapi_tables.py")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                mod.main(["--bogus"])
            self.assertEqual(ctx.exception.code, 2)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dossier = t / "dossier.json"
            dossier.write_text(
                json.dumps({
                    "class_defs": [{"name": "Obj", "classId": 0x1, "ancestors": []}],
                    "methods": [[0x101, "_nv000001rm", 0, 0, 4, "Obj", "m"]],
                }),
                encoding="utf-8",
            )
            target = t / "control_table.rs"
            target.write_text("// stale\n", encoding="utf-8")
            with mock.patch.object(mod, "DOSSIER", dossier), mock.patch.object(mod, "TARGET", target):
                with self.assertRaisesRegex(SystemExit, "stale"):
                    mod.main(["--check"])
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.main([])
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.main(["--check"])

    def test_rmapi_supplement_preserves_existing_memory_controls(self):
        mod = _load("generate_rmapi_tables", "tools/generate_rmapi_tables.py")
        data = json.loads(mod.DOSSIER.read_text(encoding="utf-8"))
        text, count, _ = mod.render_table(data, mod.SUPPLEMENTAL_METHODS)
        self.assertEqual(text, mod.TARGET.read_text(encoding="utf-8"))
        self.assertGreaterEqual(count, len(data["methods"]))
        self.assertIn("m(0x4789f2, 0x410110, 0x10208, 0, 16, 43653)", text)
        self.assertIn("m(0x4789f2, 0x410118, 0x8, 0, 8, 43651)", text)

    def test_rmapi_supplement_deduplicates_identical_and_rejects_conflicting_rows(self):
        mod = _load("generate_rmapi_tables", "tools/generate_rmapi_tables.py")
        row = (1, 0x101, 8, 0, 4, 1)
        data = {
            "class_defs": [{"name": "Obj", "classId": 1, "ancestors": []}],
            "methods": [[0x101, "_nv000001rm", 8, 0, 4, "Obj", "m"]],
        }
        self.assertEqual(mod.render_table(data, (row,)), mod.render_table(data))
        with self.assertRaisesRegex(ValueError, "conflicting supplemental"):
            mod.render_table(data, ((1, 0x101, 8, 0, 8, 1),))

    def test_find_rm_object_and_sha256_mismatch_under_O(self):
        for rel in (
            "tools/generate_pf_board_ids.py",
            "tools/generate_engine_discovery_tables.py",
            "tools/gpu_generate_legacy_hal_data.py",
            "tools/gpu_check_lpwr108.py",
            "tools/gpu_error_policy_table.py",
        ):
            mod = _load(Path(rel).stem, rel)
            with tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "nv-kernel.o_binary"
                fake.write_bytes(b"corrupt")
                with mock.patch.dict(os.environ, {"NV_RS_RM_OBJECT": str(fake)}, clear=True):
                    self.assertEqual(mod.find_rm_object(), fake)
                    with self.assertRaisesRegex(SystemExit, "sha256 mismatch"):
                        mod.main(["--check"])

    def test_generate_pf_board_ids_portable_rustfmt_resolution(self):
        mod = _load("generate_pf_board_ids", "tools/generate_pf_board_ids.py")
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
