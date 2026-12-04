#!/usr/bin/env python3
"""Offline tests for check_native_codegen, build_compat32_probe,
gpu_generate_gv100, gpu_generate_lsf_entry_vectors, and gpu_scan_packed_firmware.
"""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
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


class CodegenCompat32Gv100AndScanToolsTest(unittest.TestCase):
    def test_all_five_tools_are_import_safe(self):
        for rel in (
            "tools/check_native_codegen.py",
            "tools/build_compat32_probe.py",
            "tools/gpu_generate_gv100.py",
            "tools/gpu_generate_lsf_entry_vectors.py",
            "tools/gpu_scan_packed_firmware.py",
        ):
            mod = _load(Path(rel).stem, rel)
            self.assertTrue(callable(mod.main))
            self.assertNotIn("/home/geodd", (ROOT / rel).read_text(encoding="utf-8"), rel)

    def test_gv100_requires_generated_headers_instead_of_emitting_placeholders(self):
        mod = _load("gpu_generate_gv100", "tools/gpu_generate_gv100.py")
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "nv-kernel.o_binary"
            fake.write_bytes(b"fake")
            with (
                mock.patch.dict(os.environ, {"NV_RS_RM_OBJECT": str(fake)}, clear=True),
                mock.patch.object(mod, "EXPECTED_SHA256", mod.hashlib.sha256(b"fake").hexdigest()),
                mock.patch.object(mod, "find_generated_headers_dir", return_value=None),
            ):
                with self.assertRaisesRegex(SystemExit, "generated headers"):
                    mod.main(["--check"])

    def test_check_native_codegen_missing_object_fails_cleanly(self):
        mod = _load("check_native_codegen", "tools/check_native_codegen.py")
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.o"
            with self.assertRaisesRegex(SystemExit, "audit object not found"):
                mod.main(["--object", str(missing)])

    def test_build_compat32_probe_rejects_invalid_node(self):
        mod = _load("build_compat32_probe", "tools/build_compat32_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "probe"
            with self.assertRaisesRegex(SystemExit, "Explicit original or replacement control node"):
                mod.main(["--node", "/dev/null", "--out", str(out)])

    def test_gv100_and_firmware_scan_reject_bad_sha256_under_O(self):
        for rel, argv in (
            ("tools/gpu_generate_gv100.py", ["--check"]),
            ("tools/gpu_scan_packed_firmware.py", ["--dry-run"]),
        ):
            mod = _load(Path(rel).stem, rel)
            with tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "nv-kernel.o_binary"
                fake.write_bytes(b"corrupt")
                with mock.patch.dict(os.environ, {"NV_RS_RM_OBJECT": str(fake)}, clear=True):
                    self.assertEqual(mod.find_rm_object(), fake)
                    with self.assertRaisesRegex(SystemExit, "sha256 mismatch"):
                        mod.main(argv)

    def test_lsf_entry_vectors_check_runs_under_O(self):
        mod = _load("gpu_generate_lsf_entry_vectors", "tools/gpu_generate_lsf_entry_vectors.py")
        with contextlib.redirect_stdout(io.StringIO()):
            mod.main(["--check"])


if __name__ == "__main__":
    unittest.main()
