import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load_module(relpath: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relpath)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestRmapiEmulatorAndDisplayGspOracles(unittest.TestCase):
    def test_rmapi_emulator_imports_and_reads_580_elf64_without_pyelftools(self):
        emu_mod = _load_module("tools/rmapi_binary_emulator.py", "rmapi_binary_emulator_test")
        with self.assertRaises(ValueError):
            emu_mod.read_elf64_sections(b"not-an-elf")
        if not emu_mod.ORIGINAL.is_file():
            self.skipTest("nv-kernel.o_binary not installed")
        self.assertTrue(emu_mod._matches_digest(emu_mod.ORIGINAL))
        index, sections = emu_mod.read_elf64_sections(emu_mod.ORIGINAL.read_bytes())
        for sec in (".text", ".data", ".rodata", ".bss", ".symtab", ".strtab", ".rela.text", ".rela.data", ".rela.rodata"):
            self.assertIn(sec, index)
            self.assertIn(sec, sections)
        self.assertGreater(len(sections[".rodata"][2]), 0x4DA1200)

    def test_display_rodata_oracles_pass_live_without_pyelftools(self):
        emu_mod = _load_module("tools/rmapi_binary_emulator.py", "rmapi_emu_disp")
        if not emu_mod.ORIGINAL.is_file():
            self.skipTest("nv-kernel.o_binary not installed")
        adv = _load_module("tools/oracle_display_advanced_e2e.py", "oracle_adv_test")
        modeset = _load_module("tools/oracle_display_modeset.py", "oracle_modeset_test")
        res1 = adv.check_advanced_nv0073_nv30f1_rodata()
        self.assertTrue(res1["passed"], f"advanced rodata diffs: {res1['diffs']}")
        self.assertEqual(res1["cases"], 13)
        res2 = modeset.check_rodata_class_db_and_nv0073_table()
        self.assertTrue(res2["passed"], f"modeset rodata diffs: {res2['diffs']}")

    def test_gsp_oracle_imports_cleanly_under_O(self):
        gsp = _load_module("tools/oracle_gsp_rm.py", "oracle_gsp_test")
        self.assertTrue(callable(gsp.run_checks))
        # Ensure no raw assert statements remain in the module source
        src = (ROOT / "tools/oracle_gsp_rm.py").read_text()
        self.assertNotIn("\n    assert ", src)
        self.assertNotIn("\n        assert ", src)

    def test_display_e2e_cargo_resolution(self):
        adv = _load_module("tools/oracle_display_advanced_e2e.py", "oracle_adv_cargo")
        with mock.patch.dict(os.environ, {"CARGO": "/custom/bin/cargo"}, clear=True):
            self.assertEqual(adv._resolve_cargo(), "/custom/bin/cargo")


if __name__ == "__main__":
    unittest.main()
