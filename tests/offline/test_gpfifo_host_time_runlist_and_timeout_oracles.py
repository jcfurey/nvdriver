import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]

SCRIPTS = [
    "tools/generate_gpfifo_oracle.py",
    "tools/generate_host_time_oracle.py",
    "tools/generate_native_gpfifo_oracle.py",
    "tools/generate_native_runlist_oracle.py",
    "tools/generate_timeout_oracle.py",
    "tools/generate_thread_timeout_oracle.py",
]


def _load_module(relpath: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relpath)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestGpfifoHostTimeRunlistAndTimeoutOracles(unittest.TestCase):
    def test_modules_import_cleanly(self):
        for i, rel in enumerate(SCRIPTS):
            mod = _load_module(rel, f"oracle_mod_{i}")
            self.assertTrue(callable(mod.main), f"{rel} missing main()")

    def test_runlist_safe_expr_evaluator_rejects_unsafe_input_under_O(self):
        mod = _load_module("tools/generate_native_runlist_oracle.py", "runlist_gen")
        self.assertEqual(mod._eval_int_expr("31"), 31)
        self.assertEqual(mod._eval_int_expr("32 * 2 + 7 - 1"), 70)
        self.assertEqual(mod._eval_int_expr("(1 + 2) * 4"), 12)
        for bad in ("__import__('os')", "1/2", "foo + 1", "1 << 2", ""):
            with self.assertRaises(SystemExit):
                mod._eval_int_expr(bad)

    def test_runlist_check_passes_live_under_python_O_without_clobbering_report(self):
        report_path = ROOT / "reports/native-fifo-runlist-header-oracle.json"
        before = report_path.read_bytes()
        proc = subprocess.run(
            [sys.executable, "-O", str(ROOT / "tools/generate_native_runlist_oracle.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(report_path.read_bytes(), before)

    def test_kernel_source_oracles_check_live_when_580_installed(self):
        stock = Path("/usr/src/nvidia-580.178.04")
        if not (stock / "common/inc/nvtypes.h").is_file():
            self.skipTest("stock 580.178.04 kernel sources not installed")
        reports = [
            ROOT / "reports/host-time-oracle.json",
            ROOT / "reports/native-gpfifo-privilege-proof.json",
        ]
        before = {p: p.read_bytes() for p in reports}
        for rel in (
            "tools/generate_gpfifo_oracle.py",
            "tools/generate_host_time_oracle.py",
            "tools/generate_native_gpfifo_oracle.py",
        ):
            proc = subprocess.run(
                [sys.executable, "-O", str(ROOT / rel), "--check"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"{rel} --check failed:\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            self.assertNotIn("SKIP:", proc.stdout)
        for p, data in before.items():
            self.assertEqual(p.read_bytes(), data, f"--check modified {p}")

    def test_timeout_oracle_discovery_and_missing_source_exit(self):
        t_mod = _load_module("tools/generate_timeout_oracle.py", "timeout_gen")
        th_mod = _load_module("tools/generate_thread_timeout_oracle.py", "thread_timeout_gen")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t_file = root / "src/nvidia/src/kernel/gpu/gpu_timeout.c"
            th_file = root / "src/nvidia/src/kernel/core/thread_state.c"
            t_file.parent.mkdir(parents=True)
            th_file.parent.mkdir(parents=True)
            t_file.write_text("// stub\n")
            th_file.write_text("// stub\n")
            with mock.patch.dict(os.environ, {"NV_RS_OPEN_GPU_SRC": str(root)}, clear=True):
                self.assertEqual(t_mod._discover_timeout_source(), t_file.resolve())
                self.assertEqual(th_mod._discover_thread_state_source(), th_file.resolve())

            missing = root / "does-not-exist"
            with self.assertRaises(SystemExit) as cm1:
                t_mod.main(["--source", str(missing), "--check"])
            self.assertIn("Missing open-gpu-kernel-modules source file", str(cm1.exception))
            with self.assertRaises(SystemExit) as cm2:
                th_mod.main(["--source", str(missing), "--check"])
            self.assertIn("Missing open-gpu-kernel-modules source file", str(cm2.exception))


if __name__ == "__main__":
    unittest.main()
