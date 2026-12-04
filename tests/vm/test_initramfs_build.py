"""Test archive publication with synthetic input files and archive writers."""

import gzip
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "tools/vm/build_initramfs.sh"


class ArchiveBuildTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.script = self.root / "tools/vm/build_initramfs.sh"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.script)

        # All inputs are regular files. Supplying a console fixture and an
        # explicit kernel image keeps privileged helpers out of this test.
        for name in ("busybox", "kernel", "target/vm/root/dev/console",
                     "target/vm-module/nv_rs_edu_test.ko", "target/vm-module/rmapi_user_test"):
            artifact = self.root / name
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.write_text("synthetic fixture\n", encoding="utf-8")

        self.output = self.root / "target/vm/initramfs.cpio.gz"
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.stub("sudo", 'echo "unexpected sudo invocation" >&2\nexit 99')

    def stub(self, name, body):
        command = self.bin_dir / name
        command.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        command.chmod(0o755)

    def build(self):
        env = dict(os.environ, BUSYBOX=str(self.root / "busybox"),
                   NV_RS_VMLINUZ=str(self.root / "kernel"), PATH=f"{self.bin_dir}:/usr/bin:/bin")
        result = subprocess.run(["/bin/sh", str(self.script)], env=env,
                                capture_output=True, text=True, check=False)
        self.assertNotIn("unexpected sudo invocation", result.stderr)
        self.assertFalse(list(self.output.parent.glob(".initramfs.*")))
        return result

    def test_cpio_failure_does_not_replace_a_known_good_archive(self):
        self.output.write_bytes(b"previous archive")
        self.stub("cpio", 'cat >/dev/null\nprintf "partial archive"\nexit 1')
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"previous archive")

    def test_find_failure_does_not_publish_an_archive(self):
        self.stub("find", "exit 1")
        self.stub("cpio", 'cat >/dev/null\nprintf "partial archive"')
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_successful_writer_publishes_compressed_output(self):
        self.stub("cpio", 'cat >/dev/null\nprintf "synthetic archive"')
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gzip.decompress(self.output.read_bytes()), b"synthetic archive")

    def test_ldd_failure_rejects_build_and_preserves_archive(self):
        self.output.write_bytes(b"previous archive")
        self.stub("ldd", 'echo "ldd internal error" >&2\nexit 1')
        self.stub("cpio", 'cat >/dev/null\nprintf "new archive"')
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"previous archive")

    def test_missing_shared_library_rejects_build_and_preserves_archive(self):
        self.output.write_bytes(b"previous archive")
        self.stub("ldd", 'printf "\\tlibmissing.so.1 => not found\\n"\nexit 0')
        self.stub("cpio", 'cat >/dev/null\nprintf "new archive"')
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing shared library", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"previous archive")

    def test_dynamic_busybox_and_guest_elf_stage_loader_and_libraries(self):
        cc = shutil.which("cc")
        if not cc:
            self.skipTest("cc not available")
        src = self.root / "prog.c"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        busybox_elf = self.root / "busybox"
        subprocess.run([cc, str(src), "-o", str(busybox_elf)], check=True)
        # Keep rmapi_user_test as a plain non-dynamic fixture so this also proves
        # busybox itself triggers staging of its dynamic loader and libraries.
        ldd_out = subprocess.run(
            ["ldd", str(busybox_elf)],
            env=dict(os.environ, LC_ALL="C"),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        expected_paths = sorted(
            tok for tok in ldd_out.split() if tok.startswith("/")
        )
        self.assertTrue(expected_paths, f"expected dynamic deps from ldd: {ldd_out}")
        self.stub("cpio", 'cat >/dev/null\nprintf "dynamic archive"')
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gzip.decompress(self.output.read_bytes()), b"dynamic archive")
        guest_root = self.root / "target/vm/root"
        for host_path in expected_paths:
            staged = guest_root / host_path.lstrip("/")
            self.assertTrue(
                staged.is_file(),
                f"expected dynamic dependency {host_path} staged at {staged}",
            )

    def test_missing_ldd_fails_closed(self):
        # Build a clean PATH without ldd so stage_elf_deps must reject the build.
        minimal_bin = self.root / "minimal_bin"
        minimal_bin.mkdir()
        for tool in ("sh", "dirname", "mkdir", "cp", "cat", "chmod", "mktemp", "rm", "rmdir", "find", "gzip", "mv", "uname"):
            p = shutil.which(tool)
            if p:
                os.symlink(p, minimal_bin / tool)
        self.stub("cpio", 'cat >/dev/null\nprintf "archive"')
        env = dict(
            os.environ,
            BUSYBOX=str(self.root / "busybox"),
            NV_RS_VMLINUZ=str(self.root / "kernel"),
            PATH=f"{self.bin_dir}:{minimal_bin}",
        )
        result = subprocess.run(
            ["/bin/sh", str(self.script)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ldd is required", result.stderr)
        self.assertFalse(self.output.exists())

    def test_static_elf_succeeds_without_staging_libs(self):
        self.stub("ldd", 'printf "\\tstatically linked\\n"\nexit 0')
        self.stub("cpio", 'cat >/dev/null\nprintf "static archive"')
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gzip.decompress(self.output.read_bytes()), b"static archive")


if __name__ == "__main__":
    unittest.main()
