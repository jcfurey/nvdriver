#!/usr/bin/env python3
"""Generate or verify original LSF entry header (_nv043182rm) vectors in isolated private RAM."""
import argparse
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _lsf_oracle_elf import (  # noqa: E402
    ACR,
    ENGINE_SPECS,
    FALCON,
    GPU,
    LSFM,
    RESULT,
    SELECTOR,
    TEXT,
    LsfUnicornHarness,
    discover_rm_object,
    load_relocated_rm_object,
    retain_json,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or verify LSF entry header oracle."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))

    def on_custom(harness, emu, name):
        if name == "preloaded_falcon_descriptor":
            harness.ret()
            return True
        if name == "resolve_preloaded_falcon":
            emu.mem_write(emu.reg_read(harness.x86.UC_X86_REG_R8), struct.pack("<Q", FALCON))
            harness.ret()
            return True
        return False

    harness = LsfUnicornHarness(loaded, custom_handler=on_custom)
    harness.uc.mem_map(ACR, 0x2000)
    harness.uc.mem_write(GPU + 0x2318, struct.pack("<Q", ACR))
    harness.hooks[TEXT + harness.defined["_nv028614rm"]] = "preloaded_falcon_descriptor"
    harness.hooks[TEXT + harness.defined["_nv043197rm"]] = "resolve_preloaded_falcon"
    harness.call("_nv006000rm", [LSFM, SELECTOR])

    netlist = (ROOT / "analysis/gr-580/gv100-netlist.bin").read_bytes()
    out_dir = ROOT / "analysis/lsf-580"
    entry_records = []

    for engine, setter, initializer, body, code_region, data_region in ENGINE_SPECS:
        harness.run_engine_image(
            engine, setter, initializer, body, code_region, data_region, netlist, out_dir, opt.check
        )
        # Exact 043182 header producer after its mandatory prepared-descriptor/resolver
        # boundaries. Those two prerequisite bodies are NOT proven by this oracle.
        sig_id = "1148cd8" if engine == "FECS" else "1149e90"
        raw_sig = (ROOT / f"analysis/lsf-580/{sig_id}.decoded").read_bytes()
        sig_owner = FALCON + 0x1000
        harness.uc.mem_write(sig_owner, struct.pack("<Q", 0xC800010001) + raw_sig)
        harness.uc.mem_write(FALCON + 0x3D8, bytes(harness.uc.mem_read(RESULT, 0x138)))
        harness.uc.mem_write(FALCON + 0x3F0, struct.pack("<Q", sig_owner))
        harness.uc.mem_write(FALCON + 0x608, struct.pack("<I", 2 if engine == "FECS" else 3))
        harness.uc.mem_write(FALCON + 0x650, struct.pack("<I", 1))
        harness.uc.mem_write(ACR + 0x392, b"\1")
        for owner, flag388, flag37f in ((0, 0, 0), (1, 1, 0), (7, 0, 1)):
            for lazy in (0, 1):
                harness.uc.mem_write(ACR + 0x388, bytes([flag388]))
                harness.uc.mem_write(ACR + 0x37F, bytes([flag37f]))
                harness.uc.mem_write(FALCON + 0x3A2, bytes([lazy]))
                harness.uc.mem_write(LSFM + 0x198, bytes(4))
                harness.uc.mem_write(LSFM + 0x1A0, bytes(8))
                harness.uc.mem_write(LSFM + 0x192, bytes(2))
                status = harness.call("_nv043182rm", [GPU, LSFM, FALCON])
                if status != 0:
                    raise SystemExit(f"_nv043182rm failed for {engine}: status={status:#x}")
                node = int.from_bytes(harness.uc.mem_read(LSFM + 0x1A0, 8), "little")
                if not node:
                    raise SystemExit(f"_nv043182rm produced null node for {engine}")
                entry_records.append(
                    {
                        "engine": engine,
                        "bootstrap_owner": owner,
                        "lazy": lazy,
                        "wpr": bytes(harness.uc.mem_read(node + 0x10, 24)).hex(),
                        "lsb": bytes(harness.uc.mem_read(node + 0x30, 240)).hex(),
                        "count": int.from_bytes(harness.uc.mem_read(LSFM + 0x192, 2), "little"),
                        "falcon_3a7": bytes(harness.uc.mem_read(FALCON + 0x3A7, 1)).hex(),
                        "falcon_3a5": bytes(harness.uc.mem_read(FALCON + 0x3A5, 1)).hex(),
                        "falcon_3aa": bytes(harness.uc.mem_read(FALCON + 0x3AA, 1)).hex(),
                    }
                )

    report = {
        "artifact_sha256": loaded["digest"],
        "actual_body": "043182",
        "actual_selected_callback": "LSFM118=043233 from006000",
        "scripted_prerequisites": [
            "028614 already-loaded-descriptor",
            "043197 actual Falcon resolver",
            "CPU allocation/free/copy/set",
            "process/system fixture",
            "diagnostics",
        ],
        "entry_records": entry_records,
        "physical_gpu_access": False,
        "signature_authenticated": False,
    }
    retain_json(ROOT / "reports/gpu-lsf-entry-oracle.json", report, opt.check)
    print(len(entry_records), "original entry header cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
