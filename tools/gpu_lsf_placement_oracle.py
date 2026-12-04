#!/usr/bin/env python3
"""Generate or verify original LSF placement & ACR request (_nv043236rm) vectors in private RAM."""
import argparse
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _lsf_oracle_elf import (  # noqa: E402
    ACR,
    ENGINE,
    ENGINE_SPECS,
    FALCON,
    GPU,
    LSFM,
    OBJECT,
    RESULT,
    SELECTOR,
    STUB,
    TEXT,
    LsfUnicornHarness,
    discover_rm_object,
    load_relocated_rm_object,
    retain_json,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or verify LSF placement and ACR request oracle."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))

    def on_custom(harness, emu, name):
        if name in (
            "preloaded_falcon_descriptor",
            "no_associated_owner",
            "already_constructed_clients",
            "zero_shared_size",
        ):
            harness.ret()
            return True
        if name == "enumeration_done":
            harness.ret(0x57)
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
    nodes = []

    for engine, setter, initializer, body, code_region, data_region in ENGINE_SPECS:
        harness.run_engine_image(
            engine, setter, initializer, body, code_region, data_region, netlist, out_dir, opt.check
        )
        sig_id = "1148cd8" if engine == "FECS" else "1149e90"
        raw_sig = (ROOT / f"analysis/lsf-580/{sig_id}.decoded").read_bytes()
        sig_owner = FALCON + 0x1000
        harness.uc.mem_write(sig_owner, struct.pack("<Q", 0xC800010001) + raw_sig)
        harness.uc.mem_write(FALCON + 0x3D8, bytes(harness.uc.mem_read(RESULT, 0x138)))
        harness.uc.mem_write(FALCON + 0x3F0, struct.pack("<Q", sig_owner))
        harness.uc.mem_write(FALCON + 0x608, struct.pack("<I", 2 if engine == "FECS" else 3))
        harness.uc.mem_write(FALCON + 0x650, struct.pack("<I", 1))
        harness.uc.mem_write(ACR + 0x392, b"\1")
        node = 0
        for _owner, flag388, flag37f in ((0, 0, 0), (1, 1, 0), (7, 0, 1)):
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
        nodes.append(node)

    # Scope: original 043236 over actual 043182-preconstructed client nodes.
    harness.hooks[TEXT + harness.defined["_nv030464rm"]] = "enumeration_done"
    harness.hooks[TEXT + harness.defined["_nv005245rm"]] = "no_associated_owner"
    harness.hooks[TEXT + harness.defined["_nv043182rm"]] = "already_constructed_clients"
    harness.hooks[STUB + 0x9000] = "zero_shared_size"
    harness.uc.mem_write(ACR + 0x1A8, struct.pack("<Q", STUB + 0x9000))
    harness.uc.mem_write(ENGINE + 0x200, struct.pack("<Q", OBJECT + 0x1800))
    harness.uc.mem_write(OBJECT + 0x1818, struct.pack("<Q", FALCON))
    harness.uc.mem_write(FALCON + 0x5D8, struct.pack("<Q", ENGINE + 0x1000))
    harness.uc.mem_write(GPU + 0x2120, struct.pack("<Q", ENGINE))
    harness.uc.mem_write(GPU + 0x2308, bytes(8))

    placement_records = []
    for order in (nodes, nodes[::-1]):
        for acr392 in (0, 1):
            for flag387 in (0, 1):
                for i, node in enumerate(order):
                    harness.uc.mem_write(
                        node, struct.pack("<Q", order[i + 1] if i + 1 < len(order) else 0)
                    )
                harness.uc.mem_write(LSFM + 0x1A0, struct.pack("<Q", order[0]))
                harness.uc.mem_write(LSFM + 0x192, struct.pack("<H", len(order)))
                harness.uc.mem_write(LSFM + 0x1B0, bytes(2))
                harness.uc.mem_write(LSFM + 0x1B8, bytes(8))
                harness.uc.mem_write(ACR + 0x392, bytes([acr392]))
                harness.uc.mem_write(ACR + 0x387, bytes([flag387]))
                harness.uc.mem_write(ACR + 0x3A8, bytes(8))
                status = harness.call("_nv043236rm", [GPU, LSFM])
                if status != 0:
                    raise SystemExit(f"_nv043236rm failed: status={status:#x}")
                request = int.from_bytes(harness.uc.mem_read(ACR + 0x3A8, 8), "little")
                placement_records.append(
                    {
                        "order": ["FECS" if n == nodes[0] else "GPCCS" for n in order],
                        "acr392": acr392,
                        "acr387": flag387,
                        "total_bytes": int.from_bytes(harness.uc.mem_read(LSFM + 0x194, 4), "little"),
                        "nodes": [
                            {
                                "wpr": bytes(harness.uc.mem_read(n + 0x10, 24)).hex(),
                                "lsb": bytes(harness.uc.mem_read(n + 0x30, 240)).hex(),
                            }
                            for n in order
                        ],
                        "request": bytes(harness.uc.mem_read(request + 8, 48)).hex(),
                    }
                )

    report = {
        "actual_body": "043236 plus016949",
        "scripted_prerequisites": [
            "preconstructed043182 nodes",
            "no additional enumeration or association",
            "zero actual shared counts supplied by fixture",
            "resolved Falcon lookup",
            "CPU allocation/context/diagnostics",
        ],
        "placement_records": placement_records,
        "physical_gpu_access": False,
    }
    retain_json(ROOT / "reports/gpu-lsf-placement-oracle.json", report, opt.check)
    print(len(placement_records), "original placement and ACR request cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
