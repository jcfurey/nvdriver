#!/usr/bin/env python3
"""Recover selected ACR payload getter bindings from original setters in private RAM."""
import argparse
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _acr_elf_harness import (  # noqa: E402
    GPU,
    TEXT,
    AcrUnicornHarness,
    discover_rm_object,
    load_relocated_rm_object,
    write_or_check_json,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Recover or verify ACR selected bindings report."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    harness = AcrUnicornHarness(loaded, heap_size=0x20000, step_limit=1000000)

    acr = GPU + 0x30000
    selector = GPU + 0x40000
    harness.uc.mem_map(acr, 0x2000)
    harness.uc.mem_map(selector, 4096)
    harness.uc.mem_write(selector + 0x10, struct.pack("<H", 0x23))
    harness.uc.mem_write(selector + 0x30, struct.pack("<H", 2))
    harness.call("_nv005947rm", [acr, selector])
    harness.call("_nv005809rm", [acr, selector, selector + 0x20])

    rows = []
    text_size = harness.sizes[".text"]
    for offset in range(0x100, 0x378, 8):
        value = int.from_bytes(harness.uc.mem_read(acr + offset, 8), "little")
        rows.append(
            {
                "offset": offset,
                "name": harness.funcs.get(value),
                "address": hex(value - TEXT + 0x0616F810)
                if TEXT <= value < TEXT + text_size
                else hex(value),
            }
        )
    pmu = GPU + 0x50000
    harness.uc.mem_map(pmu, 0x2000)
    harness.call("_nv006035rm", [pmu, selector])
    debug_method = int.from_bytes(harness.uc.mem_read(pmu + 0x3D8, 8), "little")
    if harness.funcs.get(debug_method) != "_nv052308rm":
        raise SystemExit(
            f"Unexpected PMU+0x3d8 debug method: {harness.funcs.get(debug_method)!r}"
        )

    fields_hex = bytes(harness.uc.mem_read(acr + 0x378, 0x20)).hex()
    report = {
        "artifact_sha256": loaded["digest"],
        "chip_hal": 35,
        "rm_hal": 2,
        "pmu_setter": "006035",
        "pmu_3d8": harness.funcs.get(debug_method),
        "methods": rows,
        "fields_378_398": fields_hex,
        "physical_gpu_access": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-acr-selected-bindings.json",
        report,
        opt.check,
        "ACR selected bindings report",
    )
    for row in rows:
        print(hex(row["offset"]), row["name"], row["address"])
    print("fields", fields_hex)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
