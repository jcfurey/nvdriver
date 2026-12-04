#!/usr/bin/env python3
"""Recover selected ACR SEC2 getter bindings from original setters in private RAM."""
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
        description="Recover or verify ACR SEC2 bindings report."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    harness = AcrUnicornHarness(loaded, heap_size=0x20000, step_limit=1000000)

    falcon = GPU + 0x810000
    selector = GPU + 0x820000
    harness.uc.mem_map(falcon, 0x2000)
    harness.uc.mem_map(selector, 4096)
    harness.uc.mem_write(selector + 0x10, struct.pack("<H", 35))
    harness.uc.mem_write(selector + 0x30, struct.pack("<H", 2))
    harness.call("_nv006010rm", [falcon, selector, selector + 0x20])

    rows = []
    for off in range(0x60, 0x540, 8):
        value = int.from_bytes(harness.uc.mem_read(falcon + off, 8), "little")
        rows.append(
            {
                "offset": off,
                "method": harness.funcs.get(value),
                "mapped": hex(value - TEXT + 0x0616F810),
            }
        )
    report = {
        "chipHAL": 35,
        "setter": "006010",
        "methods": rows,
        "physical_gpu_access": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-acr-sec2-bindings.json",
        report,
        opt.check,
        "ACR SEC2 bindings report",
    )
    print([r for r in rows if r["offset"] == 0x3A0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
