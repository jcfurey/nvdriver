#!/usr/bin/env python3
"""Recover selected FECS/GPCCS LSF bindings from original setters in private RAM."""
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
        description="Recover or verify LSF selected bindings report."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    harness = AcrUnicornHarness(loaded, heap_size=0x20000, step_limit=1000000)

    obj = GPU + 0x810000
    selector = GPU + 0x820000
    harness.uc.mem_map(obj, 0x3000)
    harness.uc.mem_map(selector, 4096)
    harness.uc.mem_write(selector + 0x10, struct.pack("<H", 35))

    results = []
    for engine, setter, initializer in (
        ("FECS", "_nv005875rm", "_nv005777rm"),
        ("GPCCS", "_nv005879rm", "_nv005781rm"),
    ):
        harness.uc.mem_write(obj, bytes(0x3000))
        harness.call(setter, [obj, selector])
        harness.call(initializer, [obj, selector])
        rows = []
        for off in range(0x70, 0x1C8, 8):
            value = int.from_bytes(harness.uc.mem_read(obj + off, 8), "little")
            rows.append(
                {
                    "offset": off,
                    "method": harness.funcs.get(value),
                    "mapped": hex(value - TEXT + 0x0616F810) if value else "0",
                }
            )
        results.append(
            {
                "engine": engine,
                "setter": setter,
                "initializer": initializer,
                "selector10_chipHAL": 35,
                "selector12": 0,
                "methods": rows,
                "properties_1c8_220": bytes(harness.uc.mem_read(obj + 0x1C8, 0x58)).hex(),
            }
        )

    report = {
        "artifact_sha256": loaded["digest"],
        "records": results,
        "physical_gpu_access": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-lsf-selected-bindings.json",
        report,
        opt.check,
        "LSF selected bindings report",
    )
    for result in results:
        print(
            result["engine"],
            [r for r in result["methods"] if 0x130 <= r["offset"] <= 0x1A0],
            result["properties_1c8_220"],
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
