#!/usr/bin/env python3
"""Run or verify original Falcon IMEM load (_nv028523rm) vectors in isolated private RAM."""
import argparse
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _falcon_acr_oracle_elf import (  # noqa: E402
    GPU,
    TEXT,
    OracleUnicornHarness,
    discover_rm_object,
    load_relocated_rm_object,
    write_or_check_json,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or verify Falcon IMEM load oracle."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    events: list = []

    def on_custom(harness, emu, name):
        x86 = harness.x86
        if name == "relative_write":
            events.append(
                [
                    emu.reg_read(x86.UC_X86_REG_RDX) & 0xFFFFFFFF,
                    emu.reg_read(x86.UC_X86_REG_RCX) & 0xFFFFFFFF,
                ]
            )
            harness.ret()
            return True
        return False

    harness = OracleUnicornHarness(
        loaded,
        heap_size=0x20000,
        hook_free_and_ctx=False,
        step_limit=1000000,
        custom_handler=on_custom,
    )

    falcon = GPU + 0x810000
    selector = GPU + 0x820000
    harness.uc.mem_map(falcon, 0x2000)
    harness.uc.mem_map(selector, 4096)
    harness.uc.mem_write(selector + 0x10, struct.pack("<H", 35))
    harness.uc.mem_write(selector + 0x30, struct.pack("<H", 2))
    harness.call("_nv005876rm", [falcon, selector])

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
    bindings_report = {
        "chipHAL": 35,
        "setter": "005876",
        "methods": rows,
        "physical_gpu_access": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-acr-falcon-bindings.json",
        bindings_report,
        opt.check,
        "ACR Falcon bindings report",
    )
    print([r for r in rows if r["offset"] == 0x248])

    harness.hooks[TEXT + harness.defined["_nv028674rm"]] = "relative_write"
    source = GPU + 0x830000
    harness.uc.mem_map(source, 4096)
    payload = bytes((i * 37 + 3) & 255 for i in range(2048))
    harness.uc.mem_write(source, payload)

    vectors = []
    for destination in (0, 4, 0xFFFC, 0x12340000):
        for size in (4, 255, 256, 257, 512, 768):
            for secure in (0, 1):
                for port in (0, 1):
                    events.clear()
                    harness.call(
                        "_nv028523rm", [GPU, falcon, destination, source, size, secure, 0xFD00, port]
                    )
                    vectors.append(
                        {
                            "destination": destination,
                            "bytes": size,
                            "secure": secure,
                            "tag": 0xFD00,
                            "port": port,
                            "writes": list(events),
                        }
                    )

    imem_report = {
        "artifact_sha256": loaded["digest"],
        "original_body": "028523",
        "selected_mask": "028579",
        "cases": vectors,
        "physical_gpu_access": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-falcon-imem-oracle.json",
        imem_report,
        opt.check,
        "Falcon IMEM oracle report",
    )
    print(len(vectors), "IMEM cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
