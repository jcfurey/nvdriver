#!/usr/bin/env python3
"""Observe original ACR WPR region allocation sequence in isolated private RAM."""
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
        description="Run or verify ACR region allocation oracle."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    acr = GPU + 0x810000
    regions = GPU + 0x820000
    descriptors = GPU + 0x830000
    events: list = []

    def on_custom(harness, emu, name):
        x86 = harness.x86
        if name == "descriptor_create_boundary":
            sp = emu.reg_read(x86.UC_X86_REG_RSP)
            args = [
                emu.reg_read(r)
                for r in (
                    x86.UC_X86_REG_RDX,
                    x86.UC_X86_REG_RCX,
                    x86.UC_X86_REG_R8,
                    x86.UC_X86_REG_R9,
                )
            ] + [int.from_bytes(emu.mem_read(sp + 8 + i * 8, 8), "little") for i in range(2)]
            target = descriptors + len(events) * 0x200
            emu.mem_write(emu.reg_read(x86.UC_X86_REG_RDI), struct.pack("<Q", target))
            events.append(["create", *args, target])
            harness.ret()
            return True
        if name == "backing_allocate_boundary":
            descriptor = emu.reg_read(x86.UC_X86_REG_RDI)
            usage = int.from_bytes(emu.mem_read(descriptor + 0xA0, 4), "little")
            events.append(["allocate", usage, descriptor])
            harness.ret()
            return True
        return False

    harness = OracleUnicornHarness(loaded, custom_handler=on_custom)
    harness.uc.mem_map(acr, 0x2000)
    harness.uc.mem_map(regions, 0x2000)
    harness.uc.mem_map(descriptors, 0x10000)
    harness.hooks[TEXT + harness.defined["_nv043694rm"]] = "descriptor_create_boundary"
    harness.hooks[TEXT + harness.defined["_nv043691rm"]] = "backing_allocate_boundary"

    cases = []
    for system_primary in (False, True):
        for shadow in (False, True):
            for backup in (False, True):
                events.clear()
                harness.uc.mem_write(acr, bytes(0x2000))
                harness.uc.mem_write(regions, bytes(0x2000))
                harness.uc.mem_write(acr + 0x398, struct.pack("<I", 1))
                harness.uc.mem_write(acr + 0x3A0, struct.pack("<Q", regions))
                harness.uc.mem_write(acr + 0x392, bytes([system_primary]))
                harness.uc.mem_write(acr + 0x386, bytes([shadow]))
                harness.uc.mem_write(acr + 0x529, bytes([backup]))
                harness.uc.mem_write(regions + 0x38 + 8, struct.pack("<II", 0x12345, 0x10000))
                status = harness.call("_nv016953rm", [GPU, acr])
                if status != 0:
                    raise SystemExit(f"Expected status 0 from _nv016953rm, got {status:#x}")
                primary = int.from_bytes(harness.uc.mem_read(regions + 0x38 + 0x18, 8), "little")
                secondary = int.from_bytes(harness.uc.mem_read(regions + 0x38 + 0x20, 8), "little")
                reserve = int.from_bytes(harness.uc.mem_read(regions + 0x38 + 0x28, 8), "little")
                cases.append(
                    {
                        "system_primary": system_primary,
                        "shadow": shadow,
                        "backup": backup,
                        "declared": 0x12345,
                        "alignment": 0x10000,
                        "events": list(events),
                        "primary": primary,
                        "secondary": secondary,
                        "reserve": reserve,
                    }
                )

    report = {
        "artifact_sha256": loaded["digest"],
        "cases": cases,
        "original_parent": "016953",
        "scripted_leaves": ["043694 descriptor creation", "043691 real backing allocation"],
        "physical_gpu_access": False,
        "original_gpu_ready": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-acr-region-allocate-oracle.json",
        report,
        opt.check,
        "ACR region allocation oracle report",
    )
    print(len(cases), "original region allocation cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
