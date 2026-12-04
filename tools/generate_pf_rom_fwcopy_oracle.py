#!/usr/bin/env python3
"""Original FW security copy wrapper and placement policy in isolated RAM."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _pf_rom_tail_prom_elf import (
    DIGEST,
    ROOT,
    discover_rm_object,
    fnv64,
    link_rom_functions,
    parse_elf64_rm_object,
    require,
    require_unicorn,
    write_or_check_json,
    write_or_check_text,
)

TEXT = 0x10000000
DATA = 0x30000000
STACK = 0x40000000
RODATA = 0x50000000
STOP = 0x60000000
NAMES = ["_nv059886rm", "_nv043742rm"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--check",
        action="store_true",
        help="Verify Rust vectors and JSON report without modifying files.",
    )
    p.add_argument(
        "--rm-object",
        default=None,
        help="Path to 580.178.04 nv-kernel.o_binary (overrides auto-discovery).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    unicorn, x86 = require_unicorn()

    rm_object = discover_rm_object(args.rm_object)
    parsed = parse_elf64_rm_object(rm_object)
    syms = parsed["defined"]
    text, rodata = link_rom_functions(
        parsed, NAMES, text_base=TEXT, rodata_base=RODATA, thunk_rax_addr=STOP + 0x100
    )

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(TEXT, (len(text) + 4095) & ~4095)
    uc.mem_write(TEXT, bytes(text))
    uc.mem_map(RODATA, (len(rodata) + 4095) & ~4095)
    uc.mem_write(RODATA, rodata)
    uc.mem_map(DATA, 0x400000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_map(STOP, 4096)

    def address(n: str) -> int:
        return TEXT + syms[n]["st_value"]

    def w32(a: int, v: int) -> None:
        uc.mem_write(a, struct.pack("<I", v))

    def w64(a: int, v: int) -> None:
        uc.mem_write(a, struct.pack("<Q", v))

    def ret(value: int) -> None:
        rsp = uc.reg_read(x86.UC_X86_REG_RSP)
        rip = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(x86.UC_X86_REG_RAX, value)
        uc.reg_write(x86.UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(x86.UC_X86_REG_RIP, rip)

    descriptor = DATA + 0x10000
    target = DATA + 0x20000
    st = {
        "trace": [],
        "failure": 0,
        "failure_status": 0,
        "create_spec": None,
        "map_spec": None,
        "size": 0,
    }
    addr_create = address("_nv043694rm")
    addr_alloc = address("_nv043691rm")
    addr_map = address("_nv043741rm")
    addr_copy = address("_nv052695rm")
    addr_unmap = address("_nv043775rm")
    addr_free = address("_nv043704rm")
    addr_destroy = address("_nv043699rm")

    def hook(emu, pc, _n, _user):
        if pc == addr_create:
            st["trace"].append(1)
            rsp = emu.reg_read(x86.UC_X86_REG_RSP)
            cache = struct.unpack("<Q", emu.mem_read(rsp + 8, 8))[0]
            flags = struct.unpack("<Q", emu.mem_read(rsp + 16, 8))[0]
            st["create_spec"] = [
                emu.reg_read(x86.UC_X86_REG_RDX),
                emu.reg_read(x86.UC_X86_REG_RCX),
                emu.reg_read(x86.UC_X86_REG_R8),
                emu.reg_read(x86.UC_X86_REG_R9),
                cache,
                flags,
            ]
            if st["failure"] == 1 or st["size"] == 0:
                ret(st["failure_status"] if st["failure"] == 1 else 0x1F)
            else:
                emu.mem_write(descriptor, bytes(0x180))
                w64(emu.reg_read(x86.UC_X86_REG_RDI), descriptor)
                ret(0)
        elif pc == addr_alloc:
            st["trace"].append(2)
            require(
                struct.unpack("<I", emu.mem_read(descriptor + 0xA0, 4))[0] == 0x3D,
                "unexpected descriptor tag before allocate",
            )
            ret(st["failure_status"] if st["failure"] == 2 else 0)
        elif pc == addr_map:
            st["trace"].append(3)
            st["map_spec"] = [
                emu.reg_read(x86.UC_X86_REG_RSI),
                emu.reg_read(x86.UC_X86_REG_RDX),
                emu.reg_read(x86.UC_X86_REG_RCX),
                emu.reg_read(x86.UC_X86_REG_R8),
            ]
            if st["failure"] == 3:
                ret(st["failure_status"])
            else:
                w64(emu.reg_read(x86.UC_X86_REG_R9), target)
                rsp = emu.reg_read(x86.UC_X86_REG_RSP)
                w64(struct.unpack("<Q", emu.mem_read(rsp + 8, 8))[0], 0x314159)
                ret(0)
        elif pc == addr_copy:
            st["trace"].append(4)
            require(emu.reg_read(x86.UC_X86_REG_RDI) == target, "unexpected copy dst")
            count = emu.reg_read(x86.UC_X86_REG_RCX)
            require(
                count == st["size"] and emu.reg_read(x86.UC_X86_REG_RSI) == st["size"],
                "unexpected copy size",
            )
            emu.mem_write(target, bytes(emu.mem_read(emu.reg_read(x86.UC_X86_REG_RDX), count)))
            ret(0)
        elif pc == addr_unmap:
            st["trace"].append(5)
            require(
                emu.reg_read(x86.UC_X86_REG_RDI) == descriptor
                and emu.reg_read(x86.UC_X86_REG_RSI) == 1
                and emu.reg_read(x86.UC_X86_REG_RDX) == target
                and emu.reg_read(x86.UC_X86_REG_RCX) == 0x314159,
                "unexpected unmap arguments",
            )
            ret(0)
        elif pc == addr_free:
            st["trace"].append(6)
            ret(0)
        elif pc == addr_destroy:
            st["trace"].append(7)
            ret(0)

    uc.hook_add(unicorn.UC_HOOK_CODE, hook)

    specs = []
    for route in range(4):
        for size in (0, 1, 15, 16, 513):
            for failure in range(4):
                specs.append([route << 4, size, 1, 0, failure, 0x51])
    for route in range(4):
        for image in (0, 1):
            for failure in range(4):
                specs.append([(route << 4) | 0xA5A5000F, 513, image, 1, failure, 0x1F])
    for route in range(4):
        specs.append([route << 4, 16, 0, 0, 0, 0x51])

    rows = []
    for spec in specs:
        field, size, image, existing, failure, failure_status = spec
        st["size"] = size
        st["failure"] = failure
        st["failure_status"] = failure_status
        st["trace"].clear()
        st["create_spec"] = None
        st["map_spec"] = None
        uc.mem_write(DATA, bytes(0x40000))
        data = bytes((i * 7 + 3) & 255 for i in range(size))
        uc.mem_write(DATA + 0x100000, data)
        vbios = DATA + 0x30000
        w32(DATA + 0x530C, field)
        w64(vbios + 0x2E8, DATA + 0x100000 if image else 0)
        w32(vbios + 0x2F0, size)
        w64(vbios + 0x1720, descriptor if existing else 0)
        w32(descriptor + 0xA0, 0x3D)
        uc.mem_write(target, bytes([0x5A]) * 16)
        uc.reg_write(x86.UC_X86_REG_RDI, DATA)
        uc.reg_write(x86.UC_X86_REG_RSI, vbios)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFE8, STOP)
        uc.emu_start(address("_nv059886rm"), STOP, count=20000)
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"_nv059886rm did not reach STOP for {spec}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        present = struct.unpack("<Q", uc.mem_read(vbios + 0x1720, 8))[0] != 0
        tag = struct.unpack("<I", uc.mem_read(descriptor + 0xA0, 4))[0] if present else 0
        content = bytes(uc.mem_read(target, 16 if existing else size)) if present else b""
        rows.append(
            {
                "spec": spec,
                "status": status,
                "present": present,
                "tag": tag,
                "digest": fnv64(content),
                "trace": list(st["trace"]),
                "create": st["create_spec"],
                "map": st["map_spec"],
            }
        )

    lines = [
        "// Original FWsecurity copy wrapper and placement policy; OS descriptor operations supplied.",
        "const FW_CASES: &[Case] = &[",
    ]
    for c in rows:
        padded_trace = c["trace"] + [0] * (7 - len(c["trace"]))
        lines.append(
            f"Case {{ spec: {c['spec']}, status: {c['status']}, present: {str(c['present']).lower()}, "
            f"tag: {c['tag']}, digest: {c['digest']}, count: {len(c['trace'])}, trace: {padded_trace}, "
            f"create: {c['create'] or [0] * 6}, mapping: {c['map'] or [0] * 4} }},"
        )
    lines.append("];")
    vector_path = ROOT / "src/nvidia/src/gpu/rom_fw_vectors.rs"
    write_or_check_text(
        vector_path, "\n".join(lines) + "\n", args.check, "PF ROM fwcopy Rust vectors"
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "interceptions": [
            "narrow descriptorcreate/allocate/map/copy/unmap/free/destroy; exactarguments/order observed"
        ],
        "rows": rows,
        "limits": [
            "No native/hardware access",
            "Allocator internals are not emulated; actual Linuxphysical/cache service validated separately",
            "Cleanupfailure extension not a deterministic originalcase",
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-fwcopy-oracle.json",
        report,
        args.check,
        "PF ROM fwcopy JSON report",
    )
    print(len(rows), "original FWsecurity copy cases")
    if args.check:
        print("Rust vectors match:", vector_path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
