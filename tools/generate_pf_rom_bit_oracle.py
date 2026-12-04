#!/usr/bin/env python3
"""Original BIT scan/checksum and formatted reader in isolated RAM."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _pf_rom_bit_dcb_elf import (
    DIGEST,
    ROOT,
    discover_rm_object,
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
NAMES = ["_nv000892rm", "_nv000890rm", "_nv060166rm", "_nv060179rm", "_nv000068rm", "_nv000069rm", "_nv000070rm"]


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
    options = build_parser().parse_args(argv)
    unicorn, x86 = require_unicorn()

    rm_object = discover_rm_object(options.rm_object)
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

    addr_gpu_ret = (address("_nv049086rm"), address("_nv005245rm"))
    addr_memset = address("_nv052705rm")
    addr_logs = (address("_nv047869rm"), address("_nv047868rm"), address("_nv046745rm"))

    def hook(emu, pc, _size, _user):
        if pc in addr_gpu_ret:
            ret(DATA)
        elif pc == addr_memset:
            dst = emu.reg_read(x86.UC_X86_REG_RDI)
            value = emu.reg_read(x86.UC_X86_REG_RSI) & 255
            count = emu.reg_read(x86.UC_X86_REG_RDX)
            emu.mem_write(dst, bytes([value]) * count)
            ret(dst)
        elif pc in addr_logs:
            ret(0)

    uc.hook_add(unicorn.UC_HOOK_CODE, hook)

    def image(spec: list[int]) -> bytearray:
        size, pos, good, length, existing, second = spec
        data = bytearray([0x11] * 512)
        for p, valid in ((pos, good), (second, 1)):
            if p == 0xFFFFFFFF:
                continue
            data[p : p + 6] = bytes([0xFF, 0xB8, 0x42, 0x49, 0x54, 0])
            data[p + 8] = length
            if length >= 7:
                data[p + 6] = 0
                data[p + 6] = (-sum(data[p : p + length]) + (0 if valid else 1)) & 255
        return data

    specs = []
    for size in (3, 4, 6, 9, 16, 32, 64, 128):
        for pos in (0, 1, 8, 32, 0xFFFFFFFF):
            for good in (0, 1):
                for length in (0, 8, 9, 10):
                    specs.append([size, pos, good, length, 0, 0xFFFFFFFF])
    for size in (3, 6, 32, 64):
        for pos in (0, 1, 0xFFFFFFFF):
            for existing in (0, 4, 99):
                specs.append([size, pos, 1, 10, existing, 0xFFFFFFFF])
    for pos in (0, 1, 8):
        for good in (0, 1):
            specs.append([128, pos, good, 10, 0, 64])

    rows = []
    for spec in specs:
        size, _pos, _good, _length, existing, _second = spec
        data = image(spec)
        uc.mem_write(DATA, bytes(0x40000))
        uc.mem_write(DATA + 0x100000, bytes(data))
        vbios = DATA + 0x20000
        w64(DATA + 0x20C8, vbios)
        w64(vbios + 0x2E8, DATA + 0x100000)
        w32(vbios + 0x2F0, size)
        w32(vbios + 0x2F8, existing)
        uc.reg_write(x86.UC_X86_REG_RDI, vbios)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFE8, STOP)
        uc.emu_start(address("_nv000892rm"), STOP, count=100000)
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"_nv000892rm did not reach STOP for {spec}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        offset = struct.unpack("<I", uc.mem_read(vbios + 0x2F8, 4))[0]
        rows.append({"spec": spec, "status": status, "offset": offset})

    lines = [
        "// Original BIT scan/checksum and complete formatted reader.",
        "const BIT_CASES: &[Case] = &[",
    ]
    for c in rows:
        lines.append(f"Case {{ spec: {c['spec']}, status: {c['status']}, offset: {c['offset']} }},")
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/rom_bit_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF ROM BIT Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "interceptions": ["already-owned NVOC ancestor/typecast", "pure memset", "logs"],
        "rows": rows,
        "limits": [
            "No native or hardware calls",
            "Unsigned-loop-bound underflow lengths<3 excluded and rejected by Rust",
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-bit-oracle.json",
        report,
        options.check,
        "PF ROM BIT JSON report",
    )
    print(len(rows), "original BIT discovery cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
