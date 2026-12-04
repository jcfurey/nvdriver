#!/usr/bin/env python3
"""Original BIT table B/i version policy and formatted reader in isolated RAM."""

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
NAMES = ["_nv000891rm", "_nv060179rm", "_nv000068rm", "_nv000069rm", "_nv000070rm"]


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

    base = [1024, 32, 12, 8, 2, 0, 0x12340001, 0x12340002, 1, 1, 256, 384, 0]
    specs = []
    for entrybytes in (0, 5, 6, 7, 8, 12):
        for count in (0, 1, 2):
            for order in (0, 1):
                for mismatch in (0, 1):
                    c = base.copy()
                    c[3] = entrybytes
                    c[4] = count
                    c[5] = order
                    c[7] ^= mismatch << 16
                    specs.append(c)
    for index, values in (
        (0, [0, 32, 43, 44, 55, 56, 64, 256, 277, 278, 394, 395, 1024]),
        (1, [0, 17]),
        (2, [0, 12, 16]),
        (5, [2, 3, 4]),
        (8, [0, 2, 3, 255]),
        (9, [0, 2, 3, 255]),
        (10, [1000, 65535]),
        (11, [1000, 65535]),
        (12, [1]),
    ):
        for value in values:
            c = base.copy()
            c[index] = value
            specs.append(c)
    for order in (0, 1, 2, 3, 4):
        c = base.copy()
        c[4] = 3
        c[5] = order
        specs.append(c)

    rows = []
    for spec in specs:
        (
            declared,
            table,
            headerbytes,
            entrybytes,
            count,
            order,
            bversion,
            iversion,
            btoken,
            itoken,
            boff,
            ioff,
            disabled,
        ) = spec
        data = bytearray(1024)
        data[table + 8 : table + 11] = bytes([headerbytes, entrybytes, count])
        ids = (
            [0x42, 0x69, 0x42]
            if order == 0
            else [0x69, 0x42, 0x69]
            if order == 1
            else [0x78, 0x79, 0x42]
            if order == 2
            else [0x42, 0x42, 0x42]
            if order == 3
            else [0x42, 0x69, 0x42]
        )
        for index in range(count):
            position = table + headerbytes + entrybytes * index
            ident = ids[index]
            version = btoken if ident == 0x42 else itoken
            pointer = boff if ident == 0x42 else ioff
            data[position : position + 4] = bytes([ident, version, 22 if ident == 0x42 else 11, 0])
            if entrybytes < 8:
                struct.pack_into("<H", data, position + 4, pointer & 0xFFFF)
            else:
                struct.pack_into("<I", data, position + 4, pointer)
        if boff + 22 <= len(data):
            struct.pack_into("<I", data, boff, bversion)
        if ioff + 11 <= len(data):
            struct.pack_into("<I", data, ioff, iversion)
        uc.mem_write(DATA, bytes(0x40000))
        uc.mem_write(DATA + 0x100000, bytes(data))
        vbios = DATA + 0x20000
        w64(DATA + 0x20C8, vbios)
        w64(vbios + 0x2E8, DATA + 0x100000)
        w32(vbios + 0x2F0, declared)
        uc.mem_write(vbios + 0x50, bytes([disabled]))
        uc.reg_write(x86.UC_X86_REG_RDI, vbios)
        uc.reg_write(x86.UC_X86_REG_RSI, table)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFE8, STOP)
        uc.emu_start(address("_nv000891rm"), STOP, count=100000)
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"_nv000891rm did not reach STOP for {spec}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        require(
            bytes(uc.mem_read(DATA + 0x100000, len(data))) == bytes(data),
            f"image mutated for {spec}",
        )
        rows.append({"spec": spec, "status": status})

    lines = [
        "// Original BIT table B/i policy and complete formatted reader.",
        "const VERSION_CASES: &[VersionCase] = &[",
    ]
    for c in rows:
        lines.append(f"VersionCase {{ spec: {c['spec']}, status: {c['status']} }},")
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/rom_bit_version_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF ROM BIT version Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "interceptions": ["already-owned NVOC ancestor/typecast", "pure memset", "logs"],
        "rows": rows,
        "limits": [
            "No native/hardware calls",
            "Image bytes verified unchanged after every original check",
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-bit-version-oracle.json",
        report,
        options.check,
        "PF ROM BIT version JSON report",
    )
    print(len(rows), "original BIT B/i policy cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
