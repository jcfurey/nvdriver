#!/usr/bin/env python3
"""Original PCI-ROM getter/comparison and formatted reader in isolated RAM."""

from __future__ import annotations

import argparse
import itertools
from pathlib import Path
import struct
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _pf_board_oracle_elf import (
    DIGEST,
    ROOT,
    discover_rm_object,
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
NAMES = ["_nv030207rm", "_nv060058rm", "_nv060179rm", "_nv000068rm", "_nv000069rm", "_nv000070rm"]


def link_text(parsed: dict) -> tuple[bytearray, bytes, int]:
    symbols = parsed["symbols"]
    syms = parsed["defined"]
    text = bytearray(parsed["section_bytes"](".text"))
    rodata = parsed["section_bytes"](".rodata")
    tx = parsed["section_index"](".text")
    rd = parsed["section_index"](".rodata")
    spans = [(syms[n]["st_value"], syms[n]["st_size"]) for n in NAMES]
    getter_return_pc = None

    for off, sym_idx, r_type, addend in parsed["iter_relocations"](".rela.text"):
        if not any(a <= off < a + size for a, size in spans):
            continue
        sym = symbols[sym_idx]
        require(sym["st_shndx"] in (tx, rd), f"unexpected section {(sym['name'], sym['st_shndx'])}")
        value = (TEXT if sym["st_shndx"] == tx else RODATA) + sym["st_value"] + addend
        if r_type == 2:
            if value == TEXT + syms["_nv060058rm"]["st_value"] - 4:
                getter_return_pc = TEXT + off + 4
            value -= TEXT + off
        else:
            require(r_type == 11, f"unexpected relocation type {r_type}")
        struct.pack_into("<i", text, off, value)
    require(getter_return_pc is not None, "could not locate _nv060058rm call return PC")
    return text, rodata, getter_return_pc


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
    text, rodata, getter_return_pc = link_text(parsed)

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

    trace: list[int] = []
    getter_result: dict[str, int] = {}
    addr_gpu_ret = (address("_nv049086rm"), address("_nv005245rm"))
    addr_memset = address("_nv052705rm")
    addr_logs = (address("_nv047869rm"), address("_nv046745rm"))
    addr_read = address("_nv060179rm")

    def hook(emu, pc, _size, _user):
        if pc == getter_return_pc:
            getter_result["value"] = emu.reg_read(x86.UC_X86_REG_RAX) & 0xFFFF
        elif pc in addr_gpu_ret:
            ret(DATA)
        elif pc == addr_memset:
            dst = emu.reg_read(x86.UC_X86_REG_RDI)
            value = emu.reg_read(x86.UC_X86_REG_RSI) & 255
            count = emu.reg_read(x86.UC_X86_REG_RDX)
            require(count <= 4, f"unexpected memset count {count}")
            emu.mem_write(dst, bytes([value]) * count)
            ret(dst)
        elif pc in addr_logs:
            ret(0)
        elif pc == addr_read:
            trace.append(emu.reg_read(x86.UC_X86_REG_RDX) & 0xFFFFFFFF)

    uc.hook_add(unicorn.UC_HOOK_CODE, hook)

    def image(length: int, pointer: int, device: int) -> bytearray:
        b = bytearray([0xA5]) * length
        for offset, value in ((6, 0x4242), (0x18, pointer), (pointer + 6, device)):
            if offset + 2 <= len(b):
                struct.pack_into("<H", b, offset, value)
        return b

    rows = []
    for primary, fallback, pointer, device, pci in itertools.product(
        [-1, 0, 8, 25, 26, 32, 64, 0x10008],
        [-1, 64],
        [0, 0x10, 0x20, 0xFFFF],
        [0, 0x1DB5, 0xFFFF],
        [0, 0x1F8, 0xFFFF],
    ):
        if primary < 0 and fallback < 0:
            continue
        uc.mem_write(DATA, bytes(0x40000))
        uc.mem_write(DATA + 0x100000, bytes(0x10008))
        uc.mem_write(DATA + 0x200000, bytes(0x10008))
        trace.clear()
        getter_result.clear()
        uc.mem_write(DATA + 0xCEE, struct.pack("<H", pci))
        uc.mem_write(DATA + 0x10000 + 0x50, b"\x00")
        for length, object_offset, data_offset, base_field, len_field, gpu_field in (
            (primary, 0x20000, 0x100000, 0x2E8, 0x2F0, 0x20C8),
            (fallback, 0x30000, 0x200000, 0x130, 0x138, 0x20D0),
        ):
            if length >= 0:
                w64(DATA + gpu_field, DATA + object_offset)
                w64(DATA + object_offset + base_field, DATA + data_offset)
                w32(DATA + object_offset + len_field, length)
                if length:
                    uc.mem_write(DATA + data_offset, bytes(image(length, pointer, device)))
        uc.reg_write(x86.UC_X86_REG_RDI, DATA)
        uc.reg_write(x86.UC_X86_REG_RSI, DATA + 0x10000)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFF8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFF8, STOP)
        uc.emu_start(address("_nv030207rm"), STOP, count=10000)
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, "_nv030207rm did not reach STOP")
        require(len(trace) == 2 and trace[0] == 0x18, f"unexpected PCI-ROM read trace {trace}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        rows.append(
            {
                "primary": primary,
                "fallback": fallback,
                "pointer": pointer,
                "device": device,
                "pci": pci,
                "status": status,
                "rom_device": getter_result["value"],
                "second_offset": trace[1],
            }
        )

    lines = [
        "// Original .text comparison/getter/format-reader oracle; no native/hardware execution.",
        "const PCIROM_CASES: &[Case] = &[",
    ]
    for c in rows:
        lines.append("Case { " + ", ".join(f"{k}: {v}" for k, v in c.items()) + " },")
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/pf_pcirom_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF PCI-ROM Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions_executed": NAMES,
        "cases": len(rows),
        "format": "original .rodata w\\0 string and original format w parser",
        "interceptions": [
            "NVOC ancestor/typecast resolve already-owned GPU",
            "pure memset zero-fill",
            "logging callbacks",
        ],
        "excluded": [
            "Missing images or VBIOS+50 disabled leave original getter scratch uninitialized; no deterministic parity assertion for these states."
        ],
        "rows": rows,
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-pcirom-oracle.json",
        report,
        options.check,
        "PF PCI-ROM JSON report",
    )
    print(len(rows), "original PCI-ROM instruction cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
