#!/usr/bin/env python3
"""Original ROM prefix normalizer + NVGI locator + CPU image reader in isolated RAM."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _pf_rom_xform_elf import (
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
NAMES = ["_nv016399rm", "_nv059939rm", "_nv054392rm", "_nv054394rm"]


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

    allocations: list[int] = []
    freed: list[int] = []
    addr_alloc = address("_nv052687rm")
    addr_free = address("_nv052701rm")
    addr_memmove = address("_nv052704rm")
    addr_memset = address("_nv052705rm")
    addr_logs = (address("_nv047869rm"), address("_nv047868rm"), address("_nv046745rm"))

    def hook(emu, pc, _size, _user):
        if pc == STOP + 0x100:
            emu.reg_write(x86.UC_X86_REG_RIP, emu.reg_read(x86.UC_X86_REG_RAX))
        elif pc == addr_alloc:
            req_size = emu.reg_read(x86.UC_X86_REG_RDI)
            require(req_size == 24, f"unexpected alloc size {req_size}")
            value = DATA + 0x30000 + len(allocations) * 32
            allocations.append(value)
            emu.mem_write(value, bytes(24))
            ret(value)
        elif pc == addr_free:
            freed.append(emu.reg_read(x86.UC_X86_REG_RDI))
            ret(0)
        elif pc == addr_memmove:
            dst = emu.reg_read(x86.UC_X86_REG_RDI)
            src = emu.reg_read(x86.UC_X86_REG_RDX)
            count = emu.reg_read(x86.UC_X86_REG_RCX)
            require(count <= 0x4000, f"unexpected memmove count {count}")
            emu.mem_write(dst, bytes(emu.mem_read(src, count)))
            ret(dst)
        elif pc == addr_memset:
            dst = emu.reg_read(x86.UC_X86_REG_RDI)
            value = emu.reg_read(x86.UC_X86_REG_RSI) & 255
            count = emu.reg_read(x86.UC_X86_REG_RDX)
            emu.mem_write(dst, bytes([value]) * count)
            ret(dst)
        elif pc in addr_logs:
            ret(0)

    uc.hook_add(unicorn.UC_HOOK_CODE, hook)
    rows = []
    specs = []
    for size in (64, 512, 1024, 8192):
        for version in (0, 1, 2, 3, 4):
            for base in (0, 16, 64, 512, 0x1800, 3):
                if version == 3 and size < 8192:
                    continue
                for signature in (0xAA55, 0x4E56, 0xBB77, 0x1234):
                    specs.append([size, version, base, signature])

    for spec in specs:
        size, version, base, signature = spec
        data = bytearray((i * 7 + 19) & 255 for i in range(0x4000))
        struct.pack_into("<I", data, 0, 0x4947564E)
        struct.pack_into("<I", data, 4, 0x100000 | (version << 8))
        struct.pack_into("<I", data, 0x14, base)
        if version == 3:
            struct.pack_into("<I", data, 8, 0x20)
            struct.pack_into("<I", data, 0x20, 0x100)
            struct.pack_into("<I", data, 0x1100, 0x44524652)
            struct.pack_into("<I", data, 0x1108, base)
        struct.pack_into("<H", data, base, signature)
        uc.mem_write(DATA, bytes(0x40000))
        uc.mem_write(DATA + 0x100000, bytes(data))
        vbios = DATA + 0x20000
        w64(vbios + 0x2E8, DATA + 0x100000)
        w32(vbios + 0x2F0, size)
        w64(vbios + 0x118, address("_nv059939rm"))
        uc.reg_write(x86.UC_X86_REG_RDI, vbios)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFE8, STOP)
        uc.emu_start(address("_nv016399rm"), STOP, count=50000)
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"_nv016399rm did not reach STOP for {spec}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        length = struct.unpack("<I", uc.mem_read(vbios + 0x2F0, 4))[0]
        out = bytes(uc.mem_read(DATA + 0x100000, size))
        digest = 0xCBF29CE484222325
        for value in out:
            digest = ((digest ^ value) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        rows.append({"spec": spec, "status": status, "bytes": length, "digest": digest})

    lines = [
        "// Original prefix normalizer + NVGI locator + CPU image reader.",
        "const NORMALIZE_CASES: &[NormalizeCase] = &[",
    ]
    for c in rows:
        lines.append(
            f"NormalizeCase {{ spec: {c['spec']}, status: {c['status']}, "
            f"bytes: {c['bytes']}, digest: {c['digest']} }},"
        )
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/rom_normalize_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF ROM normalize Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "interceptions": ["pure memmove+memset", "indirect thunk forwarding", "logs"],
        "rows": rows,
        "limits": [
            "No native/hardware execution",
            "FNV1a64 projects all mutated bytes; not a cryptographic identity claim",
            "Original source reads use padded RAM; Rust separately rejects unchecked reads",
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-normalize-oracle.json",
        report,
        options.check,
        "PF ROM normalize JSON report",
    )
    print(len(rows), "original prefix normalization cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
