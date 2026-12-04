#!/usr/bin/env python3
"""Original selected-candidate constructor tail and descriptor sizing in isolated RAM."""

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
NAMES = ["_nv059989rm"]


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

    def w64(a: int, v: int) -> None:
        uc.mem_write(a, struct.pack("<Q", v))

    rows = []
    patterns = [
        [],
        [0],
        [0xE0],
        [0, 0xE0],
        [0xE0, 0],
        [0, 0, 0xE0],
        [0xE0, 0xE0, 0],
        [0, 0xE0, 0xE0],
        [1, 0, 0xE0],
        [0xE0, 1, 0],
    ]
    for codes in patterns:
        for offset in (0, 16, 4096, 0xFFFFFFF0):
            for count in (0, 32, 0xFFFFFFF0):
                uc.mem_write(DATA, bytes(0x10000))
                vbios = DATA + 0x2000
                entries = []
                for i, code in enumerate(codes):
                    entry = [(offset + i * 7) & 0xFFFFFFFF, (count + i * 3) & 0xFFFFFFFF, code]
                    entries.append(entry)
                    node = DATA + 0x5000 + i * 32
                    uc.mem_write(
                        node,
                        struct.pack(
                            "<IIIB3xQ",
                            entry[0],
                            entry[1],
                            0,
                            entry[2],
                            node + 32 if i + 1 < len(codes) else 0,
                        ),
                    )
                w64(vbios + 0xFD0, DATA + 0x5000 if codes else 0)
                uc.reg_write(x86.UC_X86_REG_RDI, 0)
                uc.reg_write(x86.UC_X86_REG_RSI, vbios)
                uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
                uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
                w64(STACK + 0xFFE8, STOP)
                uc.emu_start(address("_nv059989rm"), STOP, count=2000)
                require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, "_nv059989rm did not reach STOP")
                rows.append({"entries": entries, "result": uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF})

    lines = [
        "// Actual original059989 descriptor traversal/wrapping arithmetic.",
        "const SIZE_CASES: &[SizeCase] = &[",
    ]
    for c in rows:
        padded = c["entries"] + [[0, 0, 0]] * (3 - len(c["entries"]))
        lines.append(
            f"SizeCase {{ entries: {padded}, count: {len(c['entries'])}, result: {c['result']} }},"
        )
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/rom_security_size_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF ROM security size Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "rows": rows,
        "interceptions": [],
        "limits": [
            "Descriptor nodes supplied in isolated RAM; actual original traversal and arithmetic execute, no native calls"
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-security-size-oracle.json",
        report,
        options.check,
        "PF ROM security size JSON report",
    )
    print(len(rows), "original security size cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
