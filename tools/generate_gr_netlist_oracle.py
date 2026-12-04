#!/usr/bin/env python3
"""Original 032983 lookup of selected GR netlist; private CPU RAM only."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from _gr_rm_oracle_elf import (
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
DATA = 0x20000000
STACK = 0x30000000
STOP = 0x40000000
NETLIST_SHA256 = "80736400866ad5bee2ab5562045eea95be2edf1cae2927f6be88080a12eeefa8"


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
    sym = parsed["defined"]["_nv032983rm"]
    start = sym["st_value"]
    end = start + sym["st_size"]
    code = parsed["section_bytes"](".text")[start:end]
    require(
        not any(start <= off < end for off, _, _, _ in parsed["iter_relocations"](".rela.text")),
        "unexpected relocation inside _nv032983rm",
    )

    netlist_path = ROOT / "analysis/gr-580/gv100-netlist.bin"
    original = netlist_path.read_bytes()
    require(
        hashlib.sha256(original).hexdigest() == NETLIST_SHA256,
        f"unexpected netlist SHA-256 for {netlist_path}",
    )

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    for base, size in ((TEXT, 4096), (DATA, 0x20000), (STACK, 0x10000), (STOP, 4096)):
        uc.mem_map(base, size)
    uc.mem_write(TEXT, code)

    rows = []
    null_cases = 0
    for variant in range(4):
        blob = bytearray(original)
        if variant == 1:
            struct.pack_into("<I", blob, 4, 0)
        if variant == 2:
            struct.pack_into("<I", blob, 20, struct.unpack_from("<I", blob, 8)[0])
        if variant == 3:
            struct.pack_into("<I", blob, 0, 0xDEADBEEF)
        uc.mem_write(DATA, bytes(blob))
        for item_id in list(range(61)) + [0xFFFFFFFF]:
            expected = None
            for outputs in range(4):
                ptr_out = STACK + 0x100 if outputs & 1 else 0
                size_out = STACK + 0x110 if outputs & 2 else 0
                uc.mem_write(STACK, bytes(0x10000))
                uc.mem_write(STACK + 0xFFF8, struct.pack("<Q", STOP))
                uc.mem_write(STACK + 0x100, struct.pack("<Q", 0xAABBCCDD))
                uc.mem_write(STACK + 0x110, struct.pack("<I", 0x11223344))
                for reg_id, value in (
                    (x86.UC_X86_REG_RDI, 0),
                    (x86.UC_X86_REG_RSI, 0),
                    (x86.UC_X86_REG_RDX, DATA),
                    (x86.UC_X86_REG_RCX, item_id),
                    (x86.UC_X86_REG_R8, ptr_out),
                    (x86.UC_X86_REG_R9, size_out),
                    (x86.UC_X86_REG_RSP, STACK + 0xFFF8),
                ):
                    uc.reg_write(reg_id, value)
                uc.emu_start(TEXT, STOP, count=5000)
                require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, "_nv032983rm did not reach STOP")
                status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
                offset = struct.unpack("<Q", uc.mem_read(STACK + 0x100, 8))[0]
                size = struct.unpack("<I", uc.mem_read(STACK + 0x110, 4))[0]
                if status:
                    require(
                        status == 0xFFFF and offset == 0xAABBCCDD and size == 0x11223344,
                        f"unexpected error outputs status={status:#x} offset={offset:#x} size={size:#x}",
                    )
                else:
                    if outputs & 1:
                        require(
                            DATA <= offset <= DATA + len(blob),
                            f"pointer out of range: {offset:#x}",
                        )
                        offset -= DATA
                    else:
                        require(offset == 0xAABBCCDD, f"unexpected ptr_out write: {offset:#x}")
                    if not (outputs & 2):
                        require(size == 0x11223344, f"unexpected size_out write: {size:#x}")
                if outputs == 3:
                    expected = (offset, size, status)
                null_cases += 1
            require(expected is not None, "missing full-output tuple")
            rows.append((variant, item_id, *expected))

    out_text = (
        "// Complete original032983; all optional output combinations executed.\n"
        "#[rustfmt::skip]\n"
        "const ORIGINAL_LOOKUPS:&[(u32,u32,u64,u32,u32)]=&[\n"
        + "".join(f"({v},{i},{o},{n},{s}),\n" for v, i, o, n, s in rows)
        + "];\n"
    )
    write_or_check_text(
        ROOT / "src/nvidia/tests/data/gr_netlist_vectors.rs",
        out_text,
        options.check,
        "GR netlist Rust vectors",
    )
    report = {
        "scope": (
            "Complete original032983 in Unicorn; selected actual126472-byte netlist, "
            "emptytable, duplicatefirst-id, uninterpretedheaderword, alloptionaloutputcombinations. "
            "Malformed out-of-bounds originals are not executed. No hardware access."
        ),
        "REA_records": "reports/gr-netlist-rea/index.json",
        "artifact_sha256": DIGEST,
        "netlist_sha256": hashlib.sha256(original).hexdigest(),
        "original_executions": null_cases,
        "lookup_vectors": len(rows),
        "vector_sha256": hashlib.sha256(out_text.encode()).hexdigest(),
    }
    write_or_check_json(
        ROOT / "reports/gr-netlist-original.json",
        report,
        options.check,
        "GR netlist JSON report",
    )
    print(null_cases, "whole original032983 lookups")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
