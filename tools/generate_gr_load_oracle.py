#!/usr/bin/env python3
"""Execute complete original 033664; dependencies are explicit scripted services."""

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
    SHN_UNDEF,
    discover_rm_object,
    parse_elf64_rm_object,
    require,
    require_unicorn,
    write_or_check_json,
    write_or_check_text,
)

TEXT = 0x10000000
RO = 0x18000000
DATA = 0x30000000
STACK = 0x40000000
STUB = 0x50000000
STOP = 0x60000000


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
    symbols = parsed["symbols"]
    syms = parsed["defined"]
    text = bytearray(parsed["section_bytes"](".text"))
    ro = parsed["section_bytes"](".rodata")

    target = syms["_nv033664rm"]
    start = target["st_value"]
    end = start + target["st_size"]
    maps = {parsed["section_index"](".text"): TEXT, parsed["section_index"](".rodata"): RO}
    hooks = {
        TEXT + syms[n]["st_value"]: n
        for n in (
            "_nv033468rm",
            "_nv033298rm",
            "_nv027641rm",
            "_nv033505rm",
            "_nv047869rm",
            "_nv046747rm",
        )
    }
    undefined: dict[str, int] = {}
    for off, sym_idx, kind, addend in parsed["iter_relocations"](".rela.text"):
        if not start <= off < end:
            continue
        sym = symbols[sym_idx]
        if sym["st_shndx"] in maps:
            address = maps[sym["st_shndx"]] + sym["st_value"]
        elif sym["st_shndx"] == SHN_UNDEF:
            address = undefined.setdefault(sym["name"], STUB + 0x100 + len(undefined) * 16)
            hooks[address] = sym["name"]
        else:
            raise RuntimeError(f"Unsupported symbol section {(sym['name'], sym['st_shndx'])}")
        value = address + addend - (TEXT + off) if kind in (2, 4) else address + addend
        if kind == 1:
            struct.pack_into("<Q", text, off, value & 0xFFFFFFFFFFFFFFFF)
        elif kind in (2, 4, 10, 11):
            struct.pack_into("<I", text, off, value & 0xFFFFFFFF)
        else:
            raise RuntimeError(f"Unsupported relocation kind {kind}")

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    for base, size in (
        (TEXT, len(text)),
        (RO, len(ro)),
        (DATA, 0x10000),
        (STACK, 0x10000),
        (STUB, 4096),
        (STOP, 4096),
    ):
        uc.mem_map(base, (size + 4095) & ~4095)
    uc.mem_write(TEXT, bytes(text))
    uc.mem_write(RO, ro)

    gpu = DATA
    gr = DATA + 0x1000
    reg = DATA + 0x7000
    rvt = DATA + 0x7100
    f0 = DATA + 0x8000
    f1 = DATA + 0x8100
    deadline = DATA + 0x9000
    for i, name in enumerate(("read", "write", "query", "falcon80", "method1428", "method1438")):
        hooks[STUB + 0x200 + i * 16] = name

    st = {"events": [], "control": 0, "status": 0, "query": 0, "flags": 0}

    def put(a: int, v: int, n: int = 8) -> None:
        uc.mem_write(a, v.to_bytes(n, "little"))

    def ret(v: int = 0) -> None:
        sp = uc.reg_read(x86.UC_X86_REG_RSP)
        dest = int.from_bytes(uc.mem_read(sp, 8), "little")
        uc.reg_write(x86.UC_X86_REG_RAX, v)
        uc.reg_write(x86.UC_X86_REG_RSP, sp + 8)
        uc.reg_write(x86.UC_X86_REG_RIP, dest)

    arg_regs = [
        x86.UC_X86_REG_RDI,
        x86.UC_X86_REG_RSI,
        x86.UC_X86_REG_RDX,
        x86.UC_X86_REG_RCX,
    ]

    def on_code(emu, address, _size, _user):
        if address == STOP:
            emu.emu_stop()
            return
        name = hooks.get(address)
        if name is None:
            return
        if name.startswith("__x86_indirect_thunk_"):
            reg_id = getattr(x86, "UC_X86_REG_" + name.split("_")[-1].upper())
            emu.reg_write(x86.UC_X86_REG_RIP, emu.reg_read(reg_id))
            return
        a = [emu.reg_read(r) for r in arg_regs]
        if name == "read":
            require(a[:2] == [reg, 0x400500], f"unexpected read {a[:2]}")
            st["events"].append((0, st["control"]))
            ret(st["control"])
        elif name == "write":
            require(a[:2] == [reg, 0x400500], f"unexpected write {a[:2]}")
            st["events"].append((1, a[2]))
            ret()
        elif name == "_nv033468rm":
            require(a[:2] == [gpu, gr], f"unexpected _nv033468rm {a[:2]}")
            st["events"].append((2, 0))
            ret()
        elif name == "_nv033298rm":
            require(a == [gpu, gr, deadline, 1], f"unexpected _nv033298rm {a}")
            st["events"].append((3, 1))
            ret(st["status"])
        elif name == "_nv047869rm":
            require(a[:3] == [0xE474F82, 0x2E51000, st["status"]], f"unexpected _nv047869rm {a[:3]}")
            st["events"].append((4, st["status"]))
            ret()
        elif name == "_nv046747rm":
            require(a[:2] == [st["status"], 0x2E5], f"unexpected _nv046747rm {a[:2]}")
            st["events"].append((5, 0x2E5))
            ret()
        elif name == "_nv027641rm":
            require(a[:2] == [gpu, f0], f"unexpected _nv027641rm {a[:2]}")
            st["events"].append((6, 0))
            ret()
        elif name == "query":
            require(a[:2] == [gpu, gr], f"unexpected query {a[:2]}")
            st["events"].append((7, st["query"]))
            ret(st["query"])
        elif name == "falcon80":
            require(a[0] == gpu, f"unexpected falcon80 {a[0]:#x}")
            st["events"].append((8, 0))
            ret()
        elif name == "_nv033505rm":
            require(a[:2] == [gpu, gr], f"unexpected _nv033505rm {a[:2]}")
            st["events"].append((9, 0))
            ret()
        elif name == "method1428":
            require(a[:3] == [gpu, gr, st["flags"]], f"unexpected method1428 {a[:3]}")
            st["events"].append((10, st["flags"]))
            ret()
        elif name == "method1438":
            require(a[:3] == [gpu, gr, st["flags"]], f"unexpected method1438 {a[:3]}")
            st["events"].append((11, st["flags"]))
            ret()
        else:
            raise RuntimeError(f"unexpected hook {(name, a)}")

    uc.hook_add(unicorn.UC_HOOK_CODE, on_code)
    rows = []
    for mask in range(16):
        for flags in (0, 4, 5, 0xFFFFFFFF):
            for query in (0, 1, 99):
                for status in (0, 0x1E, 0x40):
                    case = len(rows)
                    st["flags"] = flags
                    st["query"] = query
                    st["status"] = status
                    st["control"] = (case * 0x9E3779B9 + 0x12345678) & 0xFFFFFFFF
                    initial = case & 1
                    st["events"] = []
                    uc.mem_write(DATA, bytes(0x10000))
                    uc.mem_write(STACK, bytes(0x10000))
                    put(gr + 0x17A8, reg)
                    put(reg, rvt)
                    put(rvt + 0x28, STUB + 0x200)
                    put(rvt + 0x40, STUB + 0x210)
                    put(gr + 0xC78, STUB + 0x220)
                    put(gr + 0x15E8, f0)
                    put(gr + 0x15F0, f1)
                    put(f1 + 0x80, STUB + 0x230)
                    put(gr + 0x1428, STUB + 0x240)
                    put(gr + 0x1438, STUB + 0x250)
                    for bit, offset in enumerate((0x15AB, 0x1595, 0x15D3, 0x15E5)):
                        put(gr + offset, (mask >> bit) & 1, 1)
                    put(gr + 0x1591, initial, 1)
                    put(STACK + 0xFFF8, STOP)
                    for reg_id, value in (
                        (x86.UC_X86_REG_RDI, gpu),
                        (x86.UC_X86_REG_RSI, gr),
                        (x86.UC_X86_REG_RDX, deadline),
                        (x86.UC_X86_REG_RCX, flags),
                        (x86.UC_X86_REG_RSP, STACK + 0xFFF8),
                    ):
                        uc.reg_write(reg_id, value)
                    try:
                        uc.emu_start(TEXT + start, STOP, count=10000)
                    except Exception:
                        print(
                            "failed",
                            case,
                            st["events"],
                            "rip",
                            hex(uc.reg_read(x86.UC_X86_REG_RIP)),
                            "rax",
                            hex(uc.reg_read(x86.UC_X86_REG_RAX)),
                            flush=True,
                        )
                        raise
                    require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"case {case} did not reach STOP")
                    actual_status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
                    require(
                        actual_status == status,
                        f"case {case} status mismatch: got {actual_status:#x}, expected {status:#x}",
                    )
                    rows.append(
                        (
                            mask,
                            flags,
                            query,
                            status,
                            st["control"],
                            initial,
                            int.from_bytes(uc.mem_read(gr + 0x1591, 1), "little"),
                            st["events"].copy(),
                        )
                    )

    code = (
        "// Complete original033664; GR/Falcon/diagnostic leaves scripted.\n"
        "#[rustfmt::skip]\n"
        "const ORIGINAL_CASES:&[Case]=&[\n"
        + "".join(
            "Case{mask:%d,flags:%d,query:%d,status:%d,control:%d,initial:%s,final_byte:%s,events:&[%s]},\n"
            % (
                m,
                f,
                q,
                s,
                c,
                str(bool(i)).lower(),
                str(bool(o)).lower(),
                ",".join("(%d,%d)" % tuple(event) for event in ev),
            )
            for m, f, q, s, c, i, o, ev in rows
        )
        + "];\n"
    )
    write_or_check_text(
        ROOT / "src/nvidia/tests/data/gr_load_vectors.rs",
        code,
        options.check,
        "GR load Rust vectors",
    )
    report = {
        "scope": (
            "Complete original033664 in Unicorn privateRAM; all child services scripted; "
            "no GPU access or originalchildimplementation equivalence claimed."
        ),
        "artifact_sha256": DIGEST,
        "original_executions": len(rows),
        "actual_function": "_nv033664rm",
        "events": {
            "0": "read400500",
            "1": "write400500",
            "2": "033468",
            "3": "033298_initialize1",
            "4": "047869_error",
            "5": "046747_error",
            "6": "027641",
            "7": "selectedc78_query",
            "8": "Falcon80",
            "9": "033505",
            "10": "selected1428",
            "11": "selected1438",
        },
        "REA_records": "reports/native-gr-load-rea/index.json",
        "rust_vectors_sha256": hashlib.sha256(code.encode()).hexdigest(),
    }
    write_or_check_json(
        ROOT / "reports/native-gr-load-original.json",
        report,
        options.check,
        "GR load JSON report",
    )
    print(len(rows), "complete original033664 executions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
