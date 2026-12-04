#!/usr/bin/env python3
"""Original complete candidate transform and transitive CPU helpers in isolated RAM."""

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
NAMES = [
    "_nv059879rm",
    "_nv060086rm",
    "_nv060057rm",
    "_nv060161rm",
    "_nv060156rm",
    "_nv060157rm",
    "_nv060158rm",
    "_nv060159rm",
    "_nv060160rm",
    "_nv060162rm",
    "_nv060164rm",
    "_nv060165rm",
    "_nv060166rm",
    "_nv060167rm",
    "_nv060207rm",
    "_nv060208rm",
    "_nv060209rm",
    "_nv060179rm",
    "_nv000068rm",
    "_nv000069rm",
    "_nv000070rm",
]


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

    st = {"trace": [], "register0": 0, "register1": 0}
    addr_rd32 = address("_nv053907rm")
    addr_gpu_ret = (address("_nv049086rm"), address("_nv005245rm"))
    addr_memset = address("_nv052705rm")
    addr_logs = (
        address("_nv047869rm"),
        address("_nv047868rm"),
        address("_nv046745rm"),
        address("_nv046747rm"),
    )

    def hook(emu, pc, _size, _user):
        if pc == STOP + 0x100:
            emu.reg_write(x86.UC_X86_REG_RIP, emu.reg_read(x86.UC_X86_REG_RAX))
        elif pc == STOP + 0x200:
            ret(0)
        elif pc == addr_rd32:
            register = emu.reg_read(x86.UC_X86_REG_RCX) & 0xFFFFFFFF
            require(register in (0x200, 0x204), f"unexpected MMIO register {register:#x}")
            st["trace"].append(register)
            ret(st["register0"] if register == 0x200 else st["register1"])
        elif pc in addr_gpu_ret:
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
    base = [1024, 3, 3072, 8, 2, 28, 256, 64, 0, 1, 0, 255, 10, 176, 1, 7, 2, 128]
    specs = []
    for index, values in (
        (0, [0, 512, 1024, 1025, 1536]),
        (1, [0, 1, 2, 3, 7, 8]),
        (2, [3072, 3073, 3074, 3075]),
        (3, [5, 6, 7, 8, 12]),
        (4, [0, 1, 2, 3]),
        (5, [27, 28, 32]),
        (6, [256, 257]),
        (7, [64, 65]),
        (8, [0, 1, 2, 3, 4]),
        (9, [0, 1, 2]),
        (10, [0, 170, 171, 172]),
        (11, [0, 170, 171, 255]),
        (12, [0, 10, 15, 0x12345678]),
        (13, [0, 176, 240, 0xABCDEF01]),
        (14, [1, 2]),
        (15, [7, 9]),
        (16, [0, 1, 2, 3]),
        (17, [0, 128]),
    ):
        for value in values:
            c = base.copy()
            c[index] = value
            specs.append(c)

    def image(spec: list[int]) -> bytearray:
        (
            patch,
            oldunits,
            _declared,
            stride,
            token,
            bsize,
            bdata,
            pcir,
            encoding,
            conditions,
            minimum,
            maximum,
            _reg0,
            _reg1,
            records,
            query,
            selectors,
            _bit,
        ) = spec
        data = bytearray((i * 5 + 17) & 255 for i in range(4096))
        data[2] = oldunits
        struct.pack_into("<H", data, 0x18, pcir)
        struct.pack_into("<I", data, pcir, 0x52494350)
        struct.pack_into("<H", data, pcir + 0x10, oldunits)
        data[128:140] = bytes([0xFF, 0xB8, 0x42, 0x49, 0x54, 0, 0, 0, 12, stride, 1, 0])
        struct.pack_into("<BBH", data, 140, 0x42, token, bsize)
        if stride < 8:
            struct.pack_into("<H", data, 144, bdata)
        else:
            struct.pack_into("<I", data, 144, bdata)
        struct.pack_into("<H", data, bdata + 26, patch)
        if patch:
            data[patch : patch + 16] = bytes([1, 2, 3, 4, 5, 6, 7, 8]) + struct.pack(
                "<II", 0xAABBCCDD, 0x12345678
            )
            table = patch + 16
            data[table : table + 3] = bytes([1, 13, 2])
            for i, register in enumerate((0x200, 0x204)):
                struct.pack_into("<BIII", data, table + 3 + i * 13, 0, register, 0xAABBCCDD, 0x11223344)
            second = table + 29
            data[second : second + 3] = bytes([1, 3, selectors])
            definitions = [(7, 0 | (3 << 5)), (7, 4 | (7 << 5) | (1 << 10)), (8, 0 | (31 << 5))]
            for i in range(selectors):
                struct.pack_into("<BH", data, second + 3 + i * 3, *definitions[i])
            record = second + 3 + selectors * 3
            for i in range(records):
                skip = 32 + i * 8
                payload = (
                    bytes([skip, 3, 0xDE, 0xAD, 0xBE])
                    if encoding == 0
                    else bytes([0xFF, 3, 0x2C, 1, 0xDE, 0xAD, 0xBE])
                    if encoding == 1
                    else bytes([16, 0]) + bytes(j & 255 for j in range(256))
                    if encoding == 2
                    else bytes([2, 1, 3])
                    if encoding == 3
                    else bytes([0xFF, 3, 0xAC, 0x0D, 0xDE, 0xAD, 0xBE])
                )
                struct.pack_into(
                    "<IIBHBBB",
                    data,
                    record,
                    0x12345678,
                    len(payload),
                    2 if i == records - 1 else 0,
                    0,
                    0,
                    0,
                    conditions,
                )
                cursor = record + 14
                for c in range(conditions):
                    struct.pack_into(
                        "<BII",
                        data,
                        cursor,
                        query if c == 0 else 8,
                        minimum if c == 0 else 0,
                        maximum if c == 0 else 0xFFFFFFFF,
                    )
                    cursor += 9
                data[cursor : cursor + len(payload)] = payload
                record = cursor + len(payload)
        return data

    rows = []
    for spec in specs:
        data = image(spec)
        declared = spec[2]
        st["register0"] = spec[12]
        st["register1"] = spec[13]
        uc.mem_write(DATA, bytes(0x50000))
        uc.mem_write(DATA + 0x100000, bytes(data))
        vbios = DATA + 0x20000
        register_owner = DATA + 0x30000
        w64(DATA + 0x20C8, vbios)
        w64(DATA + 0x1E78, register_owner)
        w64(register_owner + 0x128, STOP + 0x200)
        w64(vbios + 0x2E8, DATA + 0x100000)
        w32(vbios + 0x2F0, declared)
        w32(vbios + 0x2F8, spec[17])
        st["trace"].clear()
        uc.reg_write(x86.UC_X86_REG_RDI, DATA)
        uc.reg_write(x86.UC_X86_REG_RSI, vbios)
        uc.reg_write(x86.UC_X86_REG_RSP, STACK + 0xFFE8)
        uc.reg_write(x86.UC_X86_REG_RBP, STACK + 0x8000)
        w64(STACK + 0xFFE8, STOP)
        try:
            uc.emu_start(address("_nv059879rm"), STOP, count=3000000)
        except Exception:
            print("failed", spec, hex(uc.reg_read(x86.UC_X86_REG_RIP)))
            raise
        require(uc.reg_read(x86.UC_X86_REG_RIP) == STOP, f"_nv059879rm did not reach STOP for {spec}")
        status = uc.reg_read(x86.UC_X86_REG_RAX) & 0xFFFFFFFF
        length = struct.unpack("<I", uc.mem_read(vbios + 0x2F0, 4))[0]
        out = bytes(uc.mem_read(DATA + 0x100000, 4096))
        digest = 0xCBF29CE484222325
        for value in out:
            digest = ((digest ^ value) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        rows.append(
            {
                "spec": spec,
                "status": status,
                "bytes": length,
                "digest": digest,
                "trace": list(st["trace"]),
            }
        )

    lines = [
        "// Original complete candidate transform and transitive CPU helpers.",
        "const TRANSFORM_CASES: &[Case] = &[",
    ]
    for c in rows:
        require(len(c["trace"]) <= 16, f"trace too long: {len(c['trace'])}")
        padded_trace = c["trace"] + [0] * (16 - len(c["trace"]))
        lines.append(
            f"Case {{ spec: {c['spec']}, status: {c['status']}, bytes: {c['bytes']}, "
            f"digest: {c['digest']}, count: {len(c['trace'])}, trace: {padded_trace} }},"
        )
    lines.append("];")
    write_or_check_text(
        ROOT / "src/nvidia/src/gpu/rom_transform_vectors.rs",
        "\n".join(lines) + "\n",
        options.check,
        "PF ROM transform Rust vectors",
    )
    report = {
        "artifact_sha256": DIGEST,
        "functions": NAMES,
        "cases": len(rows),
        "interceptions": [
            "already-owned NVOC ancestor/typecast",
            "actual register routing leaf fixed to direct mode, MMIO values supplied with readtrace",
            "pure memset",
            "logs",
        ],
        "rows": rows,
        "limits": [
            "No native/hardware calls",
            "Actual GPU register routing/lifetime/access policy remains owning service",
            "Every4096byte backing projected via FNV1a64 plus exact status/declaredlength/readtrace",
        ],
    }
    write_or_check_json(
        ROOT / "reports/gpu-pf-rom-transform-oracle.json",
        report,
        options.check,
        "PF ROM transform JSON report",
    )
    print(len(rows), "original candidate transformation cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
