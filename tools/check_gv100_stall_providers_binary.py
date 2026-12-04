#!/usr/bin/env python3
"""Check original GV100 stall-interface bindings and FIFO provider outputs."""
import hashlib
from _binary_path import resolve_580_binary
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RCX, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP,
    UC_X86_REG_R8, UC_X86_REG_R9,
)

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = resolve_580_binary()
DIGEST = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
TEXT, DATA, STACK, EXIT = 0x10000000, 0x30000000, 0x40000000, 0x50000000
GPU, ENGINE, INTR, FIFO = DATA, DATA + 0x8000, DATA + 0xe000, DATA + 0x10000
DESCRIPTOR, RECORDS, OUTPUT = DATA + 0x11000, DATA + 0x12000, DATA + 0x13000
CHIP, RM = DATA + 0x18000, DATA + 0x18100
INDIRECT = EXIT + 0x200
# Class metadata, forwarding thunk, chip binder, concrete slot, selected
# callback, and per-object pointer to its bound descriptor.
PROVIDERS = [
    (0xd334df00, "_nv002962rm", "_nv003651rm", "_nv005890rm", 0x14b0, "_nv032987rm", 0x190),
    (0x793ceb02, "_nv003087rm", "_nv004099rm", "_nv005954rm", 0x3c0, "_nv018940rm", 0x178),
    (0xe97b6c00, "_nv003136rm", "_nv004334rm", "_nv006002rm", 0x2c0, "_nv046382rm", 0x198),
    (0x8f99e100, "_nv003085rm", "_nv004075rm", "_nv005952rm", 0x3e8, "_nv018368rm", 0x198),
    (0x28c40800, "_nv003157rm", "_nv004463rm", "_nv006010rm", 0x498, "_nv055768rm", 0x1b0),
]
FUNCTIONS = tuple(row[i] for row in PROVIDERS for i in (2, 3, 5)) + (
    "_nv005896rm", "_nv037599rm", "_nv040256rm", "_nv040255rm", "_nv026835rm",
)
assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == DIGEST
with ORIGINAL.open("rb") as stream:
    elf = ELFFile(stream)
    symtab = list(elf.get_section_by_name(".symtab").iter_symbols())
    symbols = {symbol.name: symbol for symbol in symtab}
    section = elf.get_section_index(".text")
    text = bytearray(elf.get_section_by_name(".text").data())
    ro = elf.get_section_by_name(".rodata").data()
    ro_relocs = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.rodata").iter_relocations()}

    def ro_ref(offset):
        relocation = ro_relocs[offset]
        symbol = symtab[relocation["r_info_sym"]]
        return symbol.name, symbol["st_value"] + relocation["r_addend"]

    interfaces = {}
    for descriptor, metadata, thunk, *_ in PROVIDERS:
        address = symbols[metadata]["st_value"]
        assert struct.unpack_from("<I", ro, address + 4)[0] == descriptor >> 8
        _, cast = ro_ref(address + 0x18)
        count = struct.unpack_from("<I", ro, cast)[0]
        bases = [ro_ref(cast + 8 + 8 * index)[1] for index in range(count)]
        interface, = [base for base in bases if ro_ref(base)[0] == "_nv003131rm"]
        assert ro_ref(interface + 0x18)[0] == thunk
        interfaces[metadata] = struct.unpack_from("<I", ro, interface + 0x10)[0]

    ranges = [(symbols[name]["st_value"], symbols[name]["st_size"]) for name in FUNCTIONS]
    for relocation in elf.get_section_by_name(".rela.text").iter_relocations():
        offset = relocation["r_offset"]
        if not any(start <= offset < start + size for start, size in ranges):
            continue
        target = symtab[relocation["r_info_sym"]]
        if target.name == "__x86_indirect_thunk_rax":
            address = INDIRECT
        else:
            assert target["st_shndx"] == section, target.name
            address = TEXT + target["st_value"]
        value = address + relocation["r_addend"]
        kind = relocation["r_info_type"]
        if kind in (2, 4):
            value -= TEXT + offset
        else:
            assert kind == 11, (kind, target.name)
        struct.pack_into("<i", text, offset, value)

cpu = Uc(UC_ARCH_X86, UC_MODE_64)
for address, size in ((TEXT, (len(text) + 4095) & ~4095), (DATA, 0x20000),
                      (STACK, 0x10000), (EXIT, 0x1000)):
    cpu.mem_map(address, size)
cpu.mem_write(TEXT, bytes(text))


def write(address, value, width=4):
    cpu.mem_write(address, value.to_bytes(width, "little"))


def read(address, width=8):
    return int.from_bytes(cpu.mem_read(address, width), "little")


def call(name, *arguments):
    registers = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                 UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)
    for register, argument in zip(registers, arguments, strict=False):
        cpu.reg_write(register, argument)
    cpu.reg_write(UC_X86_REG_RSP, STACK + 0xfff8)
    cpu.reg_write(UC_X86_REG_RBP, STACK + 0x8000)
    write(STACK + 0xfff8, EXIT, 8)
    cpu.emu_start(TEXT + symbols[name]["st_value"], EXIT, count=20000)
    assert cpu.reg_read(UC_X86_REG_RIP) == EXIT, name
    return cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff



write(CHIP + 0x10, 0x23, 2)
write(RM + 0x10, 2, 2)
call("_nv005896rm", INTR, CHIP, RM)
assert read(INTR + 0x160) == TEXT + symbols["_nv037599rm"]["st_value"]
write(GPU + 0x2110, INTR, 8)
write(FIFO + 0x1b8, TEXT + symbols["_nv040256rm"]["st_value"], 8)
write(FIFO + 0x348, RECORDS, 8)
write(FIFO + 0x340, 2)
find_fifo = TEXT + symbols["_nv030608rm"]["st_value"]
diagnostics = {TEXT + symbols[name]["st_value"] for name in ("_nv047869rm", "_nv046747rm")}


def intercept(emu, pc, _size, _user):
    if pc == INDIRECT:
        emu.reg_write(UC_X86_REG_RIP, emu.reg_read(UC_X86_REG_RAX))
        return
    if pc == find_fifo:
        assert emu.reg_read(UC_X86_REG_RDI) == GPU
        emu.reg_write(UC_X86_REG_RAX, FIFO)
    elif pc not in diagnostics:
        return
    stack = emu.reg_read(UC_X86_REG_RSP)
    emu.reg_write(UC_X86_REG_RSP, stack + 8)
    emu.reg_write(UC_X86_REG_RIP, read(stack))


cpu.hook_add(UC_HOOK_CODE, intercept)
results = []
for descriptor, metadata, thunk, binder, slot, provider, ref in PROVIDERS:
    call(binder, ENGINE, CHIP, RM)
    assert read(ENGINE + slot) == TEXT + symbols[provider]["st_value"]
    write(ENGINE + ref, DESCRIPTOR, 8)
    for position in range(32):
        # The same bound descriptor appears in two records with different
        # vectors. The first match must win, irrespective of object family.
        bound = 0x793ceb04
        for index, bit in enumerate((position, position ^ 31)):
            write(RECORDS + 100 * index, bound)
            write(RECORDS + 100 * index + 28, bit)
        for query in (bound, 0xdecafbad):
            write(DESCRIPTOR + 0x4c, query)
            write(OUTPUT, 0xaabbccdd)
            status = call(thunk, GPU, ENGINE + interfaces[metadata], OUTPUT)
            result = read(OUTPUT, 4)
            assert (status, result) == ((0, position) if query == bound else (0x57, 0xaabbccdd))
            results.append((descriptor, bound, query, position, status, result))

out = ROOT / "target/gv100-stall/original-providers.txt"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("\n".join(" ".join(f"{value:x}" for value in row) for row in results) + "\n")
report = {
    "original_sha256": DIGEST, "chip_hal": "0x23", "rm_hal": 2,
    "providers": [
        {"descriptor": hex(d), "class": m, "interface_offset": hex(interfaces[m]),
         "thunk": t, "binder": b, "slot": hex(slot), "provider": p, "descriptor_link": hex(ref)}
        for d, m, t, b, slot, p, ref in PROVIDERS
    ],
    "cases": len(results), "oracle_sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
    "scope": "Original NVOC interface thunks and chip binders, actual selected stall providers, FIFO cache lookup and zero-base HAL. Group FIFO lookup and diagnostics supplied by the fixture. No physical device access."
}
(ROOT / "reports/gv100-stall-provider-original.json").write_text(json.dumps(report, indent=2) + "\n")
print(f"{len(results)} original stall-provider cases")
