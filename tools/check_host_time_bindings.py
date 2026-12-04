#!/usr/bin/env python3
"""Original RM-to-OS thunk relocations and nanosecond argument instructions only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import warnings

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b"
TEXT, STUB, STACK, STOP = 0x10000000, 0x50000000, 0x60000000, 0x70000000
THUNK_TARGETS = {"_nv049597rm": "os_delay_us", "_nv049812rm": "os_schedule"}


def _discover_rm_object(explicit=None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    candidates = []
    for var in ("NV_RS_RM_OBJECT", "NV_KERNEL_O_BINARY"):
        val = os.environ.get(var)
        if val:
            candidates.append(Path(val).expanduser())
    env_kernel = os.environ.get("NV_RS_KERNEL_SRC")
    if env_kernel:
        candidates.append(Path(env_kernel).expanduser() / "nvidia/nv-kernel.o_binary")
    env_analysis = os.environ.get("NV_RS_ANALYSIS_ROOT")
    if env_analysis:
        candidates.append(
            Path(env_analysis).expanduser() / "extracted/kernel/nvidia/nv-kernel.o_binary"
        )
    candidates.extend(
        [
            Path.home()
            / "nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary",
            Path("/usr/src/nvidia-580.178.04/nvidia/nv-kernel.o_binary"),
            Path("/usr/src/nvidia-srv-580.178.04/nvidia/nv-kernel.o_binary"),
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    return candidates[0].resolve()


def _parse_elf64(raw: bytes):
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        raise SystemExit("RM object is not a little-endian ELF64 file")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    if e_shoff == 0 or e_shentsize < 64 or e_shoff + e_shentsize > len(raw):
        raise SystemExit("ELF64 section headers missing or truncated")
    sh0 = struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = sh0[6]
    headers = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    _, _, _, _, shstr_off, shstr_size, _, _, _, _ = headers[e_shstrndx]
    shstr = raw[shstr_off : shstr_off + shstr_size]
    sec_data = {}
    for hdr in headers:
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size, *_rest = hdr
        end = shstr.find(b"\0", sh_name)
        name = shstr[sh_name : end if end != -1 else len(shstr)].decode("utf-8", errors="replace")
        sec_data[name] = b"" if sh_type == 8 else raw[sh_offset : sh_offset + sh_size]

    strtab = sec_data[".strtab"]
    symbols = []
    for name_off, info, _other, shndx, value, size in struct.iter_unpack(
        "<IBBHQQ", sec_data[".symtab"]
    ):
        end = strtab.find(b"\0", name_off)
        name = strtab[name_off : end if end != -1 else len(strtab)].decode("utf-8", errors="replace")
        symbols.append((name, info, shndx, value, size))
    rela_text = list(struct.iter_unpack("<QQq", sec_data[".rela.text"]))
    return sec_data[".text"], symbols, rela_text


def extract_thunk_bindings(rm_object: Path):
    """Verify and relocate `_nv049597rm` and `_nv049812rm` without pyelftools or Unicorn."""
    if not rm_object.is_file():
        raise SystemExit(
            f"Missing 580.178.04 nv-kernel.o_binary: {rm_object} "
            "(set NV_RS_RM_OBJECT, NV_RS_KERNEL_SRC, NV_RS_ANALYSIS_ROOT, or --rm-object)"
        )
    raw = rm_object.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != DIGEST:
        raise SystemExit(f"SHA-256 mismatch for {rm_object}: expected {DIGEST}, got {digest}")

    text, symbols, rela_text = _parse_elf64(raw)
    defined = {name: (shndx, value, size) for name, _info, shndx, value, size in symbols if name}
    functions = {}
    hooks = {}
    links = []
    relocated_code = {}
    for name, target_name in THUNK_TARGETS.items():
        if name not in defined:
            raise SystemExit(f"Missing symbol {name} in {rm_object}")
        _shndx, start, size = defined[name]
        functions[name] = (start, size)
        code = bytearray(text[start : start + size])
        found = []
        for off, r_info, r_addend in rela_text:
            if not (start <= off < start + size):
                continue
            r_type = r_info & 0xFFFFFFFF
            sym_name, _sinfo, sym_shndx, _sval, _ssize = symbols[r_info >> 32]
            if sym_name != target_name or sym_shndx != 0:
                raise SystemExit(
                    f"Unexpected relocation target in {name}: {sym_name!r} shndx={sym_shndx}"
                )
            if r_type not in (2, 4):
                raise SystemExit(f"Unexpected relocation type {r_type} in {name}")
            stub = STUB + len(hooks) * 16
            hooks[stub] = sym_name
            struct.pack_into("<i", code, off - start, stub + r_addend - (TEXT + off))
            found.append(sym_name)
        if found != [target_name]:
            raise SystemExit(f"Expected single relocation [{target_name}] in {name}, got {found}")
        relocated_code[name] = bytes(code)
        links.append(
            {"function": name, "text_offset": hex(start), "bytes": size, "callee": target_name}
        )
    return digest, functions, hooks, links, relocated_code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify or generate host-time RM-to-OS thunk binding report."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    rm_object = _discover_rm_object(args.rm_object)
    digest, functions, hooks, links, relocated_code = extract_thunk_bindings(rm_object)

    warnings.filterwarnings("ignore", category=UserWarning, module="unicorn")
    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSP
    except ImportError as exc:
        raise SystemExit("Unicorn (`unicorn`) is required to execute thunk instructions") from exc

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    pages = set()
    for name, (start, size) in functions.items():
        for page in range((TEXT + start) & ~4095, (TEXT + start + size + 4095) & ~4095, 4096):
            if page not in pages:
                uc.mem_map(page, 4096)
                pages.add(page)
        uc.mem_write(TEXT + start, relocated_code[name])
    uc.mem_map(STUB, 4096)
    uc.mem_map(STACK, 4096)
    uc.mem_map(STOP, 4096)

    observed = []

    def hook(emu, address, size, user):
        if address == STOP:
            emu.emu_stop()
            return
        if address not in hooks:
            return
        observed.append((hooks[address], emu.reg_read(UC_X86_REG_RDI)))
        sp = emu.reg_read(UC_X86_REG_RSP)
        ret_addr = struct.unpack("<Q", emu.mem_read(sp, 8))[0]
        emu.reg_write(UC_X86_REG_RAX, 0x12345678)
        emu.reg_write(UC_X86_REG_RSP, sp + 8)
        emu.reg_write(UC_X86_REG_RIP, ret_addr)

    uc.hook_add(UC_HOOK_CODE, hook)
    cases = []
    for name in THUNK_TARGETS:
        values = (
            [0, 1, 999, 1000, 1001, 19999, 20000, 20001, 1000000, 50000000, 0xFFFFFFFE, 0xFFFFFFFF]
            if name == "_nv049597rm"
            else [0]
        )
        for value in values:
            observed.clear()
            uc.reg_write(UC_X86_REG_RDI, value)
            uc.reg_write(UC_X86_REG_RSP, STACK + 0xFF8)
            uc.mem_write(STACK + 0xFF8, struct.pack("<Q", STOP))
            uc.emu_start(TEXT + functions[name][0], STOP, count=100)
            if uc.reg_read(UC_X86_REG_RIP) != STOP or uc.reg_read(UC_X86_REG_RAX) != 0x12345678:
                raise SystemExit(f"Thunk {name}({value}) did not return cleanly through passthrough")
            expected = max(1, value // 1000) if name == "_nv049597rm" else value
            if observed != [(THUNK_TARGETS[name], expected)]:
                raise SystemExit(
                    f"Thunk {name}({value}) observed {observed}, expected {[(THUNK_TARGETS[name], expected)]}"
                )
            cases.append(
                {
                    "function": name,
                    "input": value,
                    "received_OS_argument": expected,
                    "return_register_passthrough": True,
                }
            )

    report = {
        "passed": True,
        "original_sha256": digest,
        "relocation_bindings": links,
        "original_instruction_cases": cases,
        "scope": "Only original thunk instructions run under Unicorn; OS targets intercepted with argument/return recorder. No actual OS delay, native target or GPU execution.",
    }
    report_path = ROOT / "reports/host-time-bindings.json"
    if args.check:
        if not report_path.is_file() or json.loads(report_path.read_text()) != report:
            raise SystemExit(f"Host-time bindings report differs: {report_path}")
    else:
        report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(len(cases), "original RM/OS thunk cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
