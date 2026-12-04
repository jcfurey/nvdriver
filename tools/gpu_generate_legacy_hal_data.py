#!/usr/bin/env python3
"""Extract selected immutable legacy HAL interface labels from pinned original ELF."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct

R = Path(__file__).resolve().parents[1]
EXPECTED_SHA256 = '5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
DEFAULT_ANALYSIS_ROOT = Path('/home/geodd/nvidia-driver/analysis-580.178.04')


def find_rm_object() -> Path:
    candidates = []
    if os.environ.get('NV_RS_RM_OBJECT'):
        candidates.append(Path(os.environ['NV_RS_RM_OBJECT']))
    if os.environ.get('NV_RS_KERNEL_SRC'):
        base = Path(os.environ['NV_RS_KERNEL_SRC'])
        candidates.extend([base / 'nvidia/nv-kernel.o_binary', base])
    analysis = Path(os.environ.get('NV_RS_ANALYSIS_ROOT', str(DEFAULT_ANALYSIS_ROOT)))
    candidates.append(analysis / 'extracted/kernel/nvidia/nv-kernel.o_binary')
    candidates.extend([
        Path('/usr/src/nvidia-580.178.04/nvidia/nv-kernel.o_binary'),
        Path('/usr/src/nvidia-srv-580.178.04/nvidia/nv-kernel.o_binary'),
    ])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise SystemExit('Cannot find 580.178.04 nv-kernel.o_binary; set NV_RS_RM_OBJECT or NV_RS_KERNEL_SRC')


def parse_elf64(raw: bytes):
    if len(raw) < 64 or raw[:4] != b'\x7fELF' or raw[4] != 2 or raw[5] != 1:
        raise SystemExit('nv-kernel.o_binary is not a valid 64-bit little-endian ELF file')
    e_shoff, = struct.unpack_from('<Q', raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', raw, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', raw, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = sh0[6]
    hdrs = [struct.unpack_from('<IIQQQQIIQQ', raw, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    str_off, str_size = hdrs[e_shstrndx][4], hdrs[e_shstrndx][5]
    shstr = raw[str_off:str_off + str_size]
    sections = []
    by_name = {}
    for idx, h in enumerate(hdrs):
        nul = shstr.find(b'\x00', h[0])
        name = shstr[h[0]:nul if nul != -1 else len(shstr)].decode('utf-8', errors='replace')
        sections.append((name, h))
        by_name[name] = idx
    return sections, by_name


def main(argv=None) -> None:
    opt = argparse.ArgumentParser(description=__doc__)
    opt.add_argument('--check', action='store_true')
    args = opt.parse_args(argv)

    rm_obj = find_rm_object()
    raw = rm_obj.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != EXPECTED_SHA256:
        raise SystemExit(f'{rm_obj}: sha256 mismatch ({sha} != {EXPECTED_SHA256})')

    sections, by_name = parse_elf64(raw)
    sym_idx = by_name['.symtab']
    sym_h = sections[sym_idx][1]
    sym_entsize = sym_h[9] or 24
    ext = None
    for _, sh in sections:
        if sh[1] == 18 and sh[6] == sym_idx:
            ext = struct.unpack_from(f'<{sh[5] // 4}I', raw, sh[4])
            break
    syms = []
    for i in range(sym_h[5] // sym_entsize):
        _st_name, _st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from('<IBBHQQ', raw, sym_h[4] + i * sym_entsize)
        if st_shndx == 0xFFFF and ext is not None and i < len(ext):
            st_shndx = ext[i]
        syms.append((st_shndx, st_value))

    rel_h = sections[by_name['.rela.rodata']][1]
    rel_entsize = rel_h[9] or 24
    relocs = {}
    for i in range(rel_h[5] // rel_entsize):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', raw, rel_h[4] + i * rel_entsize)
        relocs[r_offset] = (r_info >> 32, r_addend)

    ro_h = sections[by_name['.rodata']][1]
    rodata = raw[ro_h[4]:ro_h[4] + ro_h[5]]
    bases = {
        by_name['.text']: 0x0616F810,
        by_name['.rodata']: 0x0111D660,
        by_name['.data']: 0x00F7E890,
        by_name['.bss']: 0x05FD2180,
    }

    def pointer(address: int) -> int:
        offset = address - 0x0111D660
        r = relocs.get(offset)
        if r is None:
            return struct.unpack_from('<Q', rodata, offset)[0]
        r_sym, r_addend = r
        shndx, st_value = syms[r_sym]
        return bases[shndx] + st_value + r_addend

    setup = [pointer(0x0113B3F0 + i * 8) for i in range(2)]
    entries = [pointer(0x01137F20 + i * 8) for i in range(205)]
    code = (
        '// Original GV100 legacy HAL setup labels; metadata, never native calls.\n'
        'const SETUP_IDENTITY:u64=0x0113b3f0;\n'
        'const SETUP:[u64;2]=[' + ','.join(map(str, setup)) + '];\n'
        '#[rustfmt::skip]\n'
        'const INTERFACES:[u64;205]=[\n'
        + ''.join(str(v) + ',\n' for v in entries)
        + '];\n'
    )
    report = {
        'artifact_sha256': sha,
        'hal_index': 35,
        'setup_identity': 0x0113B3F0,
        'setup': setup,
        'interface_source': 0x01137F20,
        'interface_count': 205,
        'interfaces': entries,
        'scope': 'immutable metadata labels only; method implementations not established by presence',
    }
    target = R / 'src/nvidia/src/gpu/legacy_hal_data.rs'
    meta = R / 'reports/gpu-legacy-hal-data.json'
    if args.check:
        if not target.is_file() or not target.read_text(encoding='utf-8').startswith(code):
            raise SystemExit('src/nvidia/src/gpu/legacy_hal_data.rs differs')
        if not meta.is_file() or json.loads(meta.read_text(encoding='utf-8')) != report:
            raise SystemExit('reports/gpu-legacy-hal-data.json differs')
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        meta.parent.mkdir(parents=True, exist_ok=True)
        suffix = ''
        if target.is_file():
            existing = target.read_text(encoding='utf-8')
            marker = 'const INTERFACES:[u64;205]=[\n'
            pos = existing.find(marker)
            if pos != -1:
                end = existing.find('];\n', pos)
                if end != -1:
                    suffix = existing[end + 3:]
        target.write_text(code + suffix, encoding='utf-8')
        meta.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print('2 setup labels,205 interfaces')


if __name__ == '__main__':
    main()
