#!/usr/bin/env python3
"""Execute four original timer interrupt leaves with scripted MMIO only."""
import argparse
import hashlib
import itertools
import json
import struct
import warnings
from pathlib import Path

warnings.filterwarnings('ignore', category=UserWarning, module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9

parser = argparse.ArgumentParser()
parser.add_argument('--check', action='store_true')
options = parser.parse_args()
root = Path(__file__).resolve().parents[1]
artifact = Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
sha = '5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
assert hashlib.sha256(artifact.read_bytes()).hexdigest() == sha
TEXT, DATA, STACK, STOP = 0x10000000, 0x30000000, 0x40000000, 0x50000000
names = ['_nv059571rm', '_nv059576rm', '_nv059635rm', '_nv059648rm']
with artifact.open('rb') as stream:
    elf = ELFFile(stream)
    symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
    syms = {s.name: s for s in symbols}
    text = bytearray(elf.get_section_by_name('.text').data())
    section = elf.get_section_index('.text')
    spans = [(syms[n]['st_value'], syms[n]['st_size']) for n in names]
    for rel in elf.get_section_by_name('.rela.text').iter_relocations():
        off = rel['r_offset']
        if not any(start <= off < start + size for start, size in spans):
            continue
        symbol = symbols[rel['r_info_sym']]
        assert symbol['st_shndx'] == section and rel['r_info_type'] in (2, 4)
        struct.pack_into('<i', text, off, TEXT + symbol['st_value'] + rel['r_addend'] - (TEXT + off))
    hooks = {TEXT + syms[n]['st_value']: n for n in ['_nv053907rm', '_nv053913rm']}
    entries = [TEXT + syms[n]['st_value'] for n in names]
uc = Uc(UC_ARCH_X86, UC_MODE_64)
for address, size in [(TEXT, (len(text) + 4095) & ~4095), (DATA, 0x20000), (STACK, 0x10000), (STOP, 4096)]:
    uc.mem_map(address, size)
uc.mem_write(TEXT, bytes(text))
GPU, TIMER = DATA, DATA + 0x10000
events = []
value = 0

def ret(result):
    sp = uc.reg_read(UC_X86_REG_RSP)
    pc = struct.unpack('<Q', uc.mem_read(sp, 8))[0]
    uc.reg_write(UC_X86_REG_RAX, result)
    uc.reg_write(UC_X86_REG_RSP, sp + 8)
    uc.reg_write(UC_X86_REG_RIP, pc)

def hook(emulator, pc, size, user):
    if pc == STOP:
        emulator.emu_stop()
        return
    name = hooks.get(pc)
    if name is None:
        return
    a, b, c, d, x, y = [emulator.reg_read(reg) for reg in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)]
    assert (a, b, c) == (GPU + 0x4120, 0, 0)
    if name == '_nv053907rm':
        assert x == 0 and d in (0x9100, 0x9140)
        events.append((0, d, value))
        ret(value)
    else:
        assert d == 0x9140 and y == 0
        events.append((1, d, x & 0xffffffff))
        # Original body ignores the write helper's result.
        ret(0x56)

uc.hook_add(UC_HOOK_CODE, hook)
rows = []
for operation, value, initial in itertools.product(range(4), [0, 1, 2, 3, 0xa5a5a5a5, 0xffffffff, 0x80000000], [0, 1, 0xff]):
    events = []
    uc.mem_write(DATA, bytes(0x20000))
    uc.mem_write(TIMER + 0x251d, bytes([initial]))
    for reg, argument in [(UC_X86_REG_RDI, GPU), (UC_X86_REG_RSI, TIMER), (UC_X86_REG_RDX, 0), (UC_X86_REG_RSP, STACK + 0xfff8), (UC_X86_REG_RBP, STACK + 0x8000)]:
        uc.reg_write(reg, argument)
    uc.mem_write(STACK + 0xfff8, struct.pack('<Q', STOP))
    uc.emu_start(entries[operation], STOP, count=500)
    assert uc.reg_read(UC_X86_REG_RIP) == STOP
    rows.append({'operation': operation, 'value': value, 'initial': initial, 'result': uc.reg_read(UC_X86_REG_RAX) & 0xffffffff, 'final_marker': uc.mem_read(TIMER + 0x251d, 1)[0], 'events': events})
generated = ['// Actual original timer pending/enable bodies; scripted MMIO leaves.', '#[rustfmt::skip]', 'const CASES: &[Case] = &[']
for row in rows:
    fields = ', '.join(f'{key}: {row[key]}' for key in ['operation', 'value', 'initial', 'result', 'final_marker'])
    events_text = ','.join('(' + ','.join(map(str, event)) + ')' for event in row['events'])
    generated.append('Case { ' + fields + ', events: &[' + events_text + '] },')
generated = '\n'.join(generated + ['];', ''])
target = root / 'src/nvidia/src/gpu/timer/interrupt_vectors.rs'
if options.check:
    assert target.read_text() == generated, 'Original timer interrupt vectors changed'
else:
    target.write_text(generated)
report = {'passed': True, 'artifact_sha256': sha, 'functions': names, 'cases': len(rows), 'scope': 'Actual original instruction execution with only the read/write register leaves intercepted. Not physical GPU execution or a complete StateLoad.', 'rows': rows}
(root / 'reports/timer-interrupt-original.json').write_text(json.dumps(report, indent=2) + '\n')
print(len(rows), 'original timer interrupt cases')
