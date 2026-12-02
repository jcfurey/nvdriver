#!/usr/bin/env python3
"""Original032983 lookup of selected GR netlist; private CPU RAM only."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x20000000;STACK=0x30000000;STOP=0x40000000
with P.open('rb')as f:
 e=ELFFile(f);s=next(s for s in e.get_section_by_name('.symtab').iter_symbols()if s.name=='_nv032983rm');code=e.get_section_by_name('.text').data()[s['st_value']:s['st_value']+s['st_size']];assert not any(s['st_value']<=r['r_offset']<s['st_value']+s['st_size']for r in e.get_section_by_name('.rela.text').iter_relocations())
original=(R/'analysis/gr-580/gv100-netlist.bin').read_bytes();assert hashlib.sha256(original).hexdigest()=='80736400866ad5bee2ab5562045eea95be2edf1cae2927f6be88080a12eeefa8'
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,4096),(DATA,0x20000),(STACK,0x10000),(STOP,4096)]:uc.mem_map(base,size)
uc.mem_write(TEXT,code);rows=[];null_cases=0
for variant in range(4):
 blob=bytearray(original)
 if variant==1:struct.pack_into('<I',blob,4,0)
 if variant==2:struct.pack_into('<I',blob,20,struct.unpack_from('<I',blob,8)[0])
 if variant==3:struct.pack_into('<I',blob,0,0xdeadbeef)
 uc.mem_write(DATA,bytes(blob))
 for id in list(range(61))+[0xffffffff]:
  expected=None
  for outputs in range(4):
   ptr_out=STACK+0x100 if outputs&1 else 0;size_out=STACK+0x110 if outputs&2 else 0;uc.mem_write(STACK,bytes(0x10000));uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP));uc.mem_write(STACK+0x100,struct.pack('<Q',0xaabbccdd));uc.mem_write(STACK+0x110,struct.pack('<I',0x11223344))
   for reg,value in [(UC_X86_REG_RDI,0),(UC_X86_REG_RSI,0),(UC_X86_REG_RDX,DATA),(UC_X86_REG_RCX,id),(UC_X86_REG_R8,ptr_out),(UC_X86_REG_R9,size_out),(UC_X86_REG_RSP,STACK+0xfff8)]:uc.reg_write(reg,value)
   uc.emu_start(TEXT,STOP,count=5000);assert uc.reg_read(UC_X86_REG_RIP)==STOP;status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;offset=struct.unpack('<Q',uc.mem_read(STACK+0x100,8))[0];size=struct.unpack('<I',uc.mem_read(STACK+0x110,4))[0]
   if status:assert status==0xffff and offset==0xaabbccdd and size==0x11223344
   else:
    if outputs&1:assert DATA<=offset<=DATA+len(blob);offset-=DATA
    else:assert offset==0xaabbccdd
    if not outputs&2:assert size==0x11223344
   if outputs==3:expected=(offset,size,status)
   null_cases+=1
  rows.append((variant,id,*expected))
text='// Complete original032983; all optional output combinations executed.\n#[rustfmt::skip]\nconst ORIGINAL_LOOKUPS:&[(u32,u32,u64,u32,u32)]=&[\n'+''.join(f'({v},{i},{o},{n},{s}),\n'for v,i,o,n,s in rows)+'];\n';dest=R/'src/nvidia/tests/data/gr_netlist_vectors.rs'
if options.check:assert dest.read_text()==text
else:dest.write_text(text)
(R/'reports/gr-netlist-original.json').write_text(json.dumps({'scope':'Complete original032983 in Unicorn; selected actual126472-byte netlist, emptytable, duplicatefirst-id, uninterpretedheaderword, alloptionaloutputcombinations. Malformed out-of-bounds originals are not executed. No hardware access.','REA_records':'reports/gr-netlist-rea/index.json','artifact_sha256':SHA,'netlist_sha256':hashlib.sha256(original).hexdigest(),'original_executions':null_cases,'lookup_vectors':len(rows),'vector_sha256':hashlib.sha256(text.encode()).hexdigest()},indent=2)+'\n');print(null_cases,'whole original032983 lookups')
