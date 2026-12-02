#!/usr/bin/env python3
"""Original selected-candidate constructor tail and descriptor sizing in isolated RAM."""
from pathlib import Path
import hashlib,itertools,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000
names=['_nv059989rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA)+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:
   value-=TEXT+off
  else:assert rel['r_info_type']==11
  struct.pack_into('<i',text,off,value)
 uc=Uc(UC_ARCH_X86,UC_MODE_64);uc.mem_map(TEXT,(len(text)+4095)&~4095);uc.mem_write(TEXT,bytes(text));uc.mem_map(RODATA,(len(rodata)+4095)&~4095);uc.mem_write(RODATA,rodata)
 uc.mem_map(DATA,0x400000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096)
 address=lambda n:TEXT+syms[n]['st_value']
 def w32(a,v):uc.mem_write(a,struct.pack('<I',v))
 def w64(a,v):uc.mem_write(a,struct.pack('<Q',v))
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);rip=struct.unpack('<Q',uc.mem_read(rsp,8))[0]
  uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,rip)
 rows=[]
 patterns=[[],[0],[0xe0],[0,0xe0],[0xe0,0],[0,0,0xe0],[0xe0,0xe0,0],[0,0xe0,0xe0],[1,0,0xe0],[0xe0,1,0]]
 for codes in patterns:
  for offset in [0,16,4096,0xfffffff0]:
   for count in [0,32,0xfffffff0]:
    uc.mem_write(DATA,bytes(0x10000));vbios=DATA+0x2000;entries=[]
    for i,code in enumerate(codes):
     entry=[(offset+i*7)&0xffffffff,(count+i*3)&0xffffffff,code];entries.append(entry);node=DATA+0x5000+i*32;uc.mem_write(node,struct.pack('<IIIB3xQ',entry[0],entry[1],0,entry[2],node+32 if i+1<len(codes) else 0))
    w64(vbios+0xfd0,DATA+0x5000 if codes else 0);uc.reg_write(UC_X86_REG_RDI,0);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv059989rm'),STOP,count=2000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
    rows.append(dict(entries=entries,result=uc.reg_read(UC_X86_REG_RAX)&0xffffffff))
 lines=['// Actual original059989 descriptor traversal/wrapping arithmetic.','const SIZE_CASES: &[SizeCase] = &[']
 for c in rows:lines.append('SizeCase { entries: '+str(c['entries']+[[0,0,0]]*(3-len(c['entries'])))+', count: '+str(len(c['entries']))+', result: '+str(c['result'])+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_security_size_vectors.rs').write_text('\n'.join(lines)+'\n');(R/'reports/gpu-pf-rom-security-size-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,interceptions=[],limits=['Descriptor nodes supplied in isolated RAM; actual original traversal and arithmetic execute, no native calls']),indent=2)+'\n');print(len(rows),'original security size cases')
