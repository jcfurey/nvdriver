#!/usr/bin/env python3
"""Original PROM read helper in isolated RAM; only MMIO leaf intercepted."""
from pathlib import Path
import hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;STOP=0x60000000;THUNK=STOP+0x100
names=['_nv054392rm','_nv057325rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());tx=e.get_section_index('.text');spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=THUNK+rel['r_addend']
  else:
   assert sym['st_shndx']==tx,sym.name
   value=TEXT+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:value-=TEXT+off
  else:assert rel['r_info_type']==11
  struct.pack_into('<i',text,off,value)
 uc=Uc(UC_ARCH_X86,UC_MODE_64);uc.mem_map(TEXT,(len(text)+4095)&~4095);uc.mem_write(TEXT,bytes(text));uc.mem_map(DATA,0x20000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096)
 addr=lambda name:TEXT+syms[name]['st_value']
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);pc=struct.unpack('<Q',uc.mem_read(rsp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,pc)
 trace=[]
 def hook(uc,pc,size,user):
  if pc==THUNK:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc==addr('_nv053907rm'):
   offset=uc.reg_read(UC_X86_REG_RCX)&0xffffffff;trace.append(offset);ret(offset^0x12345678)
  elif pc in (addr('_nv047869rm'),addr('_nv046745rm')):raise AssertionError('unexpected original error path')
 uc.hook_add(UC_HOOK_CODE,hook)
 uc.mem_write(DATA+0x20f0,struct.pack('<Q',DATA+0x10000));uc.mem_write(DATA+0x10198,struct.pack('<Q',addr('_nv057325rm')))
 rows=[]
 for offset in [0,4,8,12,0x100,0x1000,0x7fffc]:
  trace.clear();uc.reg_write(UC_X86_REG_RDI,3);uc.reg_write(UC_X86_REG_RSI,DATA);uc.reg_write(UC_X86_REG_RDX,offset);uc.reg_write(UC_X86_REG_RCX,4);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP));uc.emu_start(addr('_nv054392rm'),STOP,count=2000)
  assert uc.reg_read(UC_X86_REG_RIP)==STOP
  result=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  assert trace==[0x300000+offset] and result==(trace[0]^0x12345678),(offset,trace,result)
  rows.append({'image_offset':offset,'actual_read_offsets':list(trace),'result':result})
 (R/'reports/gpu-pf-rom-read-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'original_functions':names,'intercepted':'Only raw MMIO _nv053907rm; indirect thunk executes actual callback target','passed':True,'cases':rows,'limits':['Isolated instruction execution; no physical registers or native driver calls','Aligned32 read subset only; original byte-tail is not substituted']},indent=2)+'\n')
 print(len(rows),'original aligned PROM read cases passed')
