#!/usr/bin/env python3
"""Original PCI-ROM getter/comparison and formatted reader in isolated RAM."""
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
names=['_nv030207rm','_nv060058rm','_nv060179rm','_nv000068rm','_nv000069rm','_nv000070rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]
 getter_return_pc=None
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']];assert sym['st_shndx'] in (tx,rd),(sym.name,sym['st_shndx'])
  value=(TEXT if sym['st_shndx']==tx else RODATA)+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:
   if value==TEXT+syms['_nv060058rm']['st_value']-4:getter_return_pc=TEXT+off+4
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
 trace=[];getter_result={}
 assert getter_return_pc is not None
 def hook(uc,pc,size,user):
  if pc==getter_return_pc:getter_result['value']=uc.reg_read(UC_X86_REG_RAX)&0xffff
  elif pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX)
   assert count<=4;uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv046745rm')):ret(0)
  elif pc==address('_nv060179rm'):trace.append(uc.reg_read(UC_X86_REG_RDX)&0xffffffff)
 uc.hook_add(UC_HOOK_CODE,hook)
 def image(length,pointer,device):
  b=bytearray([0xa5])*length
  for offset,value in [(6,0x4242),(0x18,pointer),(pointer+6,device)]:
   if offset+2<=len(b):struct.pack_into('<H',b,offset,value)
  return b
 rows=[]
 for primary,fallback,pointer,device,pci in itertools.product([-1,0,8,25,26,32,64,0x10008],[-1,64],[0,0x10,0x20,0xffff],[0,0x1db5,0xffff],[0,0x1f8,0xffff]):
  if primary<0 and fallback<0:continue
  uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,bytes(0x10008));uc.mem_write(DATA+0x200000,bytes(0x10008));trace.clear();getter_result.clear()
  uc.mem_write(DATA+0xcee,struct.pack('<H',pci));uc.mem_write(DATA+0x10000+0x50,b'\x00')
  for length,object_offset,data_offset,base_field,len_field,gpu_field in [(primary,0x20000,0x100000,0x2e8,0x2f0,0x20c8),(fallback,0x30000,0x200000,0x130,0x138,0x20d0)]:
   if length>=0:
    w64(DATA+gpu_field,DATA+object_offset);w64(DATA+object_offset+base_field,DATA+data_offset);w32(DATA+object_offset+len_field,length)
    if length:uc.mem_write(DATA+data_offset,bytes(image(length,pointer,device)))
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,DATA+0x10000);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xfff8,STOP)
  uc.emu_start(address('_nv030207rm'),STOP,count=10000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  assert len(trace)==2 and trace[0]==0x18
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  selected=image(primary if primary>=0 else fallback,pointer,device)
  offset=trace[1];rom_device=getter_result['value']
  rows.append(dict(primary=primary,fallback=fallback,pointer=pointer,device=device,pci=pci,status=status,rom_device=rom_device,second_offset=offset))
 lines=['// Original .text comparison/getter/format-reader oracle; no native/hardware execution.','const PCIROM_CASES: &[Case] = &[']
 for c in rows:lines.append('Case { '+', '.join(f'{k}: {v}' for k,v in c.items())+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/pf_pcirom_vectors.rs').write_text('\n'.join(lines)+'\n')
 report={'artifact_sha256':SHA,'functions_executed':names,'cases':len(rows),'format':'original .rodata w\\0 string and original format w parser','interceptions':['NVOC ancestor/typecast resolve already-owned GPU','pure memset zero-fill','logging callbacks'], 'excluded':['Missing images or VBIOS+50 disabled leave original getter scratch uninitialized; no deterministic parity assertion for these states.'],'rows':rows}
 (R/'reports/gpu-pf-pcirom-oracle.json').write_text(json.dumps(report,indent=2)+'\n');print(len(rows),'original PCI-ROM instruction cases')
