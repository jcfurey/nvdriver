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
names=['_nv000066rm','_nv000071rm','_nv000056rm','_nv000063rm','_nv000068rm','_nv000069rm','_nv000070rm']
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
 def hook(uc,pc,size,user):
  if pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm'),address('_nv046747rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 specs=[]
 for version in [0x39,0x40,0x41,0x42,0x43,0x44]:
  for length in [0,22,23,24,25,26,27,34,35,36,52,53,60]:
   for magic in [0x4edcbdcb,0x12345678]:specs.append([256,32,version,length,0xc0,magic])
 for version in [0x40,0x42,0x43]:
  for declared in [33,54,55,56,57,58,59,66,67,84,85,256]:specs.append([declared,32,version,60,0xc0,0x4edcbdcb])
 for flags in [0,0x40,0x80,0xc0,0xff]:
  for version in [0x40,0x43]:specs.append([256,32,version,60,flags,0x4edcbdcb])
 rows=[]
 def call(name,args):
  for reg,val in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX],args):uc.reg_write(reg,val)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=100000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  return uc.reg_read(UC_X86_REG_RAX)&0xffffffff
 for spec in specs:
  declared,offset,version,length,flags,magic=spec;data=bytearray((i*7+3)&255 for i in range(256));data[offset:offset+4]=bytes([version,length,5,8]);struct.pack_into('<I',data,offset+(8 if version==0x43 else 6),magic);data[offset+(36 if version==0x43 else 22)]=flags
  uc.mem_write(DATA,bytes(0x50000));uc.mem_write(DATA+0x100000,bytes(data));vbios=DATA+0x30000;dcb=DATA+0x40000;w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w64(vbios+0x2e8,DATA+0x100000);w32(vbios+0x2f0,declared);w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344);uc.mem_write(DATA+0x20000,bytes([0xa5])*60)
  status=call('_nv000066rm',[DATA,DATA+0x20000,offset]);output=list(uc.mem_read(DATA+0x20000,60));gate=call('_nv000071rm',[DATA,offset]);primary=struct.unpack('<I',uc.mem_read(vbios+0x510,4))[0];field=struct.unpack('<I',uc.mem_read(dcb+0x17c,4))[0]
  assert bytes(uc.mem_read(DATA+0x100000,256))==bytes(data);rows.append(dict(spec=spec,status=status,output=output,gate=gate,primary=primary,dcb=field))
 lines=['// Original DCB header parser and gate, complete original CPU formatted reader.','const DCB_CASES: &[Case] = &[']
 for c in rows:lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', output: '+str(c['output'])+', gate: '+str(c['gate'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_dcb_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-dcb-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['pure memset','logs'],'rows':rows,'limits':['No native/hardware calls','Actual primary VBIOS and DCB metadata objects present','Unchecked initial version byte always physically backed; Rust unbacked input rejected separately']},indent=2)+'\n');print(len(rows),'original DCB header/gate cases')
