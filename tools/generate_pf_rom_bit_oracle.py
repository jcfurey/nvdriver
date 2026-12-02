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
names=['_nv000892rm','_nv000890rm','_nv060166rm','_nv060179rm','_nv000068rm','_nv000069rm','_nv000070rm']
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
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 def image(spec):
  size,pos,good,length,existing,second=spec;data=bytearray([0x11]*512)
  for p,valid in [(pos,good),(second,1)]:
   if p==0xffffffff:continue
   data[p:p+6]=bytes([0xff,0xb8,0x42,0x49,0x54,0]);data[p+8]=length
   if length>=7:
    data[p+6]=0;data[p+6]=(-sum(data[p:p+length])+(0 if valid else 1))&255
  return data
 specs=[]
 for size in [3,4,6,9,16,32,64,128]:
  for pos in [0,1,8,32,0xffffffff]:
   for good in [0,1]:
    for length in [0,8,9,10]:specs.append([size,pos,good,length,0,0xffffffff])
 for size in [3,6,32,64]:
  for pos in [0,1,0xffffffff]:
   for existing in [0,4,99]:specs.append([size,pos,1,10,existing,0xffffffff])
 for pos in [0,1,8]:
  for good in [0,1]:specs.append([128,pos,good,10,0,64])
 rows=[]
 for spec in specs:
  size,pos,good,length,existing,second=spec;data=image(spec)
  uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,bytes(data));vbios=DATA+0x20000;w64(DATA+0x20c8,vbios);w64(vbios+0x2e8,DATA+0x100000);w32(vbios+0x2f0,size);w32(vbios+0x2f8,existing)
  uc.reg_write(UC_X86_REG_RDI,vbios);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv000892rm'),STOP,count=100000);assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;offset=struct.unpack('<I',uc.mem_read(vbios+0x2f8,4))[0];rows.append(dict(spec=spec,status=status,offset=offset))
 lines=['// Original BIT scan/checksum and complete formatted reader.','const BIT_CASES: &[Case] = &[']
 for c in rows:lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', offset: '+str(c['offset'])+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_bit_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-bit-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['already-owned NVOC ancestor/typecast','pure memset','logs'],'rows':rows,'limits':['No native or hardware calls','Unsigned-loop-bound underflow lengths<3 excluded and rejected by Rust']},indent=2)+'\n');print(len(rows),'original BIT discovery cases')
