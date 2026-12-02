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
names=['_nv016399rm','_nv059939rm','_nv054392rm','_nv054394rm']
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
 allocations=[];freed=[]
 def hook(uc,pc,size,user):
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc==address('_nv052687rm'):
   assert uc.reg_read(UC_X86_REG_RDI)==24;value=DATA+0x30000+len(allocations)*32;allocations.append(value);uc.mem_write(value,bytes(24));ret(value)
  elif pc==address('_nv052701rm'):freed.append(uc.reg_read(UC_X86_REG_RDI));ret(0)
  elif pc==address('_nv052704rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);src=uc.reg_read(UC_X86_REG_RDX);count=uc.reg_read(UC_X86_REG_RCX);assert count<=0x4000;uc.mem_write(dst,bytes(uc.mem_read(src,count)));ret(dst)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 rows=[]
 specs=[]
 for size in [64,512,1024,8192]:
  for version in [0,1,2,3,4]:
   for base in [0,16,64,512,0x1800,3]:
    if version==3 and size<8192:continue
    for signature in [0xaa55,0x4e56,0xbb77,0x1234]:specs.append([size,version,base,signature])
 for spec in specs:
  size,version,base,signature=spec;data=bytearray((i*7+19)&255 for i in range(0x4000))
  struct.pack_into('<I',data,0,0x4947564e);struct.pack_into('<I',data,4,0x100000|(version<<8));struct.pack_into('<I',data,0x14,base)
  if version==3:
   struct.pack_into('<I',data,8,0x20);struct.pack_into('<I',data,0x20,0x100);struct.pack_into('<I',data,0x1100,0x44524652);struct.pack_into('<I',data,0x1108,base)
  struct.pack_into('<H',data,base,signature)
  uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,bytes(data));vbios=DATA+0x20000;w64(vbios+0x2e8,DATA+0x100000);w32(vbios+0x2f0,size);w64(vbios+0x118,address('_nv059939rm'))
  uc.reg_write(UC_X86_REG_RDI,vbios);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv016399rm'),STOP,count=50000);assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;length=struct.unpack('<I',uc.mem_read(vbios+0x2f0,4))[0];out=bytes(uc.mem_read(DATA+0x100000,size))
  # Hash every output byte; Rust fixture uses the same fixed FNV1a projection.
  digest=0xcbf29ce484222325
  for value in out:digest=((digest^value)*0x100000001b3)&0xffffffffffffffff
  rows.append(dict(spec=spec,status=status,bytes=length,digest=digest))
 lines=['// Original prefix normalizer + NVGI locator + CPU image reader.','const NORMALIZE_CASES: &[NormalizeCase] = &[']
 for c in rows:lines.append('NormalizeCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', bytes: '+str(c['bytes'])+', digest: '+str(c['digest'])+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_normalize_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-normalize-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['pure memmove+memset','indirect thunk forwarding','logs'],'rows':rows,'limits':['No native/hardware execution','FNV1a64 projects all mutated bytes; not a cryptographic identity claim','Original source reads use padded RAM; Rust separately rejects unchecked reads']},indent=2)+'\n');print(len(rows),'original prefix normalization cases')
