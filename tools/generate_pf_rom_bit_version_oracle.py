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
names=['_nv000891rm','_nv060179rm','_nv000068rm','_nv000069rm','_nv000070rm']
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
 # declared,table,headerbytes,entrybytes,count,order,Bversion,iversion,BtokenVersion,itokenVersion,Boffset,ioffset,disabled
 base=[1024,32,12,8,2,0,0x12340001,0x12340002,1,1,256,384,0];specs=[]
 for entrybytes in [0,5,6,7,8,12]:
  for count in [0,1,2]:
   for order in [0,1]:
    for mismatch in [0,1]:
     c=base.copy();c[3]=entrybytes;c[4]=count;c[5]=order;c[7]^=mismatch<<16;specs.append(c)
 for index,values in [(0,[0,32,43,44,55,56,64,256,277,278,394,395,1024]),(1,[0,17]),(2,[0,12,16]),(5,[2,3,4]),(8,[0,2,3,255]),(9,[0,2,3,255]),(10,[1000,65535]),(11,[1000,65535]),(12,[1])]:
  for value in values:
   c=base.copy();c[index]=value;specs.append(c)
 for order in [0,1,2,3,4]:
  c=base.copy();c[4]=3;c[5]=order;specs.append(c)
 rows=[]
 for spec in specs:
  declared,table,headerbytes,entrybytes,count,order,bversion,iversion,btoken,itoken,boff,ioff,disabled=spec;data=bytearray(1024)
  data[table+8:table+11]=bytes([headerbytes,entrybytes,count])
  ids=[0x42,0x69,0x42] if order==0 else [0x69,0x42,0x69] if order==1 else [0x78,0x79,0x42] if order==2 else [0x42,0x42,0x42] if order==3 else [0x42,0x69,0x42]
  for index in range(count):
   position=table+headerbytes+entrybytes*index;ident=ids[index];version=btoken if ident==0x42 else itoken;pointer=boff if ident==0x42 else ioff
   data[position:position+4]=bytes([ident,version,22 if ident==0x42 else 11,0])
   if entrybytes<8:struct.pack_into('<H',data,position+4,pointer&0xffff)
   else:struct.pack_into('<I',data,position+4,pointer)
  if boff+22<=len(data):struct.pack_into('<I',data,boff,bversion)
  if ioff+11<=len(data):struct.pack_into('<I',data,ioff,iversion)
  uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,bytes(data));vbios=DATA+0x20000;w64(DATA+0x20c8,vbios);w64(vbios+0x2e8,DATA+0x100000);w32(vbios+0x2f0,declared);uc.mem_write(vbios+0x50,bytes([disabled]))
  uc.reg_write(UC_X86_REG_RDI,vbios);uc.reg_write(UC_X86_REG_RSI,table);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv000891rm'),STOP,count=100000);assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert bytes(uc.mem_read(DATA+0x100000,len(data)))==bytes(data);rows.append(dict(spec=spec,status=status))
 lines=['// Original BIT table B/i policy and complete formatted reader.','const VERSION_CASES: &[VersionCase] = &[']
 for c in rows:lines.append('VersionCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_bit_version_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-bit-version-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['already-owned NVOC ancestor/typecast','pure memset','logs'],'rows':rows,'limits':['No native/hardware calls','Image bytes verified unchanged after every original check']},indent=2)+'\n');print(len(rows),'original BIT B/i policy cases')
