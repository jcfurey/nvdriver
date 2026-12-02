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
names=['_nv060125rm','_nv060195rm','_nv059939rm','_nv000307rm','_nv054392rm','_nv054394rm']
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
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 # spec: flags,declared,ROMsig,PCIRsig,vendor,code,class,blocks,last,goodsum,
 # NPDEversion(0=absent),NPDElength,NPDEblocks,NPDElast,NPDEflags,images,platform,count
 base=[0x21,512,0xaa55,0x52494350,0x10de,0,3,1,1,1,0,12,1,1,0,1,0,0]
 specs=[]
 for flags in range(64):
  for good in [0,1]:
   c=base.copy();c[0]=flags;c[9]=good;specs.append(c)
 for index,values in [(1,[0,64,511,512,1024]),(2,[0xaa55,0x4e56,0xbb77,0x1234]),(3,[0x52494350,0x5344504e,0x53494752,0x12345678]),(4,[0x10de,0x1234]),(5,[0,1,2,3,0x70,0x71]),(6,[0,3,0x203,0x10003]),(7,[0,1,2]),(17,[0,7,8,255])]:
  for value in values:
   c=base.copy();c[index]=value;specs.append(c)
 for flags in [0,1,4,8,0x10,0x21,0x2b,0x2f]:
  for ver,length,blocks,last,nflags in [(0x100,10,1,1,0),(0x101,11,1,1,0),(0x100,12,1,1,4),(0x102,12,1,1,0),(0x100,12,2,1,0)]:
   c=base.copy();c[0]=flags;c[1]=1024;c[9]=0;c[10:15]=[ver,length,blocks,last,nflags];specs.append(c)
 for platform in [0,1]:
  for flags in [1,4,5,0x10,0x21,0x25]:
   c=base.copy();c[0]=flags;c[9]=0;c[16]=platform;specs.append(c)
 for flags in [0,1,4,5,8,0x21,0x25]:
  c=base.copy();c[0]=flags;c[1]=1024;c[15]=2;specs.append(c)
 rows=[]
 for spec in specs:
  flags,declared,romsig,pcirsig,vendor,code,cls,blocks,last,good,version,extlen,extblocks,extlast,extflags,images,platform,count=spec
  # Exclude original nonprogress loops; safe Rust diagnoses separately.
  if blocks==0 and flags&4==0:continue
  data=bytearray(2048)
  for n in range(images):
   off=n*512;struct.pack_into('<H',data,off,romsig);struct.pack_into('<H',data,off+0x18,0x40)
   struct.pack_into('<I',data,off+0x40,pcirsig);struct.pack_into('<I',data,off+0x44,0x1db50000|vendor)
   data[off+0x4d:off+0x50]=bytes([(cls>>16)&255,(cls>>8)&255,cls&255]);struct.pack_into('<H',data,off+0x50,blocks);data[off+0x54]=code;data[off+0x55]=((last if n==images-1 else 0)<<7)
   if version:
    struct.pack_into('<H',data,off+0x4a,0x20);struct.pack_into('<IHHHBB',data,off+0x60,0x4544504e,version,extlen,extblocks,extlast<<7,extflags)
   data[off+511]=(-sum(data[off:off+511])+(0 if good else 1))&255
  uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,bytes(data));uc.mem_write(DATA+0x92b,bytes([platform]));w32(DATA+0xcec,0x1db510de)
  diag=bytearray(88);diag[0]=0x34;diag[1]=count;struct.pack_into('<II',diag,0x50,0xaabbccdd,0x11223344);uc.mem_write(DATA+0x20000,bytes(diag))
  allocations.clear();freed.clear();vbios=DATA+0x20000;w64(vbios+0x2e8,DATA+0x100000);w64(vbios+0x168,address('_nv060195rm'));w64(vbios+0x118,address('_nv059939rm'));w64(vbios+0xfd0,0);uc.mem_write(vbios+0x1248,b'\x34')
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RDX,1);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  try:uc.emu_start(address('_nv060125rm'),STOP,count=50000)
  except Exception:
   print('failed',spec,hex(uc.reg_read(UC_X86_REG_RIP)),flush=True);raise
  assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;node=struct.unpack('<Q',uc.mem_read(vbios+0xfd0,8))[0];descriptors=[]
  while node:
   off,size,extension,code=struct.unpack('<IIIB',uc.mem_read(node,13));descriptors.append([off,size,extension,code]);node=struct.unpack('<Q',uc.mem_read(node+16,8))[0]
  diagnostic=uc.mem_read(vbios+0x1248,1)[0]
  if status!=0:assert len(freed)==len(allocations),(spec,freed,allocations)
  rows.append(dict(spec=spec,status=status,diagnostic=diagnostic,descriptors=descriptors))
 # Physical GV100 image: read-only PROM capture described by reports/physical-prom-b3.json.
 physical=None
 capture=R/'target/physical/prom-b3.bin'
 if capture.exists():
  image=capture.read_bytes();uc.mem_write(DATA,bytes(0x40000));uc.mem_write(DATA+0x100000,image);uc.mem_write(DATA+0x92b,bytes([0]));w32(DATA+0xcec,0x1db510de)
  diag=bytearray(88);diag[0]=0x34;uc.mem_write(DATA+0x20000,bytes(diag))
  allocations.clear();freed.clear();vbios=DATA+0x20000;w64(vbios+0x2e8,DATA+0x100000);w64(vbios+0x168,address('_nv060195rm'));w64(vbios+0x118,address('_nv059939rm'));w64(vbios+0xfd0,0);uc.mem_write(vbios+0x1248,b'\x34')
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RDX,1);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  uc.emu_start(address('_nv060125rm'),STOP,count=40000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;node=struct.unpack('<Q',uc.mem_read(vbios+0xfd0,8))[0];found=[]
  while node:
   off,size,extension,code=struct.unpack('<IIIB',uc.mem_read(node,13));found.append([off,size,extension,code]);node=struct.unpack('<Q',uc.mem_read(node+16,8))[0]
  physical=dict(image_sha256=hashlib.sha256(image).hexdigest(),status=status,descriptors=found)
  print('physical image',status,found,flush=True)
 else:
  # Without the capture, keep the recorded original result so the vectors stay complete.
  previous=R/'reports/gpu-pf-rom-descriptor-oracle.json'
  if previous.exists():physical=json.loads(previous.read_text()).get('physical_image')
 lines=['// Actual original descriptor constructor, NPDE and CPU image reader.','const DESCRIPTOR_CASES: &[DescriptorCase] = &[']
 for c in rows:
  entries=c['descriptors']+[[0,0,0,0]]*(4-len(c['descriptors']));assert len(entries)==4
  lines.append('DescriptorCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', diagnostic: '+str(c['diagnostic'])+', count: '+str(len(c['descriptors']))+', entries: '+str(entries)+' },')
 lines.append('];')
 if physical:lines += ['// Original constructor output for the physical GV100 PROM capture: status, then offset, bytes, extension and code type.','#[allow(dead_code)]','const PHYSICAL_DESCRIPTORS: (u32, &[[u32; 4]]) = ('+str(physical['status'])+', &'+str(physical['descriptors'])+');']
 (R/'src/nvidia/src/gpu/rom_descriptor_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-descriptor-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'physical_image':physical,'interceptions':['pure allocation/free recorded and rollback asserted','indirect thunk forwarding','log/assert diagnostics'],'rows':rows,'limits':['No hardware/native calls','Padded RAM prevents original unchecked-read faults; Rust bounds checks tested separately','Allocation failure policy not emulated by bounded Rust storage']},indent=2)+'\n')
 print(len(rows),'original image descriptor cases')
