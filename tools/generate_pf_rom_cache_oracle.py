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
names=['_nv059881rm','_nv059882rm','_nv059883rm','_nv059884rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd,e.get_section_index('.bss')),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA if sym['st_shndx']==rd else 0x70000000)+sym['st_value']+rel['r_addend']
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
 BSS=0x70000000;uc.mem_map(BSS,0x10000)
 allocated=[];freed=[];fail_allocate=False;locked=False
 def hook(uc,pc,size,user):
  global fail_allocate,locked
  if pc==address('_nv052687rm'):
   if fail_allocate:fail_allocate=False;ret(0);return
   size=uc.reg_read(UC_X86_REG_RDI);assert 0<size<=32
   value=DATA+0x100000+len(allocated)*64;allocated.append(value);uc.mem_write(value,bytes(64));ret(value)
  elif pc==address('_nv052701rm'):
   value=uc.reg_read(UC_X86_REG_RDI)
   if value:freed.append(value)
   ret(0)
  elif pc==address('_nv052695rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);src=uc.reg_read(UC_X86_REG_RDX);size=uc.reg_read(UC_X86_REG_RCX);uc.mem_write(dst,bytes(uc.mem_read(src,size)));ret(dst)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc==address('_nv052743rm'):assert not locked;locked=True;ret(0)
  elif pc==address('_nv052747rm'):assert locked;locked=False;ret(0)
  elif pc==address('_nv052745rm'):assert not locked;ret(0)
  elif pc==address('_nv047869rm'):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=20000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  return uc.reg_read(UC_X86_REG_RAX)&0xffffffff
 scenarios=[]
 scenarios.append([[0,8,10,1,1,0],[0,8,10,2,2,0],[1,0,0,0,0,0],[1,0,0,0,0,0],[1,0,0,0,0,0],[0,8,11,3,1,0],[0,8,10,4,0,0],[0,8,10,5,0,1],[1,99,0,0,0,0],[2,0,0,0,1,0],[2,0,0,0,2,0],[0,0,0,0,0,0]])
 scenarios.append([[0,8,i,i+1,0,0] for i in range(32)]+[[0,8,999,9,0,0],[0,8,0,99,0,0]])
 scenarios.append([[0,8,10,i,i,0] for i in range(1,33)]+[[0,8,10,33,33,0],[2,0,0,0,33,0],[0,8,10,34,1,0],[0,8,11,35,34,0],[2,0,0,0,34,0]])
 rows=[]
 for scenario,ops in enumerate(scenarios):
  uc.mem_write(BSS,bytes(0x10000));allocated.clear();freed.clear();w64(BSS+0x8898,1)
  for operation in ops:
   kind,size,checksum,payload,owner,fail=operation;fail_allocate=bool(fail);w64(DATA+0x100,0xdeadbeef)
   if kind==0:
    image=struct.pack('<II',payload,(checksum-payload)&0xffffffff);uc.mem_write(DATA+0x20000,image)
    status=call('_nv059881rm',[DATA+0x100,DATA+0x20000,size,checksum,owner]);published=struct.unpack('<Q',uc.mem_read(DATA+0x100,8))[0]
   elif kind==1:
    ptr=struct.unpack('<Q',uc.mem_read(BSS+0x88a0+size*24,8))[0] if size<32 else 0xdeadbeef
    status=call('_nv059882rm',[ptr]);published=0xdeadbeef
   else:
    status=call('_nv059884rm',[DATA+0x100,DATA+0x108,DATA+0x10c,owner]);published=struct.unpack('<Q',uc.mem_read(DATA+0x100,8))[0]
   count=struct.unpack('<I',uc.mem_read(BSS+0x8ba0,4))[0];owners=struct.unpack('<I',uc.mem_read(BSS+0x8da8,4))[0];entries=[];pointers=[]
   for i in range(count):
    ptr,length,total,refs=struct.unpack('<QIII',uc.mem_read(BSS+0x88a0+i*24,20));pointers.append(ptr);first,second=struct.unpack('<II',uc.mem_read(ptr,8));entries.append([length,total,refs,first,second])
   owner_rows=[]
   for i in range(owners):
    key,target=struct.unpack('<QQ',uc.mem_read(BSS+0x8ba8+i*16,16));owner_rows.append([key,(target-(BSS+0x88a0))//24])
   index=pointers.index(published) if published in pointers else -1
   rows.append(dict(scenario=scenario,op=operation,status=status,published=index,count=count,owners=owners,entries=entries,owner_rows=owner_rows))
  call('_nv059883rm',[])
  assert len(freed)==len(allocated) and set(freed)==set(allocated)
  assert struct.unpack('<I',uc.mem_read(BSS+0x8ba0,4))[0]==0
  assert struct.unpack('<I',uc.mem_read(BSS+0x8da8,4))[0]==0
  assert struct.unpack('<Q',uc.mem_read(BSS+0x8898,8))[0]==0
 lines=['// Original cache .text/.bss mutations and every image byte (8byte inputs).','const CACHE_CASES: &[Case] = &[']
 for row in rows:
  ent=row['entries']+[[0]*5]*(32-row['count']);own=row['owner_rows']+[[0]*2]*(32-row['owners'])
  lines.append('Case { scenario: '+str(row['scenario'])+', op: '+str(row['op'])+', status: '+str(row['status'])+', published: '+str(row['published'])+', count: '+str(row['count'])+', owners: '+str(row['owners'])+', entries: '+str(ent)+', owner_rows: '+str(own)+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_cache_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-cache-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'operations':len(rows),'shutdown_cases':len(scenarios),'interceptions':['CPU allocation/free/copy/zero','mutex serialized contract','logs'],'rows':rows,'limits':['Isolated original text+globalbss; no native/hardware calls','Imagebytes cover8byte fixtures; checksum argument passed directly as helper API requires']},indent=2)+'\n');print(len(rows),'original cache mutation operations')
