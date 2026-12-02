#!/usr/bin/env python3
"""Original PCI-ROM getter/comparison and formatted reader in isolated RAM."""
from pathlib import Path
import argparse,hashlib,itertools,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check',action='store_true',help='compare generated Rust vectors without rewriting them; refresh JSON evidence')
args=parser.parse_args()
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000
names=['_nv059886rm','_nv043742rm']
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
 trace=[];failure=0;failure_status=0;create_spec=None;map_spec=None;size=0;descriptor=DATA+0x10000;target=DATA+0x20000
 def hook(uc,pc,n,user):
  global create_spec,map_spec
  if pc==address('_nv043694rm'):
   trace.append(1);rsp=uc.reg_read(UC_X86_REG_RSP);cache=struct.unpack('<Q',uc.mem_read(rsp+8,8))[0];flags=struct.unpack('<Q',uc.mem_read(rsp+16,8))[0]
   create_spec=[uc.reg_read(UC_X86_REG_RDX),uc.reg_read(UC_X86_REG_RCX),uc.reg_read(UC_X86_REG_R8),uc.reg_read(UC_X86_REG_R9),cache,flags]
   if failure==1 or size==0:ret(failure_status if failure==1 else 0x1f)
   else:uc.mem_write(descriptor,bytes(0x180));w64(uc.reg_read(UC_X86_REG_RDI),descriptor);ret(0)
  elif pc==address('_nv043691rm'):
   trace.append(2);assert struct.unpack('<I',uc.mem_read(descriptor+0xa0,4))[0]==0x3d;ret(failure_status if failure==2 else 0)
  elif pc==address('_nv043741rm'):
   trace.append(3);map_spec=[uc.reg_read(UC_X86_REG_RSI),uc.reg_read(UC_X86_REG_RDX),uc.reg_read(UC_X86_REG_RCX),uc.reg_read(UC_X86_REG_R8)]
   if failure==3:ret(failure_status)
   else:
    w64(uc.reg_read(UC_X86_REG_R9),target);rsp=uc.reg_read(UC_X86_REG_RSP);w64(struct.unpack('<Q',uc.mem_read(rsp+8,8))[0],0x314159);ret(0)
  elif pc==address('_nv052695rm'):
   trace.append(4);assert uc.reg_read(UC_X86_REG_RDI)==target;count=uc.reg_read(UC_X86_REG_RCX);assert count==size and uc.reg_read(UC_X86_REG_RSI)==size
   uc.mem_write(target,bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RDX),count)));ret(0)
  elif pc==address('_nv043775rm'):
   trace.append(5);assert uc.reg_read(UC_X86_REG_RDI)==descriptor and uc.reg_read(UC_X86_REG_RSI)==1 and uc.reg_read(UC_X86_REG_RDX)==target and uc.reg_read(UC_X86_REG_RCX)==0x314159;ret(0)
  elif pc==address('_nv043704rm'):trace.append(6);ret(0)
  elif pc==address('_nv043699rm'):trace.append(7);ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 specs=[]
 for route in range(4):
  for size in [0,1,15,16,513]:
   for failure in range(4):specs.append([route<<4,size,1,0,failure,0x51])
 for route in range(4):
  for image in [0,1]:
   for failure in range(4):specs.append([(route<<4)|0xa5a5000f,513,image,1,failure,0x1f])
 for route in range(4):specs.append([route<<4,16,0,0,0,0x51])
 rows=[]
 for spec in specs:
  field,size,image,existing,failure,failure_status=spec;trace.clear();create_spec=None;map_spec=None
  uc.mem_write(DATA,bytes(0x40000));data=bytes((i*7+3)&255 for i in range(size));uc.mem_write(DATA+0x100000,data);vbios=DATA+0x30000;w32(DATA+0x530c,field);w64(vbios+0x2e8,DATA+0x100000 if image else 0);w32(vbios+0x2f0,size);w64(vbios+0x1720,descriptor if existing else 0);w32(descriptor+0xa0,0x3d);uc.mem_write(target,bytes([0x5a])*16)
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv059886rm'),STOP,count=20000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;present=struct.unpack('<Q',uc.mem_read(vbios+0x1720,8))[0]!=0;tag=struct.unpack('<I',uc.mem_read(descriptor+0xa0,4))[0] if present else 0
  content=bytes(uc.mem_read(target,16 if existing else size)) if present else b'';digest=0xcbf29ce484222325
  for value in content:digest=((digest^value)*0x100000001b3)&0xffffffffffffffff
  rows.append(dict(spec=spec,status=status,present=present,tag=tag,digest=digest,trace=list(trace),create=create_spec,map=map_spec))
 lines=['// Original FWsecurity copy wrapper and placement policy; OS descriptor operations supplied.','const FW_CASES: &[Case] = &[']
 for c in rows:lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', present: '+str(c['present']).lower()+', tag: '+str(c['tag'])+', digest: '+str(c['digest'])+', count: '+str(len(c['trace']))+', trace: '+str(c['trace']+[0]*(7-len(c['trace'])))+', create: '+str(c['create'] or [0]*6)+', mapping: '+str(c['map'] or [0]*4)+' },')
 lines.append('];')
 vector_path=R/'src/nvidia/src/gpu/rom_fw_vectors.rs'
 generated=('\n'.join(lines)+'\n').encode('utf-8')
 matches=vector_path.is_file() and vector_path.read_bytes()==generated
 if not args.check:vector_path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-fwcopy-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['narrow descriptorcreate/allocate/map/copy/unmap/free/destroy; exactarguments/order observed'],'rows':rows,'limits':['No native/hardware access','Allocator internals are not emulated; actual Linuxphysical/cache service validated separately','Cleanupfailure extension not a deterministic originalcase']},indent=2)+'\n');print(len(rows),'original FWsecurity copy cases')
 if args.check:
  if not matches:raise SystemExit('Generated Rust vectors differ: '+str(vector_path)+'; rerun without --check to regenerate')
  print('Rust vectors match:',vector_path.relative_to(R))
