#!/usr/bin/env python3
"""Actual original owned-cache source acquisition prefix in isolated RAM."""
from pathlib import Path
import argparse,hashlib,itertools,json,struct,warnings
from collections import deque
from bisect import bisect_right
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
names=['_nv059933rm', '_nv059989rm', '_nv016399rm', '_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm', '_nv000893rm', '_nv059839rm', '_nv000892rm', '_nv000890rm', '_nv000891rm', '_nv000071rm', '_nv000066rm', '_nv000056rm', '_nv000063rm', '_nv000307rm', '_nv054392rm', '_nv021800rm', '_nv021799rm', '_nv000062rm', '_nv005958rm', '_nv005815rm', '_nv060125rm', '_nv060195rm', '_nv059939rm', '_nv054394rm', '_nv059881rm', '_nv059882rm', '_nv059883rm', '_nv059884rm', '_nv059886rm', '_nv043742rm', '_nv059975rm', '_nv059908rm', '_nv060087rm', '_nv060180rm', '_nv060173rm', '_nv006035rm', '_nv052404rm', '_nv006018rm', '_nv049791rm', '_nv049790rm']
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
 uc.mem_map(DATA,0x1000000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096)
 address=lambda n:TEXT+syms[n]['st_value']
 def w32(a,v):uc.mem_write(a,struct.pack('<I',v))
 def w64(a,v):uc.mem_write(a,struct.pack('<Q',v))
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);rip=struct.unpack('<Q',uc.mem_read(rsp,8))[0]
  uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,rip)
 BSS=0x70000000;uc.mem_map(BSS,0x10000)
 def image(kind):
  if kind==0:return None
  if kind==1:return b''
  data=bytearray(512 if kind!=7 else 0x80001);struct.pack_into('<H',data,0,0xaa55);struct.pack_into('<H',data,0x18,0x40);struct.pack_into('<II',data,0x40,0x52494350,0x1db510de);data[0x4f]=3;data[0x50]=1;data[0x55]=0x80
  if kind!=5:
   data[0x80:0x8c]=bytes([0xff,0xb8,ord('B'),ord('I'),ord('T'),0,0,0,12,8,2,0]);data[0x8b]=(-sum(data[0x80:0x8b]))&255
   struct.pack_into('<BBHI',data,0x8c,ord('B'),1,22,0x100);struct.pack_into('<BBHI',data,0x94,ord('i'),1,11,0x180);struct.pack_into('<I',data,0x100,0x12340001);struct.pack_into('<I',data,0x180,0x12340002)
  struct.pack_into('<H',data,0x36,0x1a0);data[0x1a0:0x1a4]=bytes([0x40,23,5,8]);struct.pack_into('<I',data,0x1a6,0x4edcbdcb if kind!=4 else 0x12345678)
  if kind==6:struct.pack_into('<H',data,0,0x1234)
  data[511]=(-sum(data[:511])+(1 if kind==3 else 0))&255
  if kind in [8,9]:
   prefix=bytearray(16);struct.pack_into('<III',prefix,0,0x4947564e,0x80100,0);struct.pack_into('<I',prefix,12,16);data=prefix+data
   if kind==9:struct.pack_into('<H',data,16,0x1234)
  return data
 vbios=DATA+0x20000;dcb=DATA+0x30000;chip=DATA+0x40000;rm=DATA+0x41000;pmu=DATA+0x50000;input_address=DATA+0x800000
 allocations=[];freed=[];cpu_requests=[];stage_status={};current=None;next_allocation=DATA+0x100000;stop_kind=None;cache_attempted=False;query_count=0;load_count=0;locked=False;sourcing=False
 selected_pc=TEXT+(0x63cd770-0x616f810);logs={address(n) for n in ['_nv047869rm','_nv047868rm','_nv047867rm','_nv046745rm','_nv046747rm','_nv046744rm']}
 def hook(uc,pc,size,user):
  global next_allocation,stop_kind,cache_attempted,query_count,load_count,locked
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif sourcing and pc==selected_pc:stop_kind='selected';uc.emu_stop()
  elif sourcing and pc==address('_nv000306rm'):stop_kind='acpi';uc.emu_stop()
  elif sourcing and pc==address('_nv060125rm') and uc.reg_read(UC_X86_REG_RDX)&255==0:stop_kind='prom' if cache_attempted else 'gpuparse';uc.emu_stop()
  elif sourcing and pc==address('_nv059884rm'):cache_attempted=True # actual lookup executes
  elif sourcing and pc==TEXT+(0x63cd500-0x616f810):stage_status['lookup']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif sourcing and pc==TEXT+(0x63cd55a-0x616f810):stage_status['replacement']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif sourcing and pc==address('_nv049791rm'):query_count+=1 # actual LinuxNV56 body executes
  elif sourcing and pc==address('_nv049790rm'):load_count+=1
  elif pc==address('_nv052743rm'):assert not locked;locked=True;ret(0)
  elif pc==address('_nv052747rm'):assert locked;locked=False;ret(0)
  elif pc==address('_nv052687rm'):
   size=uc.reg_read(UC_X86_REG_RDI);assert 0<size<=0x90000
   if sourcing and size>=0x80000:
    cpu_requests.append(size)
    if current[9] and len(cpu_requests)==2:ret(0);return
   value=next_allocation;next_allocation+=(size+0xfff)&~0xfff;next_allocation+=0x1000;allocations.append([value,size]);uc.mem_write(value,bytes(size));ret(value)
  elif pc==address('_nv052701rm'):freed.append(uc.reg_read(UC_X86_REG_RDI));ret(0)
  elif pc==address('_nv052695rm'):
   size=uc.reg_read(UC_X86_REG_RCX);dst=uc.reg_read(UC_X86_REG_RDI);uc.mem_write(dst,bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RDX),size)));ret(dst)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);uc.mem_write(dst,bytes([uc.reg_read(UC_X86_REG_RSI)&255])*uc.reg_read(UC_X86_REG_RDX));ret(dst)
  elif pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc in logs:ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=3000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 base=[2,1,1,0,0,0,0,0,0,0,1,0,0];specs=[]
 for i,vals in [(0,[0,2,3,4,5,6,7,8]),(1,[0,1,2]),(2,[0,1]),(3,[0,1]),(4,[0,1]),(5,[0,1]),(6,[0,1,2,0xa5]),(7,[0,1]),(8,[0,1]),(10,[0,1]),(11,[0,1]),(12,[0,128,99])]:
  for value in vals:c=base.copy();c[i]=value;specs.append(c)
 for owner in [0,1,2]:
  for good in [0,1]:
   for legacy in [0,1]:
    for force in [0,1]:
     for skip in [0,1]:c=base.copy();c[1]=owner;c[2]=good;c[3]=legacy;c[4]=force;c[7]=skip;specs.append(c)
 for kind in [3,4,5,6,8]:
  for legacy in [0,1]:c=base.copy();c[0]=kind;c[3]=legacy;specs.append(c)
 c=base.copy();c[0]=7;c[9]=1;specs.append(c)
 rows=[]
 for current in specs:
  kind,owner_match,good,legacy,p991,v2c5,cached,skip,p92b,fail,pmupresent,prelist,bit=current;data=image(kind);uc.mem_write(DATA,bytes(0x70000));uc.mem_write(BSS,bytes(0x10000));w64(BSS+0x8898,1);allocations.clear();freed.clear();cpu_requests.clear();next_allocation=DATA+0x100000;sourcing=False
  if owner_match and data:
   checksum=sum(int.from_bytes(data[i:i+4],'little') for i in range(0,len(data)-3,4))&0xffffffff
   if not good:checksum=(checksum+1)&0xffffffff
   uc.mem_write(input_address,bytes(data));call('_nv059881rm',[DATA+0x100,input_address,len(data),checksum,999 if owner_match==1 else 123]);assert uc.reg_read(UC_X86_REG_RAX)==0
  w32(chip+0x10,35);w32(rm+0x10,2);call('_nv006018rm',[vbios,chip]);call('_nv005958rm',[dcb,chip]);call('_nv005815rm',[dcb,rm,chip]);call('_nv006035rm',[pmu,chip]);w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w64(dcb+0xf8,dcb);w64(DATA+0x2120,pmu if pmupresent else 0);w64(DATA+0xd70,999);w32(DATA+0xcec,0x1db510de)
  for off,val in [(0x90f,legacy),(0x991,p991),(0x92b,p92b),(0x929,cached),(0x6bdd,skip)]:uc.mem_write(DATA+off,bytes([val]))
  uc.mem_write(vbios+0x2c5,bytes([v2c5]));uc.mem_write(vbios+0x1728,b'\x01');w32(vbios+0x2f8,bit);w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344)
  if prelist:w64(vbios+0xfd0,DATA+0x60000);uc.mem_write(DATA+0x60000,struct.pack('<IIIB3xQ',0,1024,0,0,0))
  stage_status.clear();stop_kind=None;cache_attempted=False;query_count=load_count=0;cpu_requests.clear();sourcing=True
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],[DATA,vbios,0,0]):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  try:uc.emu_start(address('_nv059933rm'),STOP,count=3000000)
  except Exception:print('failed',current,hex(uc.reg_read(UC_X86_REG_RIP)));raise
  pc=uc.reg_read(UC_X86_REG_RIP);assert stop_kind is not None or pc==STOP,(current,hex(pc));frame=uc.reg_read(UC_X86_REG_RBP);ptr=int.from_bytes(uc.mem_read(frame+0x30,8),'little') if pc!=STOP else 0
  if pc==STOP:stop_kind='status'
  source=uc.mem_read(vbios+0xfdc,1)[0];active=len(data) if source==4 else 0;content=bytes(uc.mem_read(ptr,active)) if active else b'';digest=0xcbf29ce484222325
  for value in content:digest=((digest^value)*0x100000001b3)&0xffffffffffffffff
  def u32(a):return int.from_bytes(uc.mem_read(a,4),'little')
  rows.append(dict(spec=list(current),decision=stop_kind,status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff if pc==STOP else 0,source=source,cache_diag=uc.mem_read(vbios+0x1038,1)[0],bytes=active,capacity=next((n for p,n in allocations if p==ptr),0),digest=digest,lookup=stage_status.get('lookup'),replacement=stage_status.get('replacement'),registry_query=query_count,registry_load=load_count,bit=u32(vbios+0x2f8),primary=u32(vbios+0x510),dcb=u32(dcb+0x17c),fd8=u32(vbios+0xfd8),gpu929=uc.mem_read(DATA+0x929,1)[0],visible=bool(int.from_bytes(uc.mem_read(vbios+0x2e8,8),'little')),fallback=bool(uc.mem_read(frame+0x1b,1)[0]) if stop_kind=='acpi' else False,allocations=list(cpu_requests),cache_refs=u32(BSS+0x88a0+16) if u32(BSS+0x8ba0) else 0))
 lines=['// Full original cache-source prefix, real lookup/checksum/copy/priority, no fake source.','const CACHED_CASES: &[CachedCase] = &['];codes={'selected':1,'prom':2,'acpi':3,'gpuparse':4,'status':5}
 for c in rows:lines.append('CachedCase { spec: '+str(c['spec'])+', decision: '+str(codes[c['decision']])+', status: '+str(c['status'])+', source: '+str(c['source'])+', cache_diag: '+str(c['cache_diag'])+', bytes: '+str(c['bytes'])+', capacity: '+str(c['capacity'])+', digest: '+str(c['digest'])+', lookup: '+str(c['lookup'] if c['lookup'] is not None else 0xffffffff)+', replacement: '+str(c['replacement'] if c['replacement'] is not None else 0xffffffff)+', registry_query: '+str(c['registry_query'])+', registry_load: '+str(c['registry_load'])+', bit: '+str(c['bit'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+', fd8: '+str(c['fd8'])+', gpu929: '+str(c['gpu929'])+', visible: '+str(c['visible']).lower()+', fallback: '+str(c['fallback']).lower()+', alloc_count: '+str(len(c['allocations']))+', allocations: '+str(c['allocations']+[0]*(2-len(c['allocations'])))+', cache_refs: '+str(c['cache_refs'])+' },')
 lines.append('];');path=R/'src/nvidia/src/gpu/rom_cached_source_vectors.rs';generated=('\n'.join(lines)+'\n').encode();matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-cached-source-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,limits=['Actual059933 complete prefix; actualglobalcache .text/.bss seededviaoriginal059881 thenqueriedviaoriginal059884','OnlyCPUallocation/copy/free/zero,serializedmutex,logs,NVOCidentity intercepted; 049791/049790 actualLinuxNV56 bodies execute','NoPROM/ACPI/hardwareaccess: pauseatfirstrequiredrawPROMdescriptor orACPIleaf','0..3bytecacheimages excludedfromoriginalunsignedunderflow andcheckedassafetyerrorinRust']),indent=2)+'\n');print(len(rows),'original cached-source prefix cases')
 if args.check and not matches:raise SystemExit('Rust cached-source vectors differ')
