#!/usr/bin/env python3
"""Actual original supplied-image source prefix in isolated RAM."""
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
names=['_nv059933rm', '_nv059989rm', '_nv016399rm', '_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm', '_nv000893rm', '_nv059839rm', '_nv000892rm', '_nv000890rm', '_nv000891rm', '_nv000071rm', '_nv000066rm', '_nv000056rm', '_nv000063rm', '_nv000307rm', '_nv054392rm', '_nv021800rm', '_nv021799rm', '_nv000062rm', '_nv005958rm', '_nv005815rm', '_nv060125rm', '_nv060195rm', '_nv059939rm', '_nv054394rm', '_nv059881rm', '_nv059882rm', '_nv059883rm', '_nv059884rm', '_nv059886rm', '_nv043742rm', '_nv059975rm', '_nv059908rm', '_nv060087rm', '_nv060180rm', '_nv060173rm', '_nv006035rm', '_nv052404rm', '_nv006018rm']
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
 vbios=DATA+0x20000;dcb=DATA+0x30000;chip=DATA+0x40000;rm=DATA+0x41000;pmu=DATA+0x50000;input_address=DATA+0x800000
 allocations=[];freed=[];cpu_requests=[];stage_status={};current=None;next_allocation=DATA+0x100000;stop_kind=None;prehook_calls=0
 selected_pc=TEXT+(0x63cd770-0x616f810)
 recent=deque(maxlen=25)
 function_starts=sorted((TEXT+s['st_value'],s.name) for s in symbols if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==tx);fn_addresses=[a for a,n in function_starts]
 pause={address('_nv049785rm'):'registry',address('_nv059884rm'):'cache',address('_nv000306rm'):'acpi',address('_nv049742rm'):'legacy'}
 logs={address(n) for n in ['_nv047869rm','_nv047868rm','_nv047867rm','_nv046745rm','_nv046747rm','_nv046744rm']}
 def hook(uc,pc,size,user):
  global next_allocation,stop_kind,prehook_calls
  if TEXT<=pc<TEXT+len(text):recent.append(pc)
  if DATA<=pc<DATA+0x1000000:raise RuntimeError("Execution escaped original text into data")
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc==selected_pc:stop_kind='selected';uc.emu_stop()
  elif pc in pause:stop_kind=pause[pc];uc.emu_stop()
  elif pc==address('_nv060125rm') and uc.reg_read(UC_X86_REG_RDX)&255==0:stop_kind='gpuparse';uc.emu_stop()
  elif pc==address('_nv052404rm'):prehook_calls+=1 # execute exact real no-op
  elif pc==TEXT+(0x63cd09a-0x616f810):stage_status['normalize']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==TEXT+(0x63cd0b4-0x616f810):stage_status['parse']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==TEXT+(0x63cd55a-0x616f810):stage_status['replacement']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==address('_nv053907rm'):assert uc.reg_read(UC_X86_REG_RCX)==0x1580;ret(current[13])
  elif pc==address('_nv052687rm'):
   size=uc.reg_read(UC_X86_REG_RDI);assert 0<size<=0x90000
   if size>=0x80000:
    cpu_requests.append(size)
    if current[11]==len(cpu_requests):ret(0);return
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
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=3000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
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
 base=[1,0,1,0,0,0,0,0,0,0,2,0,0,1];specs=[]
 for i,vals in [(0,[0,1]),(1,[0,1]),(2,[0,1]),(3,[0,1,2,0xa5]),(4,[0,1]),(5,[0,1]),(6,[0,1]),(7,[0,1]),(8,[0,1]),(9,[0,1]),(10,range(10)),(11,[1]),(12,[0,1]),(13,[0,1,2,3])]:
  for v in vals:c=base.copy();c[i]=v;specs.append(c)
 for kind in range(2,10):
  for legacy in [0,1]:
   for force in [0,1]:c=base.copy();c[10]=kind;c[5]=legacy;c[6]=force;specs.append(c)
 for kind in [0,1]:
  for p994 in [0,1]:
   for desc in [0,1]:c=base.copy();c[10]=kind;c[4]=p994;c[9]=desc;specs.append(c)
 c=base.copy();c[10]=7;c[11]=2;specs.append(c)
 rows=[]
 for current in specs:
  pmupresent,existing,initialized,cached,p994,legacy,p991,v2c5,p92b,v2c7,kind,fail,prelist,strap=current;data=image(kind);uc.mem_write(DATA,bytes(0x70000));w32(chip+0x10,35);w32(rm+0x10,2);call('_nv006018rm',[vbios,chip]);call('_nv005958rm',[dcb,chip]);call('_nv005815rm',[dcb,rm,chip]);call('_nv006035rm',[pmu,chip]);w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w64(dcb+0xf8,dcb);w64(DATA+0x2120,pmu if pmupresent else 0);w32(DATA+0xcec,0x1db510de)
  for off,val in [(0x994,p994),(0x90f,legacy),(0x991,p991),(0x92b,p92b),(0x929,cached)]:uc.mem_write(DATA+off,bytes([val]))
  uc.mem_write(vbios+0x2c5,bytes([v2c5]));uc.mem_write(vbios+0x2c7,bytes([v2c7]));uc.mem_write(vbios+0x1728,bytes([initialized]));w64(vbios+0x2e8,DATA+0x70000 if existing else 0);w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344)
  if prelist:w64(vbios+0xfd0,DATA+0x60000);uc.mem_write(DATA+0x60000,struct.pack('<IIIB3xQ',0,1024,0,0,0))
  if data is not None:uc.mem_write(input_address,bytes(data))
  allocations.clear();freed.clear();cpu_requests.clear();stage_status.clear();next_allocation=DATA+0x100000;stop_kind=None;prehook_calls=0
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],[DATA,vbios,input_address if data is not None else 0,len(data) if data is not None else 0]):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  try:uc.emu_start(address('_nv059933rm'),STOP,count=3000000)
  except Exception:
   print('failed',current,hex(uc.reg_read(UC_X86_REG_RIP)))
   for pc in recent:print(hex(pc),function_starts[bisect_right(fn_addresses,pc)-1])
   raise
  pc=uc.reg_read(UC_X86_REG_RIP);assert stop_kind is not None or pc==STOP,(current,hex(pc))
  frame=uc.reg_read(UC_X86_REG_RBP);ptr=int.from_bytes(uc.mem_read(frame+0x30,8),'little') if pc!=STOP else 0;status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff if pc==STOP else None
  if pc==STOP:stop_kind='owned' if existing else 'status'
  active=len(data) if data is not None and len(data)>0 and p994==0 and len(cpu_requests)>0 and ptr else 0
  content=bytes(uc.mem_read(ptr,active)) if active else b''
  digest=0xcbf29ce484222325
  for x in content:digest=((digest^x)*0x100000001b3)&0xffffffffffffffff
  def u32(a):return int.from_bytes(uc.mem_read(a,4),'little')
  rows.append(dict(spec=list(current),decision=stop_kind,status=status,bytes=active,capacity=next((n for p,n in allocations if p==ptr),0),digest=digest,stages=dict(stage_status),diag=list(uc.mem_read(vbios+0xfdc,0x270)),bit=u32(vbios+0x2f8),primary=u32(vbios+0x510),dcb=u32(dcb+0x17c),fd8=u32(vbios+0xfd8),gpu929=uc.mem_read(DATA+0x929,1)[0],initialized=uc.mem_read(vbios+0x1728,1)[0],visible=bool(int.from_bytes(uc.mem_read(vbios+0x2e8,8),'little')),prehook_calls=prehook_calls,allocations=list(cpu_requests),freed_cpu=sum(1 for p,n in allocations if n>=0x80000 and p in freed),fallback=bool(uc.mem_read(frame+0x1b,1)[0]) if stop_kind=='acpi' else False))
 lines=['// Original full supplied-image prefix, paused only at unimplemented source leaves.','const ACQUIRE_CASES: &[Case] = &[']
 codes={'owned':0,'selected':1,'registry':2,'gpuparse':3,'cache':4,'acpi':5,'legacy':6,'status':7}
 for c in rows:lines.append('Case { spec: '+str(c['spec'])+', decision: '+str(codes[c['decision']])+', status: '+str(c['status'] or 0)+', bytes: '+str(c['bytes'])+', capacity: '+str(c['capacity'])+', digest: '+str(c['digest'])+', normalize: '+str(c['stages'].get('normalize',0xffffffff))+', parse: '+str(c['stages'].get('parse',0xffffffff))+', replacement: '+str(c['stages'].get('replacement',0xffffffff))+', diagnostic: '+str(c['diag'][0x26c])+', source: '+str(c['diag'][0])+', bit: '+str(c['bit'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+', fd8: '+str(c['fd8'])+', gpu929: '+str(c['gpu929'])+', initialized: '+str(c['initialized'])+', visible: '+str(c['visible']).lower()+', prehook: '+str(c['prehook_calls'])+', alloc_count: '+str(len(c['allocations']))+', allocations: '+str(c['allocations']+[0]*(2-len(c['allocations'])))+', fallback: '+str(c['fallback']).lower()+' },')
 lines.append('];');path=R/'src/nvidia/src/gpu/rom_acquire_vectors.rs';generated=('\n'.join(lines)+'\n').encode();matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-supplied-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,limits=['Full original059933 prefix executes until actualselected-tail boundary or firstunimplementedOSsource leaf','PureCPUallocation/copy/free/zero andlogs, NVOCidentity andbootregister1580 values supplied; actualsource decisions/parsers/HAL methods execute','Allocator provideszeroedbacking fordeterministicownedbytes; no claimoriginaluninitializedpadding is defined','No physicalGPU/nativecalls']),indent=2)+'\n');print(len(rows),'original supplied-image prefix cases')
 if args.check and not matches:raise SystemExit('Rust supplied prefix vectors differ')
