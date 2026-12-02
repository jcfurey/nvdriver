#!/usr/bin/env python3
"""Actual original ACPI source assembly in isolated RAM."""
from pathlib import Path
import argparse,hashlib,itertools,json,struct,warnings
from collections import deque
from bisect import bisect_right
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check',action='store_true',help='compare generated Rust vectors without rewriting them; refresh JSON evidence')
args=parser.parse_args()
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000
names=['_nv059933rm', '_nv059989rm', '_nv016399rm', '_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm', '_nv000893rm', '_nv059839rm', '_nv000892rm', '_nv000890rm', '_nv000891rm', '_nv000071rm', '_nv000066rm', '_nv000056rm', '_nv000063rm', '_nv000307rm', '_nv054392rm', '_nv021800rm', '_nv021799rm', '_nv000062rm', '_nv005958rm', '_nv005815rm', '_nv060125rm', '_nv060195rm', '_nv059939rm', '_nv054394rm', '_nv059881rm', '_nv059882rm', '_nv059883rm', '_nv059884rm', '_nv059886rm', '_nv043742rm', '_nv059975rm', '_nv059908rm', '_nv060087rm', '_nv060180rm', '_nv060173rm', '_nv006035rm', '_nv052404rm', '_nv006018rm', '_nv049791rm', '_nv049790rm', '_nv006045rm', '_nv057325rm', '_nv005901rm', '_nv039154rm', '_nv060447rm', '_nv049612rm', '_nv049610rm', '_nv030477rm','_nv000306rm','_nv049576rm','_nv059509rm','_nv059505rm','_nv059470rm','_nv059468rm','_nv059494rm','_nv012297rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='nv_acpi_rom_method':value=STOP+0x200+rel['r_addend']
  elif sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd,e.get_section_index('.bss'),e.get_section_index('.data')),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA if sym['st_shndx']==rd else 0x71000000 if sym['st_shndx']==e.get_section_index('.data') else 0x70000000)+sym['st_value']+rel['r_addend']
  if rel['r_info_type'] in (2,4):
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
 BSS=0x70000000;uc.mem_map(BSS,0x10000);uc.mem_map(0x71000000,0x1000000);uc.mem_write(0x71000000,e.get_section_by_name('.data').data());ROM=DATA+0xc00000;rom_trace=[];raw_bytes=0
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
 recent=deque(maxlen=20)
 def hook(uc,pc,size,user):
  global next_allocation,stop_kind,cache_attempted,query_count,load_count,locked,raw_bytes
  recent.append(pc)
  if pc==STOP+0x200:
   source_args=uc.reg_read(UC_X86_REG_RSI);offset,length=struct.unpack('<II',uc.mem_read(source_args,8));assert length<=4096;acpi_calls.append([offset,length]);status=0xffff if fault and len(acpi_calls)==fault else 0
   if not status:uc.mem_write(uc.reg_read(UC_X86_REG_RDX),bytes(rom_data[offset:offset+length]))
   ret(status)
  elif pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif sourcing and pc==selected_pc:stop_kind='selected';uc.emu_stop()
  elif sourcing and pc==address('_nv000306rm'):stop_kind='acpi';uc.emu_stop()
  elif sourcing and pc==address('_nv049742rm'):stop_kind='legacy';uc.emu_stop()
  elif sourcing and pc==address('_nv049612rm'):raw_bytes+=4
  elif pc==address('_nv053907rm'):
   offset=uc.reg_read(UC_X86_REG_RCX);assert 0x300000<=offset<0x380000;rom_trace.append(offset);ret(int.from_bytes(uc.mem_read(ROM+offset-0x300000,4),'little'))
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
 def memory(uc,access,at,size,value,user):
  if sourcing and ROM<=at<ROM+0x80000:assert size==4;rom_trace.append(0x300000+at-ROM)
 uc.hook_add(UC_HOOK_MEM_READ,memory)
 def call(name,args):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=3000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 specs=[]
 for kind in [2,3,4,5,6,11,12]:
  for fault in [0,1,2]:specs.append([kind,fault,0,0,0])
 for reuse in [0,1]:
  for small in [0,1]:
   for reset in [0,1]:specs.append([2,0,reuse,small,reset])
 rows=[]
 for spec in specs:
  kind,fault,reuse,small,reset=spec;data=image(2 if kind>=11 else kind);rom_data=bytearray(0x100000);rom_data[:len(data)]=data
  if kind>=11:
   first=bytearray(image(2));first[0x55]=0;first[511]=(-sum(first[:511]))&255;rom_data[:512]=first;rom_data[512:1024]=image(2)
   if kind==12:fault=129
  uc.mem_write(DATA,bytes(0x70000));uc.mem_write(BSS,bytes(0x10000));allocations.clear();freed.clear();cpu_requests.clear();next_allocation=DATA+0x100000;sourcing=False;current=[0]*13;acpi_calls=[]
  w32(chip+0x10,35);call('_nv006018rm',[vbios,chip]);w64(DATA+0x20c8,vbios);w32(DATA+0xcec,0x1db510de)
  w32(DATA+0x1e08+4,1000);w32(DATA+0x1e08+12,0x104);w64(DATA+0x1e08+24,DATA if reset else 0);uc.mem_write(DATA+0x917,bytes([reset]))
  output=DATA+0x800000;capacity=512 if small else 0x80000;uc.mem_write(output,bytes([0x6d])*0x90000);holder=DATA+0x5a000;w64(holder,output);w32(holder+8,capacity)
  if reuse:w64(vbios+0x2e8,DATA+0x900000);w32(vbios+0x2f0,512);uc.mem_write(DATA+0x900000,bytes(image(2)))
  uc.mem_write(vbios+0x1140,bytes([0x34])+bytes(87))
  try:call('_nv000306rm',[DATA,holder,holder+8,1])
  except Exception:
   print('FAIL',spec,hex(uc.reg_read(UC_X86_REG_RIP)),[hex(n) for n in recent]);raise
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;pointer=int.from_bytes(uc.mem_read(holder,8),'little');declared=int.from_bytes(uc.mem_read(holder+8,4),'little')
  def digest(content):
   result=0xcbf29ce484222325
   for value in content:result=((result^value)*0x100000001b3)&0xffffffffffffffff
   return result
  rows.append(dict(spec=spec,status=status,declared=declared,digest=digest(uc.mem_read(pointer,declared)),diagnostics=list(uc.mem_read(vbios+0x1140,88)),reads=acpi_calls,requests=[n for p,n in allocations],freed=sum(1 for p,n in allocations if p in freed),out_changed=pointer!=output))
 lines=['// Original000306/049576 assembly; exact timeout104 policy executes, actual _ROM OS leaf is scripted.','const ACPI_CASES: &[AcpiCase] = &[']
 for c in rows:lines.append('AcpiCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', declared: '+str(c['declared'])+', digest: '+str(c['digest'])+', diagnostics: '+str(c['diagnostics'])+', read_count: '+str(len(c['reads']))+', read_digest: '+str(digest(b''.join(struct.pack('<II',*n) for n in c['reads'])))+', requests: &'+str(c['requests'])+', freed: '+str(c['freed'])+', out_changed: '+str(c['out_changed']).lower()+' },')
 lines.append('];');path=R/'src/nvidia/src/gpu/rom_acpi_vectors.rs';generated=('\n'.join(lines)+'\n').encode();matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-acpi-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,limits=['Actual000306/049576/059509/059505/059470 instructions; explicit timeoutflags104/default1000 means unsupported localNV40 ignored, or GPUreset causesNV65','Only _ROM OS operation, CPU allocation/copy/free/zero/logs intercepted; no physicalACPI/hardware/native target calls','Output buffer initialized6d so suffix/mutation staging is observable']),indent=2)+'\n');print(len(rows),'original ACPI assembly cases')
 if args.check and not matches:raise SystemExit('Rust ACPI vectors differ')
