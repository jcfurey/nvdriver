#!/usr/bin/env python3
"""Actual original constructor ACPI history in isolated RAM."""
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
   source_args=uc.reg_read(UC_X86_REG_RSI);offset,length=struct.unpack('<II',uc.mem_read(source_args,8));assert length<=4096;acpi_calls.append([offset,length]);status=0xffff if os_failure else 0
   if not status:uc.mem_write(uc.reg_read(UC_X86_REG_RDX),bytes(acpi_data[offset:offset+length]))
   ret(status)
  elif pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif sourcing and pc==selected_pc:stop_kind='selected';uc.emu_stop()
  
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
 specs=[[4,1,1,0,0],[2,1,0,0,0],[2,0,1,4,0],[6,0,0,0,0],[4,0,1,0,0],[6,0,1,0,0],[6,1,1,0,0],[6,0,1,0,1]]
 rows=[]
 for spec in specs:
  kind,skip,os_failure,provided_kind,legacy=spec;current=[0]*13;acpi_calls=[];acpi_data=bytearray(0x100000);acpi_data[:512]=image(2)
  uc.mem_write(DATA,bytes(0x70000));uc.mem_write(BSS,bytes(0x10000));w64(BSS+0x8898,1);allocations.clear();freed.clear();cpu_requests.clear();next_allocation=DATA+0x100000;sourcing=False;rom_trace.clear();raw_bytes=0
  uc.mem_write(ROM,bytes(0x80000));uc.mem_write(ROM,bytes(image(kind)));w32(chip+0x10,35);w32(rm+0x10,2)
  call('_nv006018rm',[vbios,chip]);call('_nv005958rm',[dcb,chip]);call('_nv005815rm',[dcb,rm,chip]);call('_nv006045rm',[DATA+0x55000,chip]);call('_nv005901rm',[DATA+0x57000,chip,rm])
  w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w64(DATA+0x20f0,DATA+0x55000);w64(DATA+0x1e90,DATA+0x57000);w64(dcb+0xf8,dcb);w64(DATA+0xd70,999);w32(DATA+0xcec,0x1db510de);w64(DATA+0x9d8,DATA+0x61000)
  w64(DATA+0xe30,ROM-0x300000);w32(DATA+0xe40,0x380000);uc.mem_write(DATA+0xe00,b'\x01');uc.mem_write(DATA+0x4de7,b'\x01');w64(DATA+0x9f0,1)
  uc.mem_write(DATA+0x6bdd,bytes([skip]));uc.mem_write(DATA+0x90f,bytes([legacy]));uc.mem_write(vbios+0x1728,b'\x01')
  w32(DATA+0x1e08+4,1000);w32(DATA+0x1e08+12,0x104)
  provided=0
  if provided_kind:provided=DATA+0x800000;uc.mem_write(provided,bytes(image(provided_kind)))
  stage_status.clear();stop_kind=None;cache_attempted=False;query_count=load_count=0;cpu_requests.clear();sourcing=True
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],[DATA,vbios,provided,512 if provided else 0]):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  uc.emu_start(address('_nv059933rm'),STOP,count=5000000);pc=uc.reg_read(UC_X86_REG_RIP);assert stop_kind is not None or pc==STOP,(spec,hex(pc));frame=uc.reg_read(UC_X86_REG_RBP)
  if pc==STOP:stop_kind='status'
  pointer=int.from_bytes(uc.mem_read(frame+0x30,8),'little') if pc!=STOP else 0;declared=int.from_bytes(uc.mem_read(frame+0x1c,4),'little') if pointer else 0
  def digest(content):
   result=0xcbf29ce484222325
   for value in content:result=((result^value)*0x100000001b3)&0xffffffffffffffff
   return result
  rows.append(dict(spec=spec,decision=stop_kind,status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff if pc==STOP else 0,source=uc.mem_read(vbios+0xfdc,1)[0],declared=declared,digest=digest(uc.mem_read(pointer,declared)) if pointer else 0,acpi_reads=len(acpi_calls),diag=list(uc.mem_read(vbios+0x1140,88)),prom_reads=len(rom_trace),allocations=[n for p,n in allocations if n>=512],live=len([p for p,n in allocations if p not in freed])))
 lines=['// Complete original059933 ACPI caller history; real000306 assembly/timeout/CPU leaves.','const ACPI_HISTORY_CASES: &[AcpiHistoryCase] = &['];codes={'selected':1,'legacy':2,'status':3}
 for c in rows:lines.append('AcpiHistoryCase { spec: '+str(c['spec'])+', decision: '+str(codes[c['decision']])+', status: '+str(c['status'])+', source: '+str(c['source'])+', declared: '+str(c['declared'])+', digest: '+str(c['digest'])+', acpi_reads: '+str(c['acpi_reads'])+', diag: '+str(c['diag'])+', prom_reads: '+str(c['prom_reads'])+' },')
 lines.append('];');path=R/'src/nvidia/src/gpu/rom_acpi_history_vectors.rs';generated=('\n'.join(lines)+'\n').encode();matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-acpi-history-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,limits=['Actual whole059933 prefix with real000306/049576 and actual timeout104 policy','Only _ROM OS response/CPUOS services/formatted053907 reads intercepted; no physical/native execution','Selected stopping point is before existing tail; generic errors execute original cleanup']),indent=2)+'\n');print(len(rows),'original ACPI caller history cases')
 if args.check and not matches:raise SystemExit('Rust ACPI history vectors differ')
