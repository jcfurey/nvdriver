#!/usr/bin/env python3
"""Actual original PROM source acquisition prefix in isolated RAM."""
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
names=['_nv059933rm', '_nv059989rm', '_nv016399rm', '_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm', '_nv000893rm', '_nv059839rm', '_nv000892rm', '_nv000890rm', '_nv000891rm', '_nv000071rm', '_nv000066rm', '_nv000056rm', '_nv000063rm', '_nv000307rm', '_nv054392rm', '_nv021800rm', '_nv021799rm', '_nv000062rm', '_nv005958rm', '_nv005815rm', '_nv060125rm', '_nv060195rm', '_nv059939rm', '_nv054394rm', '_nv059881rm', '_nv059882rm', '_nv059883rm', '_nv059884rm', '_nv059886rm', '_nv043742rm', '_nv059975rm', '_nv059908rm', '_nv060087rm', '_nv060180rm', '_nv060173rm', '_nv006035rm', '_nv052404rm', '_nv006018rm', '_nv049791rm', '_nv049790rm', '_nv006045rm', '_nv057325rm', '_nv005901rm', '_nv039154rm', '_nv060447rm', '_nv049612rm', '_nv049610rm', '_nv030477rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd,e.get_section_index('.bss'),e.get_section_index('.data')),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA if sym['st_shndx']==rd else 0x71000000 if sym['st_shndx']==e.get_section_index('.data') else 0x70000000)+sym['st_value']+rel['r_addend']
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
 def hook(uc,pc,size,user):
  global next_allocation,stop_kind,cache_attempted,query_count,load_count,locked,raw_bytes
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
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
 for kind in [2,3,4,5,6,8,9]:
  for legacy in [0,1]:
   for force in [0,1]:specs.append([kind,legacy,force,0,int(kind==3)])
 for bypass in [0,1]:
  for prelist in [0,1]:
   if bypass and not prelist:continue
   specs.append([2,0,0,bypass,prelist])
 rows=[]
 for spec in specs:
  kind,legacy,force,bypass,prelist=spec;current=[0]*13;data=image(kind);uc.mem_write(DATA,bytes(0x70000));uc.mem_write(BSS,bytes(0x10000));w64(BSS+0x8898,1);allocations.clear();freed.clear();cpu_requests.clear();next_allocation=DATA+0x100000;sourcing=False
  uc.mem_write(ROM,bytes(0x80000));uc.mem_write(ROM,bytes(data));w32(chip+0x10,35);w32(rm+0x10,2)
  call('_nv006018rm',[vbios,chip]);call('_nv005958rm',[dcb,chip]);call('_nv005815rm',[dcb,rm,chip]);call('_nv006045rm',[DATA+0x55000,chip]);call('_nv005901rm',[DATA+0x57000,chip,rm])
  assert int.from_bytes(uc.mem_read(DATA+0x57000+0x228,8),'little')==address('_nv039154rm')
  w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w64(DATA+0x20f0,DATA+0x55000);w64(DATA+0x1e90,DATA+0x57000);w64(dcb+0xf8,dcb);w64(DATA+0xd70,999);w32(DATA+0xcec,0x1db510de)
  w64(DATA+0xe30,ROM-0x300000);w32(DATA+0xe40,0x380000);uc.mem_write(DATA+0xe00,b'\x01');uc.mem_write(DATA+0x4de7,b'\x01');w64(DATA+0x9f0,1)
  for off,val in [(0x90f,legacy),(0x991,force),(0x921,bypass)]:uc.mem_write(DATA+off,bytes([val]))
  uc.mem_write(vbios+0x1728,b'\x01');w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344)
  if prelist:w64(vbios+0xfd0,DATA+0x60000);uc.mem_write(DATA+0x60000,struct.pack('<IIIB3xQ',0,512,0x40,0,0))
  stage_status.clear();stop_kind=None;cache_attempted=False;query_count=load_count=0;cpu_requests.clear();rom_trace.clear();raw_bytes=0;sourcing=True
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],[DATA,vbios,0,0]):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  try:uc.emu_start(address('_nv059933rm'),STOP,count=3000000)
  except Exception:print('failed',spec,hex(uc.reg_read(UC_X86_REG_RIP)));raise
  pc=uc.reg_read(UC_X86_REG_RIP);assert stop_kind is not None or pc==STOP,(spec,hex(pc));frame=uc.reg_read(UC_X86_REG_RBP);ptr=int.from_bytes(uc.mem_read(frame+0x30,8),'little') if pc!=STOP else 0
  source=uc.mem_read(vbios+0xfdc,1)[0];active=raw_bytes if source==7 else 0
  assert active<=0x80000,(spec,active,bytes(uc.mem_read(frame,0x80)).hex())
  def digest(content):
   result=0xcbf29ce484222325
   for value in content:result=((result^value)*0x100000001b3)&0xffffffffffffffff
   return result
  rows.append(dict(spec=spec,decision=stop_kind,source=source,bytes=active,digest=digest(uc.mem_read(ptr,active)) if active else 0,trace_count=len(rom_trace),trace_digest=digest(b''.join(struct.pack('<I',n) for n in rom_trace)),diag=list(uc.mem_read(vbios+0x10e8,0x58)),descriptor_diag=uc.mem_read(vbios+0x1248,1)[0],fallback=bool(uc.mem_read(frame+0x1b,1)[0]) if stop_kind=='acpi' else False,bit=int.from_bytes(uc.mem_read(vbios+0x2f8,4),'little'),primary=int.from_bytes(uc.mem_read(vbios+0x510,4),'little'),dcb=int.from_bytes(uc.mem_read(dcb+0x17c,4),'little'),allocations=list(cpu_requests)))
 lines=['// Actual original PROM prefix, including physical metadata/copy/validation/priority.','const PROM_CASES: &[PromCase] = &['];codes={'selected':1,'acpi':2,'legacy':3}
 for c in rows:lines.append('PromCase { spec: '+str(c['spec'])+', decision: '+str(codes[c['decision']])+', source: '+str(c['source'])+', bytes: '+str(c['bytes'])+', digest: '+str(c['digest'])+', trace_count: '+str(c['trace_count'])+', trace_digest: '+str(c['trace_digest'])+', diag: '+str(c['diag'])+', descriptor_diag: '+str(c['descriptor_diag'])+', fallback: '+str(c['fallback']).lower()+', bit: '+str(c['bit'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+' },')
 lines.append('];')
 read_rows=[];uc.mem_write(ROM,bytes(range(256))*8)
 for width in [1,2,4]:
  for offset in range(8):
   rom_trace.clear();call('_nv054392rm',[3,DATA,offset,width]);value=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
   assert value==int.from_bytes(bytes(range(256))[offset:offset+width],'little')
   read_rows.append(dict(offset=offset,width=width,value=value,trace_count=len(rom_trace),trace_digest=digest(b''.join(struct.pack('<I',n) for n in rom_trace))))
 lines.append('const PROM_READ_CASES: &[PromReadCase] = &[')
 for c in read_rows:lines.append('PromReadCase { offset: '+str(c['offset'])+', width: '+str(c['width'])+', value: '+str(c['value'])+', trace_count: '+str(c['trace_count'])+', trace_digest: '+str(c['trace_digest'])+' },')
 lines.append('];')
 base_rows=[]
 for version,base,bad_rfrd in [(0,0,0),(1,16,0),(2,16,0),(3,0x2000,0),(3,0x2000,1),(4,0,0),(1,17,0),(3,0x2001,0),(255,0,0)]:
  uc.mem_write(ROM,bytes(0x80000));uc.mem_write(ROM,struct.pack('<III',0 if version==255 else 0x4947564e,(8<<16)|(version<<8),0x20));w32(ROM+12,base);w32(ROM+0x20,0x40);w32(ROM+0x1040,0 if bad_rfrd else 0x44524652);w32(ROM+0x1048,base)
  source=DATA+0x59000;w64(source,3);w64(source+8,DATA);w32(source+16,0xdeadbeef);rom_trace.clear();call('_nv059939rm',[vbios,source,source+16]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;result=int.from_bytes(uc.mem_read(source+16,4),'little')
  base_rows.append(dict(version=version,base=base,bad_rfrd=bool(bad_rfrd),status=status,result=result,trace_count=len(rom_trace),trace_digest=digest(b''.join(struct.pack('<I',n) for n in rom_trace))))
 lines.append('const PROM_BASE_CASES: &[PromBaseCase] = &[')
 for c in base_rows:lines.append('PromBaseCase { version: '+str(c['version'])+', base: '+str(c['base'])+', bad_rfrd: '+str(c['bad_rfrd']).lower()+', status: '+str(c['status'])+', result: '+str(c['result'])+', trace_count: '+str(c['trace_count'])+', trace_digest: '+str(c['trace_digest'])+' },')
 lines.append('];');path=R/'src/nvidia/src/gpu/rom_prom_vectors.rs';generated=('\n'.join(lines)+'\n').encode();matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-prom-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,formatted_cases=read_rows,base_cases=base_rows,limits=['Actual059933 PROM prefix, actualGPIO/KernelBif binders and060447, realmetadata/parser/copy/validator/gate instructions in isolatedRAM','Only formatted hardware read053907 andCPUOSservices intercepted; raw049612 reads original MMIO mapping backed by isolatedRAM','PCIshadowenabled andselected039154range88000/1000 cannot intersectPROM300000/80000','No physicalGPUaccess; bounds/faulttests remain explicitRustsafety behavior']),indent=2)+'\n');print(len(rows),'original PROM prefix cases')
 if args.check and not matches:raise SystemExit('Rust PROM vectors differ')
