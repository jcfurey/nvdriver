#!/usr/bin/env python3
"""Original PTIMER delay control flow in Unicorn; GPU lookup/time/diagnostics mocked."""
import argparse,hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.x86_const import *
parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');options=parser.parse_args()
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
name='_nv059553rm';hooks={}
with P.open('rb') as stream:
 e=ELFFile(stream);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());text_index=e.get_section_index('.text');start=defined[name]['st_value'];size=defined[name]['st_size'];undefined={}
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not start<=off<start+size:continue
  symbol=symbols[rel['r_info_sym']];kind=rel['r_info_type']
  if symbol['st_shndx']==text_index:target=TEXT+symbol['st_value']
  elif symbol['st_shndx']=='SHN_UNDEF':
   target=undefined.setdefault(symbol.name,STUB+0x100+len(undefined)*16);hooks[target]=symbol.name
  else:target=STUB+0x8000
  assert kind in (2,4,11),(off,kind,symbol.name)
  struct.pack_into('<i',text,off,target+rel['r_addend']-(TEXT+off) if kind in (2,4) else target+rel['r_addend'])
 for helper in ['_nv049086rm','_nv005245rm','_nv059598rm','_nv059599rm','_nv047869rm','_nv049819rm']:hooks[TEXT+defined[helper]['st_value']]=helper
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for address,length in [(TEXT,(len(text)+4095)&~4095),(DATA,0x20000),(STACK,0x10000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(address,length)
uc.mem_write(TEXT,bytes(text))
current={};consumed=0;diagnostics=[];attached_reads=0

def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);address=struct.unpack('<Q',uc.mem_read(sp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,address)
def on_code(emu,address,size,user):
 global consumed
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if name is None:return
 if name in ['_nv049086rm','_nv005245rm']:ret(DATA if current['present'] else 0)
 elif name in ['_nv059598rm','_nv059599rm']:
  assert consumed<len(current['samples']),'unexpected time sample'
  kind,value=current['samples'][consumed];assert kind==int(name=='_nv059599rm')
  consumed+=1
  if current['detach_at']==consumed:uc.mem_write(DATA+0x915,b'\x00')
  ret(value)
 elif name=='_nv047869rm':
  source=emu.reg_read(UC_X86_REG_RSI)
  kind={0x421000:1,0x560000:2,0x9f0000:3}[source]
  if kind==1:assert emu.reg_read(UC_X86_REG_RDX)==current['request']
  diagnostics.append(kind);ret(0)
 elif name=='_nv049819rm':ret(0)
 else:raise AssertionError('unexpected original helper '+name)
def on_memory(emu,access,address,size,value,user):
 global attached_reads
 if address==DATA+0x915:attached_reads+=1
uc.hook_add(UC_HOOK_CODE,on_code);uc.hook_add(UC_HOOK_MEM_READ,on_memory)

def case(request,samples,**kw):
 d={'request':request,'present':True,'attached':True,'reset917':False,'reset918':0,'reset926':False,'trace':False,'simulation':False,'samples':samples,'detach_at':0};d.update(kw);return d
cases=[]
for field,value in [('present',False),('attached',False),('reset917',True),('reset918',1),('reset918',256),('reset926',True)]:cases.append(case(32,[],**{field:value}))
for trace in (False,True):
 cases.append(case(0,[],trace=trace))
 for ns in [1,32,11999]:cases.append(case(ns,[(0,0),(0,((ns+31)//32)*32)],trace=trace))
 cases.append(case(32,[(0,0xffffffe0),(0,0)],trace=trace))
 for ns in [12000,100000,50000000,50000001,0xffffffff]:cases.append(case(ns,[(1,0),(1,ns)],trace=trace))
 cases.append(case(0xffffffff,[(1,0),(1,100000)],trace=trace,simulation=True))
 cases.append(case(12000,[(1,0xffffffffffffffff-11999),(1,0)],trace=trace))
 cases.append(case(32,[(0,0),(0,0)],trace=trace,detach_at=2))
 cases.append(case(32,[(0,0),(0,32)],trace=trace,detach_at=2))
 cases.append(case(12000,[(1,0),(1,12000)],trace=trace,detach_at=2))
 cases.append(case(12000,[(1,0),(1,0)],trace=trace,detach_at=2))
 cases.append(case(1,[(0,0)]+[(0,0)]*40+[(0,32)],trace=trace))
 cases.append(case(12000,[(1,0)]+[(1,0)]*120+[(1,12000)],trace=trace))
 cases.append(case(0xffffffff,[(1,0)]+[(1,0)]*20+[(1,0xffffffff)],trace=trace))
rows=[]
for current in cases:
 consumed=0;diagnostics=[];attached_reads=0
 uc.mem_write(DATA,bytes(0x20000));uc.mem_write(STACK,bytes(0x10000))
 for offset,value in [(0x915,current['attached']),(0x917,current['reset917']),(0x926,current['reset926']),(0x4de0,current['trace']),(0x4de2,current['simulation'])]:uc.mem_write(DATA+offset,bytes([value]))
 uc.mem_write(DATA+0x918,struct.pack('<H',current['reset918']))
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 uc.reg_write(UC_X86_REG_RDI,DATA+0x10000);uc.reg_write(UC_X86_REG_RSI,current['request']);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP))
 uc.emu_start(TEXT+start,STOP,count=30000)
 assert uc.reg_read(UC_X86_REG_RIP)==STOP and consumed==len(current['samples'])
 rows.append({**current,'status':uc.reg_read(UC_X86_REG_RAX),'attached_checks':max(0,attached_reads-1),'diagnostics':diagnostics})
lines=['// Generated from original _nv059553 instructions with mocked dependencies.','#[rustfmt::skip]','const VECTORS:&[Vector]=&[']
for row in rows:
 fields=[]
 for key in ['request','present','attached','reset917','reset918','reset926','trace','simulation','detach_at','status','attached_checks']:
  v=row[key];fields.append(key+':'+(str(v).lower() if isinstance(v,bool) else str(v)))
 fields+=['samples:&['+','.join(f'({kind},{value})' for kind,value in row['samples'])+']','diagnostics:&['+','.join(map(str,row['diagnostics']))+']']
 lines.append('Vector{'+','.join(fields)+'},')
lines.append('];');generated='\n'.join(lines)+'\n';dest=R/'src/nvidia/src/gpu/timer/delay_oracle_vectors.rs'
if options.check:assert dest.read_text()==generated,'Timer delay vectors differ from original instruction execution'
else:dest.write_text(generated)
(R/'reports/gpu-timer-delay-binary.json').write_text(json.dumps({'passed':True,'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'vectors':len(rows),'function':name,'cases':rows,'scope':'Original delay instructions only in Unicorn; GPU lookup, time-read methods, diagnostics and proven no-op spin helper intercepted. Timer sampling has a separate instruction oracle. No GPU or native driver execution.'},indent=2)+'\n')
print(len(rows),'original timer delay vectors')
