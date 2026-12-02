#!/usr/bin/env python3
"""Execute selected original timer instructions under Unicorn with scripted MMIO.
No native target, driver or GPU execution. Regenerates independent Rust vectors.
"""
import argparse,hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore', category=UserWarning, module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn.x86_const import *
parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');options=parser.parse_args()
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
names=['_nv016384rm','_nv059642rm','_nv059655rm','_nv030927rm','_nv059578rm','_nv059579rm']
hooks={};functions={}
with P.open('rb') as stream:
 e=ELFFile(stream);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());text_index=e.get_section_index('.text');undefined={}
 for name in names:
  s=defined[name];functions[name]=(s['st_value'],s['st_size'])
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(start<=off<start+size for start,size in functions.values()):continue
  symbol=symbols[rel['r_info_sym']];kind=rel['r_info_type']
  if symbol['st_shndx']==text_index:target=TEXT+symbol['st_value']
  elif symbol['st_shndx']=='SHN_UNDEF':
   target=undefined.setdefault(symbol.name,STUB+0x100+len(undefined)*16);hooks[target]=symbol.name
  else:target=STUB+0x8000
  assert kind in (2,4,11),(off,kind,symbol.name)
  value=target+rel['r_addend']-(TEXT+off) if kind in (2,4) else target+rel['r_addend']
  struct.pack_into('<i',text,off,value)
 for name in ['_nv053912rm','_nv047869rm','_nv049086rm','_nv005245rm']:hooks[TEXT+defined[name]['st_value']]=name
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for address,size in [(TEXT,(len(text)+4095)&~4095),(DATA,0x30000),(STACK,0x10000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(address,size)
uc.mem_write(TEXT,bytes(text))
hooks[STUB+0x10]='clock_leaf';hooks[STUB+0x20]='pending_leaf'
def put(offset,value):uc.mem_write(DATA+offset,struct.pack('<Q',value))
def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);target=struct.unpack('<Q',uc.mem_read(sp,8))[0]
 uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,target)
GPU=DATA;TIMER=DATA+0x10000
cases=[]
def case(kind='alarm',deadline=100,flags=0,gpu908=0,disabled=0,countdown=0,policy='valid',times=None,pending=None):
 return dict(kind=kind,deadline=deadline,flags=flags,gpu908=gpu908,disabled=disabled,countdown=countdown,policy=policy,times=times or[0],pending=pending or[0])
for attempts in range(1,25):
 cases.append(case(times=[i*1000000000000+100 for i in range(attempts-1)]+[0]))
 cases.append(case(kind='schedule',times=[i*1000000000000+100 for i in range(attempts)],pending=[0]*(attempts-1)+[1]))
for access in [0,1,0xff,0x100,0x8000,0xffff00,0xff000000,0xffffffff]:
 for kind in ['alarm','schedule','countdown']:cases.append(case(kind=kind,gpu908=access,deadline=0x1234567887654321,flags=0x9876543210,times=[0]))
for value,now in [(0,0),(1,0),(1,1),(1,2),(0x100000010,0xfffffff0),(0x200000010,1),(0xffffffffffffffff,0),(0,0xffffffffffffffff),(0xfffffffffffffff0,0xfffffffffffffff1)]:
 for policy in ['valid','not_loaded','inaccessible']:cases.append(case(kind='schedule',countdown=1,deadline=value,times=[now],policy=policy))
for disabled in [1,255]:
 for countdown in [0,1,255]:cases.append(case(kind='schedule',disabled=disabled,countdown=countdown,gpu908=0xffff00,deadline=0xffffffffffffffff))
for flags in [0,1,0x100000001,0xffffffffffffffff]:
 for delta in [0,1,0xffffffff]:cases.append(case(kind='countdown',deadline=delta,flags=flags))
for deadline in [0,0xfffffffffffffff0,0xffffffffffffffff]:
 cases.append(case(deadline=deadline,times=[0xffffffffffffffff]*24,pending=[0]))
for policy in ['not_loaded','inaccessible']:
 for countdown in [0,1]:cases.append(case(kind='schedule',countdown=countdown,policy=policy,deadline=50,times=[0]))
# A late timestamp then a noncanonical pending byte; caller tests AL only.
cases.append(case(times=[100],pending=[255]))
events=[];time_index=0;pending_index=0;returns={};current=None;visited=set()
def on_code(emu,address,size,user):
 global time_index,pending_index
 if address==STOP:emu.emu_stop();return
 if address in returns:
  out=returns.pop(address);value=struct.unpack('<Q',emu.mem_read(out,8))[0];status=emu.reg_read(UC_X86_REG_RAX)&0xffffffff;events.append(['time',value,status])
 if address==TEXT+defined['_nv030927rm']['st_value']:events.append(['access',current['gpu908']])
 if address==TEXT+defined['_nv059578rm']['st_value']:
  sp=emu.reg_read(UC_X86_REG_RSP);returns[struct.unpack('<Q',emu.mem_read(sp,8))[0]]=emu.reg_read(UC_X86_REG_RSI)
 for name,(start,length)in functions.items():
  if address==TEXT+start:visited.add(name)
 name=hooks.get(address)
 if name is None:return
 if name=='__x86_indirect_thunk_rax':emu.reg_write(UC_X86_REG_RIP,emu.reg_read(UC_X86_REG_RAX));return
 if name in ['_nv049086rm','_nv005245rm']:ret(GPU);return
 if name=='clock_leaf':
  assert emu.reg_read(UC_X86_REG_RDX)==0
  values=current['times'];value=values[min(time_index,len(values)-1)];time_index+=1;ret(value);return
 if name=='pending_leaf':
  assert emu.reg_read(UC_X86_REG_RDX)==0
  values=current['pending'];value=values[min(pending_index,len(values)-1)];pending_index+=1;events.append(['pending',value&255]);ret(value);return
 if name=='_nv053912rm':
  assert emu.reg_read(UC_X86_REG_RDI)==GPU+0x4120
  assert emu.reg_read(UC_X86_REG_RSI)==emu.reg_read(UC_X86_REG_RDX)==0
  events.append(['write',emu.reg_read(UC_X86_REG_RCX),emu.reg_read(UC_X86_REG_R8)&0xffffffff,emu.reg_read(UC_X86_REG_R9)]);ret(0);return
 if name=='_nv047869rm':
  code=emu.reg_read(UC_X86_REG_RSI);assert code in[0x8d0000,0xaf0000];events.append(['diagnostic',1 if code==0x8d0000 else 2]);ret(0);return
 raise AssertionError('Unexpected '+name)
def memory_read(emu,access,address,size,value,user):
 if address in[TIMER+0x248,TIMER+0x24c]:events.append(['flag',address-TIMER,int.from_bytes(emu.mem_read(address,size),'little')])
uc.hook_add(UC_HOOK_CODE,on_code);uc.hook_add(UC_HOOK_MEM_READ,memory_read)
rows=[]
for index,current in enumerate(cases):
 uc.mem_write(DATA,bytes(0x30000));uc.mem_write(STACK,bytes(0x10000));put(0x10000+0x1b8,STUB+0x10);put(0x10000+0x1e8,STUB+0x20);put(0x10000+0x1e0,TEXT+defined['_nv059642rm']['st_value']);put(0x10000+0x210,TEXT+defined['_nv059655rm']['st_value']);uc.mem_write(TIMER+0x24c,bytes([current['disabled']]));uc.mem_write(TIMER+0x248,bytes([current['countdown']]));uc.mem_write(GPU+0x908,struct.pack('<I',current['gpu908']));uc.mem_write(GPU+0x915,b'\1')
 if current['policy']=='not_loaded':uc.mem_write(GPU+0x915,b'\0')
 if current['policy']=='inaccessible':uc.mem_write(GPU+0x917,b'\1')
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 kind=current['kind'];name={'alarm':'_nv059642rm','schedule':'_nv016384rm','countdown':'_nv059655rm'}[kind];args=[GPU,TIMER,current['deadline']]
 if kind=='alarm':args.append(current['flags'])
 if kind=='countdown':args +=[0,current['flags']]
 for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8],args):uc.reg_write(reg,value)
 uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP));events=[];time_index=0;pending_index=0;returns={};visited=set();uc.emu_start(TEXT+defined[name]['st_value'],STOP,count=100000)
 assert uc.reg_read(UC_X86_REG_RIP)==STOP
 rows.append({'case':index,'input':current,'events':events,'status':None if kind=='schedule'else uc.reg_read(UC_X86_REG_RAX)&0xffffffff,'entered_original':sorted(visited)})
report={'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'cases':rows,'case_count':len(rows),'original_bodies':['016384','059642','059655','030927','059578','059579'],'scripted_boundaries':['owner lookup/cast049086/005245','selectedrawclockmethod+1b8','selectedpendingmethod+1e8','053912MMIOwrite','diagnostics047869'],'physical_gpu_access':False}
dest=R/'reports/timer-alarm-original.json';data=json.dumps(report,indent=2)+'\n'
if options.check:assert dest.read_text()==data,'Alarm original instruction vectors drift'
else:dest.write_text(data)
print(len(rows),'whole-original timer scheduling/alarm/countdown cases')
