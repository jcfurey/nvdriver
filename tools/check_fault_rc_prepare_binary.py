#!/usr/bin/env python3
"""Original instance/GFID channel search with deterministic descriptor/iterator services."""
import hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
ROOT=Path(__file__).resolve().parents[1];ARTIFACT=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
GPU=DATA;FIFO=DATA+0x10000;RC=DATA+0x20000;CHANNEL=DATA+0x30000;PARSED=DATA+0x40000;EXCEPTION=DATA+0x41000
names=['_nv040907rm'];hooks={}
with ARTIFACT.open('rb') as stream:
 elf=ELFFile(stream);symbols=list(elf.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};text=bytearray(elf.get_section_by_name('.text').data());ti=elf.get_section_index('.text');functions={name:(defined[name]['st_value'],defined[name]['st_size']) for name in names};undef={}
 for rel in elf.get_section_by_name('.rela.text').iter_relocations():
  offset=rel['r_offset']
  if not any(start<=offset<start+size for start,size in functions.values()):continue
  sym=symbols[rel['r_info_sym']];kind=rel['r_info_type']
  if sym['st_shndx']==ti:target=TEXT+sym['st_value']
  elif sym['st_shndx']=='SHN_UNDEF':target=undef.setdefault(sym.name,STUB+0x100+len(undef)*16);hooks[target]=sym.name
  else:target=STUB+0x8000
  assert kind in (2,4,11)
  value=target+rel['r_addend']-(TEXT+offset) if kind in (2,4) else target+rel['r_addend'];struct.pack_into('<i',text,offset,value)
 for name in ['_nv030608rm','_nv030544rm','_nv017883rm','_nv039984rm','_nv017897rm','_nv017894rm','_nv017887rm','_nv039974rm','_nv047869rm','_nv046745rm','_nv046747rm']:hooks[TEXT+defined[name]['st_value']]=name

uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,(len(text)+4095)&~4095),(DATA,0x60000),(STACK,0x20000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(base,size)
uc.mem_write(TEXT,bytes(text));hooks[STUB+0x10]='translate';hooks[STUB+0x20]='fault_mask'
def put(addr,value,width=8):uc.mem_write(addr,value.to_bytes(width,'little'))
def get(addr):return struct.unpack('<Q',uc.mem_read(addr,8))[0]
def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);addr=get(sp);uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,addr)
rc_engine=0;fault_mask=0;descriptor=0;events=[];observed=None

def hook(emu,address,size,user):
 global observed
 name=hooks.get(address)
 if not name:return
 args=[emu.reg_read(reg) for reg in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9]]
 if name=='__x86_indirect_thunk_rax':emu.reg_write(UC_X86_REG_RIP,emu.reg_read(UC_X86_REG_RAX));return
 if name=='_nv030608rm':ret(FIFO)
 elif name=='_nv030544rm':ret(RC)
 elif name=='_nv017883rm':assert args[1]==61;put(args[0],0);ret(0)
 elif name=='_nv039984rm':assert args[1]==CHANNEL;put(args[2],descriptor,4);ret(0)
 elif name=='translate':assert args[2:5]==[0,descriptor,5];put(args[5],rc_engine,4);events.append({'event':name,'descriptor':descriptor,'output_selector':5,'value':rc_engine});ret(0)
 elif name=='_nv017897rm':assert args[1]==61 and args[2]<61;put(args[0],get(args[0])|(1<<args[2]));events.append({'event':'set_bit','bit':args[2]});ret(0)
 elif name=='fault_mask':assert args[2]==7;put(args[3],fault_mask);events.append({'event':name,'engine':7,'mask':fault_mask});ret(0)
 elif name=='_nv017894rm':assert args[1]==args[3]==args[5]==61;put(args[0],get(args[2])|get(args[4]));ret(0)
 elif name=='_nv017887rm':assert args[1]==args[3]==61;put(args[0],get(args[2]));ret(0)
 elif name=='_nv039974rm':
  assert args[:2]==[CHANNEL,EXCEPTION];observed={'descriptor':struct.unpack('<I',emu.mem_read(RC+0x888,4))[0],'mask':get(RC+0x890),'state':struct.unpack('<I',emu.mem_read(RC+0x898,4))[0],'exception':bytes(emu.mem_read(args[1],88)).hex()};events.append({'event':'retain_exception'});emu.emu_stop()
 elif name in ['_nv047869rm','_nv046745rm','_nv046747rm']:ret(0)
 else:raise AssertionError(name)
uc.hook_add(UC_HOOK_CODE,hook)
results=[]
for descriptor in [0xd334df00,0x8a8e2100]:
 for rc_engine in [0,6,12,60]:
  for fault_mask in [0,1<<22,(1<<60)|1]:
   uc.mem_write(DATA,bytes(0x60000));events=[];observed=None
   put(CHANNEL+0x260,DATA+0x50000);put(CHANNEL+0x270,2,4);put(CHANNEL+0x274,7,4)
   put(FIFO+0x1b8,STUB+0x10);put(RC+0x550,STUB+0x20);put(PARSED+0x28,7,4);uc.mem_write(EXCEPTION,bytes(range(88)))
   for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
   uc.reg_write(UC_X86_REG_RSP,STACK+0x1fff8);put(STACK+0x1fff8,STOP);uc.reg_write(UC_X86_REG_RBP,STACK+0x10000)
   for reg,val in [(UC_X86_REG_RDI,GPU),(UC_X86_REG_RSI,DATA+0x12000),(UC_X86_REG_RDX,PARSED),(UC_X86_REG_RCX,EXCEPTION),(UC_X86_REG_R8,CHANNEL)]:uc.reg_write(reg,val)
   uc.emu_start(TEXT+functions['_nv040907rm'][0],STOP,count=10000);assert observed is not None
   assert observed['descriptor']==descriptor and observed['state']==0
   results.append({'descriptor':descriptor,'rc_engine':rc_engine,'fault_mask':fault_mask,'observed':observed,'events':events.copy()})
report={'passed':True,'artifact_sha256':hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),'cases':results,'scope':'Original040907 prefix only through first exception retention, before GR selection/RC recovery. Getter, engine translation, RC mask and61-bit bitvector primitives are mocked with explicit ordinary semantics; tests prove call arguments/selection/order and RC field assembly, not primitive machine-code parity or reset completion. Group/client fault cancellation objects absent in fixtures.'}
(ROOT/'reports/fault-rc-prepare-binary.json').write_text(json.dumps(report,indent=2)+'\n')
lines=['// Original040907 prefix observations; all external services explicitly mocked.','pub type Vector = (u32, u64, u64);','#[rustfmt::skip]','pub const VECTORS:&[Vector]=&[']
for row in results:lines.append('(%d,%d,%d),'%(row['rc_engine'],row['fault_mask'],row['observed']['mask']))
lines.append('];');(ROOT/'src/nvidia/src/mmu/fault_rc_prepare_vectors.rs').write_text('\n'.join(lines)+'\n');print(len(results),'original RC preparation-prefix cases passed')
