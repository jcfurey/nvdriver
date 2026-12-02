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
GPU=DATA;FIFO=DATA+0x10000;PARSED=DATA+0x20000;OUT=DATA+0x21000
names=['_nv040248rm','_nv043846rm','_nv040815rm','_nv039988rm'];hooks={}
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
 for name in ['_nv031390rm','_nv043695rm','_nv043698rm','_nv040273rm','_nv040328rm','_nv031448rm','_nv043721rm','_nv043705rm','_nv043699rm','_nv047869rm','_nv046745rm']:hooks[TEXT+defined[name]['st_value']]=name
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,(len(text)+4095)&~4095),(DATA,0x60000),(STACK,0x20000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(base,size)
uc.mem_write(TEXT,bytes(text));descriptors={};channels=[];cursor=0;events=[]
def put(addr,value,width=8):uc.mem_write(addr,value.to_bytes(width,'little'))
def get(addr):return struct.unpack('<Q',uc.mem_read(addr,8))[0]
def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);addr=get(sp);uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,addr)
def hook(emu,address,size,user):
 global cursor
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if not name:return
 args=[emu.reg_read(reg) for reg in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9]]
 if name in ['_nv031390rm','_nv031448rm']:ret(0)
 elif name=='_nv043695rm':descriptors[args[0]]={'space':args[3],'address':0};put(args[0]+0x7c,0,4);ret(0)
 elif name=='_nv043698rm':descriptors[args[0]]['address']=args[2];ret(0)
 elif name=='_nv040273rm':cursor=0;ret(0)
 elif name=='_nv040328rm':
  if cursor==len(channels):ret(1)
  else:put(args[3],channels[cursor]);cursor+=1;ret(0)
 elif name=='_nv043721rm':events.append({'event':'device_address','descriptor':args[0],'translation':args[1],'offset':args[2]});assert args[1:3]==[1,0];ret(descriptors[args[0]]['address'])
 elif name=='_nv043705rm':ret(descriptors[args[0]]['space'])
 elif name=='_nv043699rm':events.append({'event':'destroy_temporary_descriptor'});ret(0)
 elif name in ['_nv047869rm','_nv046745rm']:ret(0)
 else:raise AssertionError(name)
uc.hook_add(UC_HOOK_CODE,hook)
cases=[]
base=[(2,0x12345000,0,True),(0,0x12345000,0,True),(3,0x1abc000,1,True)]
for aperture,address,gfid in [(0,0x12345000,0),(2,0x12345000,0),(3,0x12345000,0),(1,0x12345000,0),(4,0x12345000,0),(3,0x1abc000,1),(2,0x1abc000,1),(2,0x1abc000,0),(2,0x12346000,0),(0,0x1abc000,1)]:cases.append((aperture,address,gfid,base))
cases.append((2,0x12345000,0,[(2,0x12345000,0,False),(3,0x12345000,0,True),(0,0x12345000,0,True)]))
results=[]
for aperture,address,gfid,records in cases:
 uc.mem_write(DATA,bytes(0x60000));descriptors={};channels=[];events=[]
 for i,(ap,addr,gf,present) in enumerate(records):
  channel=DATA+0x30000+i*0x1000;channels.append(channel);reference=channel+0x500;desc=channel+0x600;node=channel+0x700;obj=channel+0x900
  put(channel+0x290,reference if present else 0);put(reference,desc);put(channel+0x278,node);put(node+0x138,obj);put(obj+0x140,gf,4)
  descriptors[desc]={'space':2 if ap==0 else 1,'address':addr};put(desc+0x7c,int(ap==3),4)
 put(PARSED,address);put(PARSED+8,aperture,4);put(PARSED+12,gfid,4);put(OUT,0xdeadbeef)
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 uc.reg_write(UC_X86_REG_RSP,STACK+0x1fff8);put(STACK+0x1fff8,STOP);uc.reg_write(UC_X86_REG_RBP,STACK+0x10000)
 for reg,val in [(UC_X86_REG_RDI,GPU),(UC_X86_REG_RSI,FIFO),(UC_X86_REG_RDX,PARSED),(UC_X86_REG_RCX,OUT)]:uc.reg_write(reg,val)
 uc.emu_start(TEXT+functions['_nv040248rm'][0],STOP,count=30000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;out=get(OUT);index=channels.index(out) if out in channels else -1
 assert (status==0)==(index>=0),(status,hex(out),events)
 results.append({'fault_aperture':aperture,'fault_address':address,'gfid':gfid,'records':records,'status':status,'index':index,'events':events.copy()})
report={'passed':True,'artifact_sha256':hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),'cases':results,'scope':'Original040248 search,040815 aperture,039988 GFID and043846 normalized comparison instructions. Channel iterator, memory-descriptor device-visible address translation (AT_GPU=1,offset0) and temporary descriptor services mocked; no actual mapping/channel creation or hardware.'}
(ROOT/'reports/fault-channel-lookup-binary.json').write_text(json.dumps(report,indent=2)+'\n')
lines=['// Original instance-search instruction observations; mapping/iterator mocked.','pub type Record = (u32, u64, u32, bool);','pub type Vector = (u32, u64, u32, [Record; 3], u32, i32);','#[rustfmt::skip]','pub const VECTORS:&[Vector]=&[']
for row in results:
 records='['+','.join('(%d,%d,%d,%s)'%(ap,addr,gf,str(present).lower()) for ap,addr,gf,present in row['records'])+']'
 lines.append('(%d,%d,%d,%s,%d,%d),'%(row['fault_aperture'],row['fault_address'],row['gfid'],records,row['status'],row['index']))
lines.append('];');(ROOT/'src/nvidia/src/mmu/fault_channel_lookup_vectors.rs').write_text('\n'.join(lines)+'\n');print(len(results),'original channel lookup cases passed')
