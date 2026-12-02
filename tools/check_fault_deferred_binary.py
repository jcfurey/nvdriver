#!/usr/bin/env python3
"""Execute original deferred service and queue pop instructions with handler mocks."""
import hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
ROOT=Path(__file__).resolve().parents[1]
ARTIFACT=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
GPU=DATA;MMU=DATA+0x10000;QUEUE=DATA+0x20000;PACKETS=DATA+0x30000
names=['_nv040917rm','_nv019426rm','_nv019428rm'];hooks={}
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
 for name in ['_nv052705rm','_nv052695rm','_nv047869rm','_nv046745rm']:hooks[TEXT+defined[name]['st_value']]=name
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,(len(text)+4095)&~4095),(DATA,0x40000),(STACK,0x10000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(base,size)
uc.mem_write(TEXT,bytes(text));hooks[STUB+0x10]='handle';hooks[STUB+0x20]='notify';events=[];fail_at=None;notify_status=0

def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);addr=struct.unpack('<Q',uc.mem_read(sp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,addr)
def hook(emu,address,size,user):
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if not name:return
 if name=='__x86_indirect_thunk_rax':emu.reg_write(UC_X86_REG_RIP,emu.reg_read(UC_X86_REG_RAX));return
 args=[emu.reg_read(reg) for reg in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX]]
 if name=='_nv052705rm':emu.mem_write(args[0],bytes([args[1]&255])*args[2]);ret(args[0])
 elif name=='_nv052695rm':assert args[1]>=args[3];emu.mem_write(args[0],bytes(emu.mem_read(args[2],args[3])));ret(args[0])
 elif name=='handle':
  packet=list(struct.unpack('<8I',emu.mem_read(args[2],32)));events.append({'event':'handle','packet':packet,'queue_get_at_call':get(QUEUE+64)})
  ret(0x40 if len([e for e in events if e['event']=='handle'])==fail_at else 0)
 elif name=='notify':events.append({'event':'notify','handled_any':args[2]});ret(notify_status)
 elif name in ['_nv047869rm','_nv046745rm']:ret(0)
 else:raise AssertionError(name)
uc.hook_add(UC_HOOK_CODE,hook)
def put(address,value):uc.mem_write(address,struct.pack('<Q',value))
def get(address):return struct.unpack('<Q',uc.mem_read(address,8))[0]
results=[]
for label,count,start,fail,notify_error,present in [
 ('empty',0,0,None,0,True),('two',2,0,None,0,True),('wrapped',3,3,None,0,True),
 ('first_handler_error',3,0,1,0,True),('second_handler_error',3,0,2,0,True),
 ('notify_error',2,0,None,0x55,True),('missing_queue',0,0,None,0,False)]:
 uc.mem_write(DATA,bytes(0x40000));events=[];fail_at=fail;notify_status=notify_error
 put(MMU+0x588,QUEUE if present else 0);put(MMU+0x410,STUB+0x10);put(MMU+0x418,STUB+0x20)
 put(QUEUE,4);put(QUEUE+8,1);put(QUEUE+16,PACKETS);put(QUEUE+24,32);put(QUEUE+64,start);put(QUEUE+128,(start+count)%4)
 for i in range(count):uc.mem_write(PACKETS+((start+i)%4)*32,struct.pack('<8I',i+1,2,3,4,5,6,7,0x80000000))
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP));uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RDI,GPU);uc.reg_write(UC_X86_REG_RSI,MMU)
 uc.emu_start(TEXT+functions['_nv040917rm'][0],STOP,count=10000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;handled=len([e for e in events if e['event']=='handle'])
 assert status==(0x3d if not present else 0x40 if fail else notify_error)
 assert get(QUEUE+64)==(start+handled)%4
 assert bool([e for e in events if e['event']=='notify'])==(present and fail is None)
 results.append({'name':label,'initial_count':count,'start':start,'failure_at':fail,'notify_status':notify_error,'status':status,'remaining':count-handled,'events':events})
report={'passed':True,'artifact_sha256':hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),'cases':results,'scope':'Original _nv040917rm, queue empty and pop instructions in isolated Unicorn; memset/memcpy/diagnostics and HAL handler/notify mocked. No native target or GPU execution; no proof of fault recovery handler or DMA coherence.'}
(ROOT/'reports/fault-deferred-binary.json').write_text(json.dumps(report,indent=2)+'\n');print(len(results),'original deferred service cases passed')

lines=['// Original instruction-emulation cases. Missing queue is constructor-rejected.','pub type Vector = (usize, usize, u32, u32, usize, bool);','#[rustfmt::skip]','pub const VECTORS: &[Vector] = &[']
for row in results:
 if row['name']=='missing_queue': continue
 lines.append('(%d,%d,%d,%d,%d,%s),'%(row['initial_count'],row['failure_at'] or 0,row['notify_status'],row['status'],row['remaining'],str(any(e['event']=='notify' for e in row['events'])).lower()))
lines.append('];');(ROOT/'src/nvidia/src/mmu/fault_deferred_vectors.rs').write_text('\n'.join(lines)+'\n')
