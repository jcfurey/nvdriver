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
GPU=DATA;MMU=DATA+0x10000;PACKET=DATA+0x20000;PARSED=DATA+0x21000
names=['_nv040870rm','_nv040954rm','_nv040810rm','_nv040826rm'];hooks={}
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
 for name in ['_nv049642rm','_nv047869rm','_nv046745rm']:hooks[TEXT+defined[name]['st_value']]=name

uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,(len(text)+4095)&~4095),(DATA,0x40000),(STACK,0x10000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(base,size)
uc.mem_write(TEXT,bytes(text))
for offset,name in [(0x10,'print'),(0x20,'service'),(0x30,'poison_enabled'),(0x40,'poison_event')]:hooks[STUB+offset]=name
events=[];cpu_shift=48;service_status=0;poison_enabled=False;poison_status=0

def ret(value):
 sp=uc.reg_read(UC_X86_REG_RSP);addr=struct.unpack('<Q',uc.mem_read(sp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,addr)
def hook(emu,address,size,user):
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if not name:return
 if name=='__x86_indirect_thunk_rax':emu.reg_write(UC_X86_REG_RIP,emu.reg_read(UC_X86_REG_RAX));return
 args=[emu.reg_read(reg) for reg in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX]]
 if name=='_nv049642rm':ret(cpu_shift)
 elif name=='print':events.append({'event':'print','engine':args[2],'exception':bytes(emu.mem_read(args[3],88)).hex()});ret(0)
 elif name=='service':events.append({'event':'service'});ret(service_status)
 elif name=='poison_enabled':events.append({'event':name});ret(int(poison_enabled))
 elif name=='poison_event':events.append({'event':name,'id':args[1],'location':args[2]});ret(poison_status)
 elif name in ['_nv047869rm','_nv046745rm']:ret(0)
 else:raise AssertionError(name)
uc.hook_add(UC_HOOK_CODE,hook)
def put(address,value,width=8):uc.mem_write(address,value.to_bytes(width,'little'))
def setup(architecture,cpu,maxva):
 global cpu_shift,events
 cpu_shift=cpu;events=[];uc.mem_write(DATA,bytes(0x40000));put(GPU+0xd7c,architecture,4);put(MMU+0x4f0,maxva)
 for off,target in [(0x3b0,'_nv040954rm'),(0x3b8,'_nv040810rm'),(0x2e8,'_nv040870rm')]:put(MMU+off,TEXT+defined[target]['st_value'])
 for off,target in [(0x2c0,STUB+0x10),(0x420,STUB+0x20)]:put(MMU+off,target)
 put(GPU+0x438,STUB+0x30);put(GPU+0x4e0,STUB+0x40)
def run(name,packet):
 uc.mem_write(PACKET,struct.pack('<8I',*packet))
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP));uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RDI,GPU);uc.reg_write(UC_X86_REG_RSI,MMU);uc.reg_write(UC_X86_REG_RDX,PACKET);uc.reg_write(UC_X86_REG_RCX,PARSED)
 uc.emu_start(TEXT+functions[name][0],STOP,count=10000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 return uc.reg_read(UC_X86_REG_RAX)&0xffffffff
rows=[]
for architecture in range(4):
 for cpu in [48,52,64]:
  for maxva in [1<<49,0]:
   for fault_type in range(32):
    setup(architecture,cpu,maxva)
    packet=[0xabcde300,0x12345678,0xfedcba98,0x1234fedc,0xdeadbeef,0x76543210,0xdeadb1ab,0xefa56f80|fault_type]
    status=run('_nv040870rm',packet);parsed=bytes(uc.mem_read(PARSED,64))
    assert status==(0 if fault_type<16 else 0x1f)
    rows.append((architecture,cpu,maxva,packet,status,list(parsed)))
handler_rows=[]
for fault_type in [0,14,16,31]:
 for service_status in [0,0x40]:
  for poison_enabled in [False,True]:
   for poison_status in [0,0x55]:
    setup(0,48,1<<49);packet=[0x12345200,0,0x81234000,0xdead8000,1,2,7,0xe2040600|fault_type];status=run('_nv040826rm',packet)
    expected=0x25 if fault_type>15 else poison_status if fault_type==14 and poison_enabled and poison_status else service_status
    assert status==expected,(fault_type,status,expected)
    assert any(e['event']=='service' for e in events)==(fault_type<16)
    assert any(e['event']=='poison_event' for e in events)==(fault_type==14 and poison_enabled)
    handler_rows.append({'fault_type':fault_type,'service_status':service_status,'poison_enabled':poison_enabled,'poison_status':poison_status,'status':status,'packet':packet,'events':events.copy()})
report={'passed':True,'artifact_sha256':hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),'parser_cases':len(rows),'handler_cases':handler_rows,'scope':'Original parser, selected sign extension/fault type and handler instructions; OS CPU shift, print, service/RC and poison callbacks mocked. No hardware/reset/notification success claimed. Defined parsed fields and all initialized exception bytes compared.'}
(ROOT/'reports/fault-decode-binary.json').write_text(json.dumps(report,indent=2)+'\n')
lines=['// Original machine instructions; mocks and padding limits in report.','pub type Vector = (u8,u8,u64,[u32;8],u32,[u8;64]);','#[rustfmt::skip]','pub const VECTORS:&[Vector]=&[']
for arch,cpu,maxva,packet,status,parsed in rows:lines.append('(%d,%d,%d,%s,%d,%s),'%(arch,cpu,maxva,str(packet),status,str(parsed)))
lines.append('];')
lines+=['pub type HandlerVector = ([u32;8],u32,bool,u32,u32,[u32;22]);','#[rustfmt::skip]','pub const HANDLERS:&[HandlerVector]=&[']
for row in handler_rows:
 exception=next((e['exception'] for e in row['events'] if e['event']=='print'),bytes(88).hex());words=struct.unpack('<22I',bytes.fromhex(exception))
 lines.append('(%s,%d,%s,%d,%d,%s),'%(str(row['packet']),row['service_status'],str(row['poison_enabled']).lower(),row['poison_status'],row['status'],str(list(words))))
lines.append('];');(ROOT/'src/nvidia/src/mmu/fault_decode_vectors.rs').write_text('\n'.join(lines)+'\n')
print(len(rows),'original parser cases;',len(handler_rows),'handler cases passed')
