#!/usr/bin/env python3
"""Recover selected ACR getter bindings from original setters.
Instruction execution is isolated private RAM; production uses generated Rust
metadata, not proprietary executable code or a captured runtime heap.
"""
from pathlib import Path
import argparse,struct,json,hashlib,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');opt=p.parse_args()
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');TEXT=0x10000000;RO=0x18000000;DATA=0x21000000;BSS=0x22000000;GPU=0x24000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};bases={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO,e.get_section_index('.data'):DATA,e.get_section_index('.bss'):BSS};buffers={name:bytearray(e.get_section_by_name(name).data()) for name in ['.text','.rodata','.data']};sizes={name:len(b) for name,b in buffers.items()};undefined={};hooks={};targets={};funcs={TEXT+s['st_value']:s.name for s in symbols if s['st_shndx']==e.get_section_index('.text') and s['st_info']['type']=='STT_FUNC'}
 for name,buffer in buffers.items():
  base=bases[e.get_section_index(name)]
  for rel in e.get_section_by_name('.rela'+name).iter_relocations():
   off=rel['r_offset'];index=rel['r_info_sym'];kind=rel['r_info_type']
   if index not in targets:
    symbol=symbols[index];target=bases.get(symbol['st_shndx'])
    if target is not None:target+=symbol['st_value']
    elif symbol['st_shndx']=='SHN_UNDEF':target=undefined.setdefault(symbol.name,STUB+0x100+len(undefined)*16);hooks[target]=symbol.name
    elif symbol['st_shndx']=='SHN_ABS':target=symbol['st_value']
    else:raise AssertionError((symbol.name,symbol['st_shndx']))
    targets[index]=target
   target=targets[index];value=target+rel['r_addend']-(base+off) if kind in(2,4) else target+rel['r_addend']
   if kind==1:struct.pack_into('<Q',buffer,off,value)
   elif kind in(2,4,10,11):struct.pack_into('<I',buffer,off,value&0xffffffff)
   else:raise AssertionError(kind)
 uc=Uc(UC_ARCH_X86,UC_MODE_64)
 for name,buffer in buffers.items():
  base=bases[e.get_section_index(name)];uc.mem_map(base,(len(buffer)+4095)&~4095);uc.mem_write(base,bytes(buffer))
uc.mem_map(BSS,0x200000);uc.mem_map(GPU,0x10000);uc.mem_map(STACK,0x10000);uc.mem_map(STUB,0x10000);uc.mem_map(STOP,4096)
visited=set();stores=[]
uc.mem_map(GPU+0x10000,0x800000)
allocations=0;alloc_fail=99;alloc_next=GPU+0x10000
hooks[TEXT+defined['_nv052687rm']['st_value']]='allocate_leaf'
hooks[TEXT+defined['_nv052701rm']['st_value']]='free_leaf'
hooks[TEXT+defined['_nv049765rm']['st_value']]='process_context_leaf'
for name in ['_nv047869rm','_nv046745rm']:hooks[TEXT+defined[name]['st_value']]='diagnostic_leaf'
def ret(value=0):
 sp=uc.reg_read(UC_X86_REG_RSP);target=int.from_bytes(uc.mem_read(sp,8),'little');uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,target)
def original_code(emu,address,size,user):
 global allocations,alloc_next
 if address==STOP:emu.emu_stop();return
 if address in funcs:visited.add(funcs[address])
 if address==TEXT+defined['_nv016932rm']['st_value']:events.append(['request_info'])
 name=hooks.get(address)
 if name is None:return
 if name.startswith('__x86_indirect_thunk_'):emu.reg_write(UC_X86_REG_RIP,emu.reg_read(globals()['UC_X86_REG_'+name.split('_')[-1].upper()]));return
 if name=='physical_at':
  descriptor=emu.reg_read(UC_X86_REG_RDI);offset=emu.reg_read(UC_X86_REG_RDX);identifier=IDENTITIES[descriptor];events.append(['physical',identifier,offset]);ret(BASES[descriptor]+offset);return
 if name=='cpu_map':
  descriptor=emu.reg_read(UC_X86_REG_RSI);identifier=IDENTITIES[descriptor];events.append(['map',identifier]);ret(0 if fail_map==identifier else CPUS[descriptor]);return
 if name=='cpu_unmap':events.append(['unmap',IDENTITIES[emu.reg_read(UC_X86_REG_RSI)],emu.reg_read(UC_X86_REG_RDX)]);ret();return
 if name=='group':events.append(['group',emu.reg_read(UC_X86_REG_RCX)]);ret();return
 if name=='free_leaf':events.append(['free']);ret();return
 if name in ('diagnostic_leaf','process_context_leaf'):ret();return
 if name=='allocate_leaf':
  events.append(['buffer',emu.reg_read(UC_X86_REG_RDI)]);index=allocations;allocations+=1
  if index==alloc_fail:ret();return
  result=alloc_next;alloc_next+=(emu.reg_read(UC_X86_REG_RDI)+15)&~15;ret(result);return
 if name=='os_mem_set':
  address=emu.reg_read(UC_X86_REG_RDI);emu.mem_write(address,bytes([emu.reg_read(UC_X86_REG_RSI)&255])*emu.reg_read(UC_X86_REG_RDX));ret(address);return
 if name=='os_mem_copy':
  destination=emu.reg_read(UC_X86_REG_RDI);source=emu.reg_read(UC_X86_REG_RSI);events.append(['copy',CPU_IDS.get(destination,0),CPU_IDS.get(source,0),emu.reg_read(UC_X86_REG_RDX)])
  address=emu.reg_read(UC_X86_REG_RDI);emu.mem_write(address,bytes(emu.mem_read(emu.reg_read(UC_X86_REG_RSI),emu.reg_read(UC_X86_REG_RDX))));ret(address);return
 if name in ['os_log','os_dbg_breakpoint','os_debug_breakpoint']:ret();return
 raise AssertionError(('unexpected external service',name,hex(address)))
def write(emu,access,address,size,value,user):
 if GPU<=address<GPU+0x6e70:stores.append((address-GPU,size,value&((1<<(size*8))-1)))
code_hook=uc.hook_add(UC_HOOK_CODE,original_code);uc.hook_add(UC_HOOK_MEM_WRITE,write)
def invalid(emu,access,address,size,value,user):
 pc=emu.reg_read(UC_X86_REG_RIP);nearest=max((a for a in funcs if a<=pc),default=0);print('INVALID',hex(address),'PC',hex(pc),funcs.get(nearest),hex(pc-nearest),'RBP',hex(emu.reg_read(UC_X86_REG_RBP)),flush=True);return False
uc.hook_add(UC_HOOK_MEM_INVALID,invalid)
def call(name,args):
 for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
 for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9],args):uc.reg_write(reg,value)
 uc.mem_write(STACK,bytes(0x10000));uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP))
 for i,value in enumerate(args[6:]):uc.mem_write(STACK+0x10000+i*8,struct.pack('<Q',value))
 uc.emu_start(TEXT+defined[name]['st_value'],STOP,count=100000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
# Seventh stack argument needs room after return, so move stack start below top.
# call uses a mapped extra page for this ABI slot.
uc.mem_map(STACK+0x10000,4096)


ACR=GPU+0x810000;SELECTOR=GPU+0x820000;REGIONS=GPU+0x830000;DESCRIPTORS=GPU+0x840000;REQUEST=GPU+0x850000;OUTPUT=GPU+0x860000;CPU=GPU+0x900000
for address in [ACR,SELECTOR,REGIONS,DESCRIPTORS,REQUEST,OUTPUT]:uc.mem_map(address,0x2000)
uc.mem_map(CPU,0x10000);uc.mem_write(SELECTOR+0x10,struct.pack('<H',35));uc.mem_write(SELECTOR+0x30,struct.pack('<H',2));events=[];call('_nv005947rm',[ACR,SELECTOR]);uc.mem_write(GPU+0xcac,struct.pack('<I',0x20));uc.mem_write(ACR+0x394,struct.pack('<I',2));uc.mem_write(ACR+0x3a0,struct.pack('<Q',REGIONS));uc.mem_write(ACR+0x385,b'\0');uc.mem_write(ACR+0x386,b'\1')
IDENTITIES={DESCRIPTORS+i*0x100:i+1 for i in range(5)};BASES={d:(identifier*0x100000)for d,identifier in IDENTITIES.items()};CPUS={d:CPU+(identifier-1)*0x1000 for d,identifier in IDENTITIES.items()};CPU_IDS={value:IDENTITIES[d]for d,value in CPUS.items()};cases=[]
for function,name in [('_nv043721rm','physical_at'),('_nv043739rm','cpu_map'),('_nv043773rm','cpu_unmap'),('_nv031478rm','group'),('_nv046747rm','diagnostic_leaf')]:hooks[TEXT+defined[function]['st_value']]=name
for count in [1,2]:
 for request_kind in ['found','missing']:
  for fail_map in [0,1,2]:
   events=[];allocations=0;alloc_fail=99999;alloc_next=GPU+0x10000;uc.mem_write(OUTPUT,b'\xa5'*0x78);uc.mem_write(REGIONS,bytes(0x2000));uc.mem_write(ACR+0x398,struct.pack('<I',count));uc.mem_write(REQUEST,bytes(0x2000));uc.mem_write(ACR+0x3a8,struct.pack('<Q',REQUEST if request_kind=='found'else 0));uc.mem_write(REQUEST+8,struct.pack('<I',1));uc.mem_write(REQUEST+0x20,struct.pack('<I',1));uc.mem_write(REQUEST+0x28,struct.pack('<Q',DESCRIPTORS+0x400));uc.mem_write(REQUEST+0x30,struct.pack('<I',1));BASES[DESCRIPTORS+0x400]=BASES[DESCRIPTORS]+256
   for index in range(2):
    d=DESCRIPTORS+index*0x200;shadow=d+0x100;size=512+index*256;uc.mem_write(d+0x30,struct.pack('<Q',size));uc.mem_write(shadow+0x30,struct.pack('<Q',size));off=(index+1)*0x38;uc.mem_write(REGIONS+off,struct.pack('<II',0xf+index,0xc+index));uc.mem_write(REGIONS+off+0x10,struct.pack('<I',4<<index));uc.mem_write(REGIONS+off+0x18,struct.pack('<QQ',d,shadow));uc.mem_write(CPUS[d],bytes((i*13+index)&255 for i in range(size)));uc.mem_write(CPUS[shadow],bytes(size))
   call('_nv016753rm',[GPU,ACR,OUTPUT]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert status==(0x1a if fail_map else 0),status
   cases.append({'region_count':count,'request_kind':request_kind,'fail_map':fail_map,'status':status,'events':events,'output':bytes(uc.mem_read(OUTPUT,0x78)).hex(),'shadows':[bytes(uc.mem_read(CPUS[DESCRIPTORS+index*0x200+0x100],512+index*256)).hex()for index in range(count)]})
(R/'reports/gpu-wpr-cpu-shadow-oracle.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'original_parent':'016753','original_request_helper':'016932','original_actual_noop':'016963','registry_precondition':'actual3850 configured viaRMAcrUseCeForShadowCopy=0','single_gpu_precondition':'actualCAC20 registered group path','scripted_leaves':['VRAM physical query','CPU map/unmap','group boundary','CPU allocation/free','CPU memcpy'], 'cases':cases,'physical_gpu_access':False,'original_ready_or_authentication_proven':False},indent=2)+'\n');print(len(cases),'actual016753 CPU-shadow parent cases')
