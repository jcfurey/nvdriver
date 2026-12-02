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
 name=hooks.get(address)
 if name is None:return
 if name.startswith('__x86_indirect_thunk_'):emu.reg_write(UC_X86_REG_RIP,emu.reg_read(globals()['UC_X86_REG_'+name.split('_')[-1].upper()]));return
 if name=='prepared_image_leaf':
  destination=emu.reg_read(UC_X86_REG_RCX);info=bytearray(0x70);struct.pack_into('<I',info,0,image_size);struct.pack_into('<Q',info,8,CPU_IMAGE);struct.pack_into('<Q',info,0x30,METADATA);struct.pack_into('<Q',info,0x38,PRODUCTION);struct.pack_into('<Q',info,0x40,DEBUG);struct.pack_into('<Q',info,0x48,PATCH);struct.pack_into('<Q',info,0x50,INDEX);struct.pack_into('<I',info,0x58,16);struct.pack_into('<I',info,0x5c,1);emu.mem_write(destination,bytes(info));ret();return
 if name=='completed_wpr_gather_leaf':ret();return
 if name=='debug_read_leaf':ret(int(debug_mode)<<20);return
 if name=='descriptor_create_boundary':
  sp=emu.reg_read(UC_X86_REG_RSP);args=[emu.reg_read(r)for r in [UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9]]+[int.from_bytes(emu.mem_read(sp+8+i*8,8),'little')for i in range(2)];observed.append(args);ret(7);return
 if name in ('diagnostic_leaf','free_leaf','process_context_leaf'):ret();return
 if name=='allocate_leaf':
  index=allocations;allocations+=1
  if index==alloc_fail:ret();return
  result=alloc_next;alloc_next+=(emu.reg_read(UC_X86_REG_RDI)+15)&~15;ret(result);return
 if name=='os_mem_set':
  address=emu.reg_read(UC_X86_REG_RDI);emu.mem_write(address,bytes([emu.reg_read(UC_X86_REG_RSI)&255])*emu.reg_read(UC_X86_REG_RDX));ret(address);return
 if name=='os_mem_copy':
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


ACR=GPU+0x810000;SELECTOR=GPU+0x820000;uc.mem_map(ACR,0x2000);uc.mem_map(SELECTOR,4096);uc.mem_write(SELECTOR+0x10,struct.pack('<H',35));uc.mem_write(SELECTOR+0x30,struct.pack('<H',2));call('_nv005947rm',[ACR,SELECTOR]);call('_nv005809rm',[ACR,SELECTOR,SELECTOR+0x20])
PMU=GPU+0x8000;MEMORY=GPU+0x9000;uc.mem_write(GPU+0x2120,struct.pack('<Q',PMU));uc.mem_write(GPU+0x22c8,struct.pack('<Q',MEMORY));uc.mem_write(PMU+0x3d8,struct.pack('<Q',TEXT+defined['_nv052308rm']['st_value']))
CPU_IMAGE=GPU+0x30000;METADATA=GPU+0x50000;PRODUCTION=GPU+0x51000;DEBUG=GPU+0x52000;PATCH=GPU+0x53000;INDEX=GPU+0x54000
for target,tag in [(CPU_IMAGE,'26'),(METADATA,'1a'),(PRODUCTION,'3d'),(DEBUG,'39'),(PATCH,'3b'),(INDEX,'3a')]:uc.mem_write(target,(R/('analysis/acr-580/11430c8-'+tag+'.decoded')).read_bytes())
for function,name in [('_nv016905rm','prepared_image_leaf'),('_nv016753rm','completed_wpr_gather_leaf'),('_nv053907rm','debug_read_leaf'),('_nv043694rm','descriptor_create_boundary'),('_nv046747rm','diagnostic_leaf')]:hooks[TEXT+defined[function]['st_value']]=name
cases=[]
for image_size in [18176,18177,256,257]:
 for debug_mode in [False,True]:
  observed=[];call('_nv016741rm',[GPU,ACR,1,0]);assert uc.reg_read(UC_X86_REG_RAX)&0xffffffff==7
  expected=[GPU,(image_size+255)&~255,256,1,2,1,0];assert observed==[expected],observed
  cases.append({'declared_image_bytes':image_size,'debug_mode':debug_mode,'original_create_arguments':observed[0][1:],'executed_status_at_allocation_boundary':7})
(R/'reports/gpu-acr-parent-package-oracle.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'cases':cases,'original_parent':'016741','required_preconditions_scripted':['already decoded mode1 image/metadata/signature owner016905','completed WPR gather016753'],'actual_original_signature_patch':'016965+052308+016945','purpose':'observe original complete argument ABI at first realFBMEM allocation call; NOT full bootstrap execution','physical_gpu_access':False},indent=2)+'\n');print(len(cases),'original parent allocation-boundary cases')
