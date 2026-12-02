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
 if name=='read_register':
  offset=emu.reg_read(UC_X86_REG_RCX)&0xffffffff;value={4:0xabcde098,0x108:256}.get(offset,0);events.append([5,offset,value]);ret(value);return
 if name=='write_register':events.append([4,emu.reg_read(UC_X86_REG_RCX)&0xffffffff,emu.reg_read(UC_X86_REG_R8)&0xffffffff]);ret();return
 if name=='clock_gate':events.append([1]);ret();return
 if name=='reset_hold':events.append([2,emu.reg_read(UC_X86_REG_RDX)&255]);ret();return
 if name=='delay':events.append([3,emu.reg_read(UC_X86_REG_RDI)]);ret();return
 if name=='create_vm':
  events.append([6]);
  if outcome!='vm_error':emu.mem_write(FALCON+0x648,struct.pack('<Q',VM))
  ret(7 if outcome=='vm_error'else 0);return
 if name=='map_image':
  events.append([7]);
  if outcome!='map_error':emu.mem_write(emu.reg_read(UC_X86_REG_R8),struct.pack('<Q',VA))
  ret(8 if outcome=='map_error'else 0);return
 if name=='bind_instance':events.append([8,emu.reg_read(UC_X86_REG_RDX)&0xffffffff]);ret();return
 if name=='dmem_copy':
  address=emu.reg_read(UC_X86_REG_RCX);copied_descriptors.append(bytes(emu.mem_read(address,0x54)).hex());events.append([9,dmem_status]);ret(dmem_status);return
 if name=='start':events.append([10]);ret();return
 if name=='wait_finish':
  status=0x65 if outcome=='timeout'else 0;events.append([11,status]);
  if status==0:
   for off in [0x628,0x638,0x3b1]:emu.mem_write(FALCON+off,bytes(1))
   uc.mem_write(FALCON+0x648,bytes(8))
  ret(status);return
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


FALCON=GPU+0x810000;SELECTOR=GPU+0x820000;CLOCK=GPU+0x830000;BOOTMETA=GPU+0x840000;BOOTCODE=GPU+0x850000;DESCRIPTOR=GPU+0x860000;IMAGE=GPU+0x870000;SEC2=GPU+0x880000;VM=GPU+0x890000;VA=0x12340000
for address in [FALCON,SELECTOR,CLOCK,BOOTMETA,BOOTCODE,DESCRIPTOR,IMAGE,SEC2,VM]:uc.mem_map(address,0x2000)
uc.mem_write(SELECTOR+0x10,struct.pack('<H',35));uc.mem_write(SELECTOR+0x30,struct.pack('<H',2));call('_nv005876rm',[FALCON,SELECTOR]);uc.mem_write(CLOCK+0x198,struct.pack('<Q',STUB+0x9000));hooks[STUB+0x9000]='clock_gate'
uc.mem_write(GPU+0x2308,struct.pack('<Q',SEC2));uc.mem_write(SEC2+0xf78,struct.pack('<QQ',BOOTMETA,BOOTCODE));uc.mem_write(BOOTMETA,(R/'analysis/sec2-580/11401d8-12.decoded').read_bytes());uc.mem_write(BOOTCODE,(R/'analysis/sec2-580/11401d8-23.decoded').read_bytes())
for fn,name in [('_nv053907rm','read_register'),('_nv053912rm','write_register'),('_nv028467rm','reset_hold'),('_nv049598rm','delay'),('_nv028420rm','create_vm'),('_nv028379rm','map_image'),('_nv028759rm','bind_instance'),('_nv028457rm','dmem_copy'),('_nv028764rm','start'),('_nv028781rm','wait_finish'),('_nv046747rm','diagnostic_leaf')]:hooks[TEXT+defined[fn]['st_value']]=name
cases=[]
for privileged in [False,True]:
 for flag_a in [False,True]:
  for flag_b in [False,True]:
   for dmem_status in [0,0x1f]:
    for outcome in ['success','timeout','vm_error','map_error']:
     for off,value in [(0x3a5,privileged),(0x3a7,flag_a),(0x3aa,flag_b),(0x581,1),(0x582,0),(0x628,0),(0x638,0),(0x3b1,0)]:uc.mem_write(FALCON+off,bytes([value]))
     uc.mem_write(FALCON+0x648,bytes(8));uc.mem_write(GPU+0x1ea0,struct.pack('<Q',CLOCK));descriptor=bytearray(0x54);struct.pack_into('<I',descriptor,0x20,1);struct.pack_into('<I',descriptor,0x40,0x2f00);uc.mem_write(DESCRIPTOR,bytes(descriptor));events=[];copied_descriptors=[];call('_nv028470rm',[GPU,FALCON,DESCRIPTOR,1,2,1,1,1,IMAGE,0]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
     assert status=={'success':0,'timeout':0x65,'vm_error':7,'map_error':8}[outcome],(status,outcome)
     fields={hex(off):int.from_bytes(uc.mem_read(FALCON+off,1),'little')for off in [0x3a5,0x3a7,0x3aa,0x628,0x638,0x3b1]}
     cases.append({'privileged':privileged,'flag_a':flag_a,'flag_b':flag_b,'dmem_status':dmem_status,'outcome':outcome,'status':status,'events':events,'descriptor':bytes(uc.mem_read(DESCRIPTOR,0x54)).hex(),'copied_descriptors':copied_descriptors,'fields':fields,'vm_retained':int.from_bytes(uc.mem_read(FALCON+0x648,8),'little')!=0})
(R/'reports/gpu-falcon-boot-parent-oracle.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'original_parent':'028470','original_instruction_helpers':['028502 cached bootloader access','028746 interrupt-mask helper','028672/674 register wrappers','028523/028579 fullIMEMtransfer'], 'required_scripted_providers':['clock+198','reset028467','delay049598','VM028420','imageMap028379','bindInstance028759','DMEM028457','start028764','wait+teardown028781','physicalMMIO leafservices'], 'cases':cases,'physical_gpu_access':False,'authenticated_hardware_boot_proven':False},indent=2)+'\n');print(len(cases),'actual028470 parent cases')
