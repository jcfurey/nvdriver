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
def retain(path,data):
 encoded=data.encode()if isinstance(data,str)else data
 if opt.check:
  if path.read_bytes()!=encoded:raise SystemExit('original LSF evidence drift: '+str(path))
 else:path.write_bytes(encoded)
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
 if name=='system_fixture':ret(SYSTEM);return
 if name in ('preloaded_falcon_descriptor','no_associated_owner','already_constructed_clients','zero_shared_size'):ret();return
 if name=='enumeration_done':ret(0x57);return
 if name=='resolve_preloaded_falcon':emu.mem_write(emu.reg_read(UC_X86_REG_R8),struct.pack('<Q',FALCON));ret();return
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


OBJECT=GPU+0x810000;SELECTOR=GPU+0x820000;ENGINE=GPU+0x830000;FALCON=GPU+0x840000;SYSTEM=GPU+0x850000;LSFM=GPU+0x860000;RESULT=GPU+0x870000;CODE=GPU+0x880000;DATA_IMAGE=GPU+0x8a0000;RUNTIME=GPU+0x8c0000
for address,size in [(OBJECT,0x3000),(SELECTOR,0x2000),(ENGINE,0x2000),(FALCON,0x2000),(SYSTEM,0x4000),(LSFM,0x2000),(RESULT,0x2000),(CODE,0x20000),(DATA_IMAGE,0x20000),(RUNTIME,0x2000)]:uc.mem_map(address,size)
uc.mem_write(SELECTOR+0x10,struct.pack('<H',35));uc.mem_write(RUNTIME+0x10,struct.pack('<H',2));hooks[TEXT+defined['_nv000333rm']['st_value']]='system_fixture';hooks[TEXT+defined['_nv046747rm']['st_value']]='diagnostic_leaf';call('_nv005835rm',[LSFM,RUNTIME,SELECTOR]);assert uc.mem_read(LSFM+0x190,1)==b'\0';uc.mem_write(GPU+0x2310,struct.pack('<Q',LSFM));uc.mem_write(ENGINE+0x18,struct.pack('<Q',FALCON));uc.mem_write(FALCON+0x650,struct.pack('<I',1))
ACR=GPU+0x8d0000;uc.mem_map(ACR,0x2000);uc.mem_write(GPU+0x2318,struct.pack('<Q',ACR));hooks[TEXT+defined['_nv028614rm']['st_value']]='preloaded_falcon_descriptor';hooks[TEXT+defined['_nv043197rm']['st_value']]='resolve_preloaded_falcon';call('_nv006000rm',[LSFM,SELECTOR]);entry_records=[];nodes=[]
netlist=(R/'analysis/gr-580/gv100-netlist.bin').read_bytes();out=R/'analysis/lsf-580';out.mkdir(exist_ok=True);records=[]
for engine,setter,initializer,body,code_region,data_region in [('FECS','_nv005875rm','_nv005777rm','_nv027605rm',(464,29251),(29720,4940)),('GPCCS','_nv005879rm','_nv005781rm','_nv029864rm',(34664,14592),(49256,2372))]:
 uc.mem_write(OBJECT,bytes(0x3000));call(setter,[OBJECT,SELECTOR]);call(initializer,[OBJECT,SELECTOR]);uc.mem_write(OBJECT+0x58,struct.pack('<Q',ENGINE));uc.mem_write(RESULT,bytes(0x2000));code=netlist[code_region[0]:sum(code_region)];data_image=netlist[data_region[0]:sum(data_region)];uc.mem_write(CODE,code);uc.mem_write(DATA_IMAGE,data_image)
 if engine=='FECS':
  uc.mem_write(OBJECT+0x1c8,struct.pack('<I',3));uc.mem_write(OBJECT+0x1d0,struct.pack('<Q',CODE));uc.mem_write(OBJECT+0x1d8,struct.pack('<II',(len(code)+3)&~3,len(code)));uc.mem_write(OBJECT+0x1e0,struct.pack('<Q',DATA_IMAGE));uc.mem_write(OBJECT+0x1e8,struct.pack('<II',(len(data_image)+3)&~3,len(data_image)));image_offset=0x208;descriptor_offset=0x200
 else:
  uc.mem_write(OBJECT+0x1f8,struct.pack('<I',3));uc.mem_write(OBJECT+0x1d8,struct.pack('<Q',CODE));uc.mem_write(OBJECT+0x1e0,struct.pack('<II',(len(code)+3)&~3,len(code)));uc.mem_write(OBJECT+0x1e8,struct.pack('<Q',DATA_IMAGE));uc.mem_write(OBJECT+0x1f0,struct.pack('<II',(len(data_image)+3)&~3,len(data_image)));image_offset=0x210;descriptor_offset=0x208
 allocations=0;alloc_fail=99999;alloc_next=GPU+0x10000;visited.clear();call(body,[GPU,OBJECT,RESULT]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert status==0,(engine,status)
 image_pointer=int.from_bytes(uc.mem_read(OBJECT+image_offset,8),'little');descriptor_pointer=int.from_bytes(uc.mem_read(OBJECT+descriptor_offset,8),'little');size=int.from_bytes(uc.mem_read(RESULT+0x28,4),'little');image=bytes(uc.mem_read(image_pointer,size));descriptor=bytes(uc.mem_read(descriptor_pointer,0x28c));sig=int.from_bytes(uc.mem_read(RESULT+0xd8,8),'little');mapped_sig=sig-RO+0x0111d660
 retain(out/(engine.lower()+'-original-image.bin'),image);retain(out/(engine.lower()+'-original-layout.bin'),descriptor)
 records.append({'engine':engine,'body':body,'netlist_slot':3,'lsfm_190':0,'falcon_650':1,'signature_descriptor':hex(mapped_sig),'image_bytes':size,'image_sha256':hashlib.sha256(image).hexdigest(),'image_file':str(out/(engine.lower()+'-original-image.bin')),'layout_file':str(out/(engine.lower()+'-original-layout.bin')),'layout_words':list(struct.unpack('<163I',descriptor)),'original_functions_entered':sorted(visited),'allocations':allocations})
 print(engine,size,hex(mapped_sig),hashlib.sha256(image).hexdigest(),flush=True)
 # Exact043182 header producer after its mandatory prepared-descriptor/resolver
 # boundaries. Those two prerequisite bodies are NOT proven by this oracle.
 raw_sig=(R/('analysis/lsf-580/'+('1148cd8'if engine=='FECS'else'1149e90')+'.decoded')).read_bytes();sig_owner=FALCON+0x1000;uc.mem_write(sig_owner,struct.pack('<Q',0xc800010001)+raw_sig);uc.mem_write(FALCON+0x3d8,bytes(uc.mem_read(RESULT,0x138)));uc.mem_write(FALCON+0x3f0,struct.pack('<Q',sig_owner));uc.mem_write(FALCON+0x608,struct.pack('<I',2 if engine=='FECS'else 3));uc.mem_write(FALCON+0x650,struct.pack('<I',1));uc.mem_write(ACR+0x392,b'\1')
 for owner,flag388,flag37f in [(0,0,0),(1,1,0),(7,0,1)]:
  for lazy in [0,1]:
   uc.mem_write(ACR+0x388,bytes([flag388]));uc.mem_write(ACR+0x37f,bytes([flag37f]));uc.mem_write(FALCON+0x3a2,bytes([lazy]));uc.mem_write(LSFM+0x198,bytes(4));uc.mem_write(LSFM+0x1a0,bytes(8));uc.mem_write(LSFM+0x192,bytes(2));call('_nv043182rm',[GPU,LSFM,FALCON]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert status==0
   node=int.from_bytes(uc.mem_read(LSFM+0x1a0,8),'little');assert node;entry_records.append({'engine':engine,'bootstrap_owner':owner,'lazy':lazy,'wpr':bytes(uc.mem_read(node+0x10,24)).hex(),'lsb':bytes(uc.mem_read(node+0x30,240)).hex(),'count':int.from_bytes(uc.mem_read(LSFM+0x192,2),'little'),'falcon_3a7':uc.mem_read(FALCON+0x3a7,1).hex(),'falcon_3a5':uc.mem_read(FALCON+0x3a5,1).hex(),'falcon_3aa':uc.mem_read(FALCON+0x3aa,1).hex()})

 nodes.append(node)

# Scope: original043236 over actual043182-preconstructed client nodes. Client
# enumeration/addition/shared sizes are explicit fixture providers, not runtime.
hooks[TEXT+defined['_nv030464rm']['st_value']]='enumeration_done'
hooks[TEXT+defined['_nv005245rm']['st_value']]='no_associated_owner'
hooks[TEXT+defined['_nv043182rm']['st_value']]='already_constructed_clients'
hooks[STUB+0x9000]='zero_shared_size'
uc.mem_write(ACR+0x1a8,struct.pack('<Q',STUB+0x9000));uc.mem_write(ENGINE+0x200,struct.pack('<Q',OBJECT+0x1800));uc.mem_write(OBJECT+0x1818,struct.pack('<Q',FALCON));uc.mem_write(FALCON+0x5d8,struct.pack('<Q',ENGINE+0x1000));uc.mem_write(GPU+0x2120,struct.pack('<Q',ENGINE));uc.mem_write(GPU+0x2308,bytes(8));placement_records=[]
for order in [nodes,nodes[::-1]]:
 for acr392 in [0,1]:
  for flag387 in [0,1]:
   for i,node in enumerate(order):uc.mem_write(node,struct.pack('<Q',order[i+1] if i+1<len(order)else 0))
   uc.mem_write(LSFM+0x1a0,struct.pack('<Q',order[0]));uc.mem_write(LSFM+0x192,struct.pack('<H',len(order)));uc.mem_write(LSFM+0x1b0,bytes(2));uc.mem_write(LSFM+0x1b8,bytes(8));uc.mem_write(ACR+0x392,bytes([acr392]));uc.mem_write(ACR+0x387,bytes([flag387]));uc.mem_write(ACR+0x3a8,bytes(8));call('_nv043236rm',[GPU,LSFM]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert status==0,status
   request=int.from_bytes(uc.mem_read(ACR+0x3a8,8),'little');placement_records.append({'order':['FECS'if n==nodes[0]else'GPCCS'for n in order],'acr392':acr392,'acr387':flag387,'total_bytes':int.from_bytes(uc.mem_read(LSFM+0x194,4),'little'),'nodes':[{'wpr':bytes(uc.mem_read(n+0x10,24)).hex(),'lsb':bytes(uc.mem_read(n+0x30,240)).hex()}for n in order],'request':bytes(uc.mem_read(request+8,48)).hex()})
retain(R/'reports/gpu-lsf-placement-oracle.json',json.dumps({'actual_body':'043236 plus016949','scripted_prerequisites':['preconstructed043182 nodes','no additional enumeration or association','zero actual shared counts supplied by fixture','resolved Falcon lookup','CPU allocation/context/diagnostics'],'placement_records':placement_records,'physical_gpu_access':False},indent=2)+'\n');print(len(placement_records),'original placement and ACR request cases')
