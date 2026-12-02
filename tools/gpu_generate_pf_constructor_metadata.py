#!/usr/bin/env python3
"""Recover ordered selected GPU metadata stores by executing original setters.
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
uc.mem_map(GPU+0x10000,0x20000)
allocations=0;alloc_fail=99;alloc_next=GPU+0x10000
hooks[TEXT+defined['_nv052687rm']['st_value']]='allocate_leaf'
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
 if name=='diagnostic_leaf':ret();return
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
 uc.emu_start(TEXT+defined[name]['st_value'],STOP,count=1000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
# Seventh stack argument needs room after return, so move stack start below top.
# call uses a mapped extra page for this ABI slot.
uc.mem_map(STACK+0x10000,4096)
outputs=[]
for pattern in [0,0xa5]:
 uc.mem_write(GPU,bytes([pattern])*0x6e70);stores=[]
 call('_nv005722rm',[GPU,0x14,0,0,0,3,0]);binding_len=len(stores)
 call('_nv005825rm',[GPU]);outputs.append(stores.copy())
assert outputs[0]==outputs[1], 'Metadata unexpectedly depends on prior image bytes'
rows=[]
for off,size,value in outputs[0]:
 if GPU<=value<GPU+0x6e70:kind='Gpu';value-=GPU
 elif TEXT<=value<TEXT+sizes['.text']:kind='Constant';value=value-TEXT+0x0616f810
 elif RO<=value<RO+sizes['.rodata']:kind='Constant';value=value-RO+0x0111d660
 elif DATA<=value<DATA+sizes['.data']:kind='Constant';value=value-DATA+0x00f7e890
 elif BSS<=value<BSS+0x19d688:raise AssertionError('unexpected BSS metadata')
 else:kind='Constant'
 rows.append((off,size*8,kind,value))
code='// Actual original005722 +005825 instruction-store trace; chipHAL23/runtime3.\n#[rustfmt::skip]\nconst GV100_PF_METADATA:&[Store]=&[\n'+''.join(f'Store{{offset:{off},width:{width},value:Value::{kind}({value})}},\n' for off,width,kind,value in rows)+'];\n'
dest=R/'src/nvidia/src/gpu/pf_constructor_metadata.rs'
if opt.check:assert dest.read_text()==code,'Original constructor metadata changed'
else:dest.write_text(code)
(R/'reports/gpu-pf-constructor-metadata.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'ordered_stores':len(rows),'binding_stores':binding_len,'field_initializer_stores':len(rows)-binding_len,'chip_hal':0x23,'runtime':3,'rm_hal':2,'architecture':0x14,'implementation':0,'soc':0,'firmware':0,'initial_patterns':[0,0xa5],'executed_functions':sorted(visited),'physical_gpu_access':False},indent=2)+'\n')
print(len(rows),'actual ordered metadata stores',len(visited),'original functions executed')

# Full original003368 executes metadata field initialization and030237/030235;
# 005722 bindings execute first exactly as in original006647. OS leaves only.
rows=[]
for case in range(64):
 pattern=0xa5 if case&1 else 0;alloc_fail=[0,1,99,99][case%4];alloc_next=GPU+0x10000;allocations=0
 uc.mem_write(GPU,bytes(0x10000));uc.mem_write(GPU+0x10000,bytes([pattern])*0x10000);uuid=bytes((case+i)&255 for i in range(16));uc.mem_write(GPU+0x20000,uuid)
 call('_nv005722rm',[GPU,0x14,0,0,0,3,0])
 call('_nv003368rm',[GPU,case,case*17,GPU+0x20000 if case&2 else 0,GPU+0x30000])
 result=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
 image=bytearray(uc.mem_read(GPU,0x6e70))
 for off in range(0,len(image)-7,8):
  value=struct.unpack_from('<Q',image,off)[0]
  if TEXT<=value<TEXT+sizes['.text']:value=value-TEXT+0x0616f810
  elif RO<=value<RO+sizes['.rodata']:value=value-RO+0x0111d660
  elif DATA<=value<DATA+sizes['.data']:value=value-DATA+0x00f7e890
  elif BSS<=value<BSS+0x19d688:value=value-BSS+0x05fd2180
  struct.pack_into('<Q',image,off,value)
 image+=bytes(uc.mem_read(GPU+0x10000,0xcc))
 (R/'target/pf-software').mkdir(parents=True,exist_ok=True)
 (R/'target/pf-software'/f'original-{case}.bin').write_bytes(image)
 fnv=14695981039346656037
 for byte in image:fnv=((fnv^byte)*1099511628211)&0xffffffffffffffff
 rows.append((case,fnv,result,allocations))
code='// Actual original005722 +003368/005825/030237/030235 full CPU constructors.\n#[rustfmt::skip]\nconst ORIGINAL_CONSTRUCTOR_VECTORS:&[(u32,u64,u32,u32)]=&[\n'+''.join(f'({case},{hash},{status},{allocations}),\n' for case,hash,status,allocations in rows)+'];\n'
dest=R/'src/nvidia/src/gpu/pf_constructor_original_vectors.rs'
if opt.check:assert dest.read_text()==code,'Original full constructor vectors changed'
else:dest.write_text(code)
(R/'reports/gpu-pf-constructor-binary.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'full_original_constructor_cases':len(rows),'executed_functions':sorted(visited-{'_nv052687rm','_nv047869rm','_nv046745rm'}),'entered_but_scripted_leaves':['_nv052687rm','_nv047869rm','_nv046745rm'],'scripted_external_leaves':['OS allocate','memset','memcpy','diagnostics'],'physical_gpu_access':False,'cases':rows},indent=2)+'\n')
print(len(rows),'full actual original CPU constructor cases')
# Actual complete root-form GpuArch allocation/constructor. Rust registry owns
# parent/cache links; no original C++ parent object is fabricated for this call.
ARCH=GPU+0x30000;OUTPUT=GPU+0x40000
uc.mem_map(ARCH,0x2000);uc.mem_map(OUTPUT,0x1000)
architecture_images=[]
for pattern in [0,0xa5]:
 uc.mem_write(ARCH,bytes([pattern])*0x98);uc.mem_write(OUTPUT,bytes(8));alloc_next=ARCH;alloc_fail=99;allocations=0
 call('_nv006506rm',[OUTPUT,0,0,0x14,0,0,0,0x14,0,0,0]);assert uc.reg_read(UC_X86_REG_RAX)==0
 assert int.from_bytes(uc.mem_read(OUTPUT,8),'little')==ARCH and allocations==1
 image=bytearray(uc.mem_read(ARCH,0x98))
 for off in range(0,len(image)-7,8):
  value=struct.unpack_from('<Q',image,off)[0]
  if TEXT<=value<TEXT+sizes['.text']:value=value-TEXT+0x0616f810
  elif RO<=value<RO+sizes['.rodata']:value=value-RO+0x0111d660
  elif DATA<=value<DATA+sizes['.data']:value=value-DATA+0x00f7e890
  elif BSS<=value<BSS+0x19d688:value=value-BSS+0x05fd2180
  struct.pack_into('<Q',image,off,value)
 architecture_images.append(bytes(image))
assert architecture_images[0]==architecture_images[1]
code='// Actual full006506/005671/005882/003322/031300 root GpuArch construction.\nconst ORIGINAL_ARCHITECTURE:[u8;0x98]=['+','.join(map(str,architecture_images[0]))+'];\n'
dest=R/'src/nvidia/src/gpu/gpu_arch_original.rs'
if opt.check:assert dest.read_text()==code,'Original architecture constructor changed'
else:dest.write_text(code)
(R/'reports/gpu-architecture-binary.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'actual_root_architecture_constructions':2,'logical_base':ARCH,'initial_patterns':[0,0xa5],'canonical_image_sha256':hashlib.sha256(architecture_images[0]).hexdigest(),'selected_factors':[0x14,0,0,0],'physical_gpu_access':False},indent=2)+'\n')
print('2 full actual GpuArch constructions')
# Real selected OBJHAL root construction, fixed immutable setup publication,
# actual205-entry initializer and full030179/034616/034617 software binding.
SYS=GPU+0x50000;MGR=GPU+0x60000;HAL=GPU+0x70000;IFACES=GPU+0x80000
for address in [SYS,MGR,HAL,IFACES]:uc.mem_map(address,4096)
uc.mem_write(OUTPUT,bytes(8));alloc_next=HAL;alloc_fail=99;allocations=0
call('_nv006656rm',[OUTPUT,0,0]);assert uc.reg_read(UC_X86_REG_RAX)==0 and allocations==1
uc.mem_write(HAL+0x48,struct.pack('<Q',RO+0x0113b3f0-0x0111d660))
def normalized_image(address,size):
 image=bytearray(uc.mem_read(address,size))
 for off in range(0,len(image)-7,8):
  value=struct.unpack_from('<Q',image,off)[0]
  if TEXT<=value<TEXT+sizes['.text']:value=value-TEXT+0x0616f810
  elif RO<=value<RO+sizes['.rodata']:value=value-RO+0x0111d660
  elif DATA<=value<DATA+sizes['.data']:value=value-DATA+0x00f7e890
  elif BSS<=value<BSS+0x19d688:value=value-BSS+0x05fd2180
  struct.pack_into('<Q',image,off,value)
 return bytes(image)
hal_image=normalized_image(HAL,0x50)
call('_nv054818rm',[IFACES]);iface_image=normalized_image(IFACES,205*8)
uc.mem_write(BSS+defined['_nv029075rm']['st_value'],struct.pack('<Q',SYS));uc.mem_write(SYS+0x258,struct.pack('<Q',MGR));uc.mem_write(MGR,bytes(4096));uc.mem_write(MGR+0x48+35*8,struct.pack('<Q',HAL))
boot_rows=[]
for boot42 in [0,0x14000000,0x14100000,0x16000000,0xffffffff]:
 for boot0 in [0,0x140000a1,0x23a0,0x2300]:
  for soc in [0,0x23a0]:
   for pattern in [0,0xa5]:
    uc.mem_write(GPU,bytes([pattern])*0x6e70);call('_nv030179rm',[GPU,boot0,boot42,soc]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
    boot_rows.append((boot0,boot42,soc,pattern,status,int.from_bytes(uc.mem_read(GPU+0x9e8,4),'little'),int.from_bytes(uc.mem_read(GPU+0x1e68,8),'little')))
code='// Original root006656 +053989 setup assignment,054818 and030179/034616/034617.\nconst ORIGINAL_HAL:[u8;0x50]=['+','.join(map(str,hal_image))+'];\n#[rustfmt::skip]\nconst ORIGINAL_INTERFACES:[u64;205]=['+','.join(str(v[0])for v in struct.iter_unpack('<Q',iface_image))+'];\n#[rustfmt::skip]\nconst ORIGINAL_BOOT_ROWS:&[(u32,u32,u32,u8,u32,u32,u64)]=&[\n'+''.join('('+','.join(map(str,row))+'),\n'for row in boot_rows)+'];\n'
dest=R/'src/nvidia/src/gpu/legacy_hal_original.rs'
if opt.check:assert dest.read_text()==code,'Legacy HAL original vectors changed'
else:dest.write_text(code)
(R/'reports/gpu-legacy-hal-binary.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'actual_root_006656_constructions':1,'setup_publication':'original053989 direct assignment reproduced; its parent manager not emulated','actual_054818_entries':205,'actual_030179_bindings':len(boot_rows),'physical_gpu_access':False,'cases':boot_rows},indent=2)+'\n')
print(len(boot_rows),'actual BOOT/HAL bindings;205 actual interface copies')
# Complete original053897 normal-PCI register-access construction, including
# 030477 mapping cache and006535/003332/037840 owned CPU aperture construction.
APERTURE=GPU+0x90000;uc.mem_map(APERTURE,4096);prefix_rows=[];aperture_image=None
for length in [0x1000,0x200000,0xffffffff]:
 for failed in [False,True]:
  uc.mem_write(GPU,bytes(0x6e70));uc.mem_write(APERTURE,bytes([0xa5])*0x88);uc.mem_write(GPU+0xe30,struct.pack('<Q',0xf0000000));uc.mem_write(GPU+0xe40,struct.pack('<I',length));alloc_next=APERTURE;alloc_fail=0 if failed else 99;allocations=0
  call('_nv053897rm',[GPU+0x4120,GPU]);status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  prefix_rows.append((length,failed,status,int.from_bytes(uc.mem_read(GPU+0x4120,8),'little'),int.from_bytes(uc.mem_read(GPU+0x1d98,8),'little'),int.from_bytes(uc.mem_read(GPU+0x1d30,8),'little')))
  if length==0x200000 and not failed:aperture_image=normalized_image(APERTURE,0x88)
code='// Actual053897/030477/006535/003332/037840, allocation leaf scripted.\nconst ORIGINAL_APERTURE:[u8;0x88]=['+','.join(map(str,aperture_image))+'];\n'
dest=R/'src/nvidia/src/gpu/register_aperture_original.rs'
if opt.check:assert dest.read_text()==code,'Original aperture prefix changed'
else:dest.write_text(code)
code='// Original053897 complete normal-PCI allocation prefixes.\n#[rustfmt::skip]\nconst ORIGINAL_APERTURE_PREFIX:&[(u32,bool,u32,u64,u64,u64)]=&[\n'+''.join('('+','.join(str(v).lower()for v in row)+'),\n'for row in prefix_rows)+'];\n'
dest=R/'tests/pf-software/aperture_vectors.rs'
if opt.check:assert dest.read_text()==code,'Original aperture host vectors changed'
else:dest.write_text(code)
(R/'reports/gpu-register-aperture-binary.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'actual_053897_prefix_cases':len(prefix_rows),'actual_functions':['053897','030477','006535','005671','003332','037840','005757','005738','003389','003413','052705'],'scripted_leaves':['CPUallocation','memset','diagnostics'],'physical_gpu_access':False,'cases':prefix_rows},indent=2)+'\n')
print(len(prefix_rows),'complete original normalPCI register-access prefixes')
# Verify the actual GV100 PMU/Falcon setter before admitting a reset body.
# Its selected+78 is052252 (whole-register write +ten readbacks), not052251.
call('_nv006032rm',[IFACES,ARCH+0x38]);selected_reset=int.from_bytes(uc.mem_read(IFACES+0x78,8),'little');assert selected_reset==TEXT+defined['_nv052252rm']['st_value']
mmio=[];read_pattern=0
hooks[TEXT+defined['_nv053912rm']['st_value']]='reset_mmio_write';hooks[TEXT+defined['_nv053907rm']['st_value']]='reset_mmio_read'
# Extend the code hook with exact register leaf recorders, preserving the
# original memory-management/diagnostic hooks already exercised above.
def reset_code(emu,address,size,user):
 name=hooks.get(address)
 if name=='reset_mmio_write':
  offset=emu.reg_read(UC_X86_REG_RCX);value=emu.reg_read(UC_X86_REG_R8)&0xffffffff;assert offset==0x10a3c0;mmio.append((1,offset,value));ret();return
 if name=='reset_mmio_read':
  offset=emu.reg_read(UC_X86_REG_RCX);assert offset==0x10a3c0;mmio.append((2,offset,read_pattern));ret(read_pattern);return
 original_code(emu,address,size,user)
# Original code hook must not also observe the intercepted MMIO service entries.
# Remove its handle and replace it with the extended dispatcher.
uc.hook_del(code_hook)
uc.hook_add(UC_HOOK_CODE,reset_code)
reset_rows=[]
for argument in [0,1,2,255]:
 for read_pattern in [0,0xffffffff,0x12345678,0x80000001]:
  mmio=[];call('_nv052252rm',[GPU,0,argument]);assert uc.reg_read(UC_X86_REG_RAX)==0
  assert mmio==[(1,0x10a3c0,int(argument!=0))]+[(2,0x10a3c0,read_pattern)]*10
  h=14695981039346656037
  for event in mmio:
   for byte in struct.pack('<III',*event):h=((h^byte)*1099511628211)&0xffffffffffffffff
  reset_rows.append((argument,read_pattern,h))
code_text='// Original006032 chipHAL23 selection and052252 instructions.\n#[rustfmt::skip]\nconst RESET_VECTORS:&[(u8,u32,u64)]=&[\n'+''.join('('+','.join(map(str,row))+'),\n'for row in reset_rows)+'];\n'
dest=R/'src/nvidia/src/gpu/pmu_reset_original.rs'
if opt.check:assert dest.read_text()==code_text,'Original selected PMU reset vectors changed'
else:dest.write_text(code_text)
(R/'reports/gpu-pmu-reset-binary.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'actual_selected_setter':'006032','chip_hal':35,'method_offset':0x78,'selected_body':'052252','actual_reset_executions':len(reset_rows),'scripted_leaves':['checked register read','checked register write'],'register':0x10a3c0,'physical_gpu_access':False,'cases':reset_rows},indent=2)+'\n')
print(len(reset_rows),'actual selected PMU reset transcripts')
