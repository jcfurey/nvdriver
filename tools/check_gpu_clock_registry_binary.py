#!/usr/bin/env python3
"""Original complete020153 instructions; inspect actual native constructor calls.
Private Unicorn memory only. External queries/diagnostics/MMIO are recorders.
"""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--dump-private-images');options=p.parse_args()
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;RO=0x18000000;DATA=0x24000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
meta=json.loads((R/'reports/gpu-clock-object-metadata.json').read_text())
names=['_nv020155rm','_nv029329rm','_nv020198rm','_nv021074rm','_nv021109rm','_nv021101rm','_nv020153rm','_nv020711rm','_nv020712rm','_nv020418rm','_nv045098rm']+['_nv'+name+'rm' for name in meta['deactivation_method_offsets']]
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=bytearray(e.get_section_by_name('.rodata').data());functions={n:(defined[n]['st_value'],defined[n]['st_size']) for n in names};maps={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO,e.get_section_index('.data'):0x21000000,e.get_section_index('.bss'):0x22000000};undefined={};hooks={}
 for name in ['_nv044886rm','_nv053907rm','_nv020158rm','_nv047869rm','_nv047868rm','_nv046745rm','_nv049786rm']:
  hooks[TEXT+defined[name]['st_value']]=name
 for section,buffer,base in [('.rela.text',text,TEXT),('.rela.rodata',rodata,RO)]:
  for rel in e.get_section_by_name(section).iter_relocations():
   off=rel['r_offset']
   if section=='.rela.text' and not any(start<=off<start+size for start,size in functions.values()):continue
   symbol=symbols[rel['r_info_sym']];kind=rel['r_info_type'];target=maps.get(symbol['st_shndx'])
   if target is not None:target+=symbol['st_value']
   elif symbol['st_shndx']=='SHN_UNDEF':
    target=undefined.setdefault(symbol.name,STUB+0x100+len(undefined)*16);hooks[target]=symbol.name
   else:target=STUB+0x8000
   value=target+rel['r_addend']-(base+off) if kind in (2,4) else target+rel['r_addend']
   if kind==1:struct.pack_into('<Q',buffer,off,value)
   elif kind in(2,4,10,11):struct.pack_into('<I',buffer,off,value&0xffffffff)
   else:raise AssertionError((section,kind))
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,len(text)),(RO,len(rodata)),(0x21000000,0x1a0000),(0x22000000,0x1a0000),(DATA,0x100000),(STACK,0x10000),(STUB,0x10000),(STOP,4096)]:uc.mem_map(base,(size+4095)&~4095)
uc.mem_write(TEXT,bytes(text));uc.mem_write(RO,bytes(rodata))
GPU=DATA;CLOCK=DATA+0x10000;MEMORY=DATA+0x20000;DISPLAY=DATA+0x30000;POOL=DATA+0x40000;TABLE=DATA+0x80000
hooks[STUB+0x10]='engine_mask';helper_calls=[];reads=[];diagnostics=[];active_level=0;query_failure=False;seed=0
hooks[TEXT+defined['_nv020153rm']['st_value']]='level_ctor'
executed_callbacks=set()
for callback in meta['deactivation_method_offsets']:hooks[TEXT+defined['_nv'+callback+'rm']['st_value']]='callback_body:'+callback
for name in ['_nv020711rm','_nv020712rm']:hooks[TEXT+defined[name]['st_value']]=name

def put(address,value):uc.mem_write(address,struct.pack('<Q',value))
def ret(value=0):
 sp=uc.reg_read(UC_X86_REG_RSP);target=struct.unpack('<Q',uc.mem_read(sp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,target)
def on_code(emu,address,size,user):
 global active_level
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if name is None:return
 if name.startswith('callback_body:'):executed_callbacks.add(name.split(':')[1]);return
 if name.startswith('__x86_indirect_thunk_'):
  register=globals()['UC_X86_REG_'+name.split('_')[-1].upper()];emu.reg_write(UC_X86_REG_RIP,emu.reg_read(register));return
 if name=='level_ctor':active_level=(emu.reg_read(UC_X86_REG_RDX)-POOL-0x910)//0x5370;return
 if name=='_nv049786rm':
  string=bytes(emu.mem_read(emu.reg_read(UC_X86_REG_RSI),13));assert string==b'RmClk2Enable\x00',string
  if not registry_failure:emu.mem_write(emu.reg_read(UC_X86_REG_RDX),struct.pack('<I',mask))
  ret(0x51 if registry_failure else 0);return
 if name in ('_nv020711rm','_nv020712rm'):
  target=emu.reg_read(UC_X86_REG_RDI);offset=target-(POOL+0x910+active_level*0x5370)
  helper_calls.append((name,offset));return # Execute complete original helper body.
 if name=='engine_mask':put(emu.reg_read(UC_X86_REG_RDX),1<<(seed%64));ret();return
 if name=='_nv044886rm':
  if not query_failure:emu.mem_write(emu.reg_read(UC_X86_REG_RDX),struct.pack('<I',0x3f))
  ret(0x51 if query_failure else 0);return
 if name=='_nv053907rm':
  offset=emu.reg_read(UC_X86_REG_RCX);assert offset==0x101000;reads.append(offset);ret(seed*0x9e3779b9&0xffffffff);return
 if name in ('_nv020158rm','_nv047869rm','_nv047868rm','_nv046745rm','_nv049786rm'):
  diagnostics.append((name,emu.reg_read(UC_X86_REG_RDI)));ret();return
 raise AssertionError('unexpectedcall '+name)
uc.hook_add(UC_HOOK_CODE,on_code)

rows=[]
for word in [13,14,15,16]:
 for mask in [0,0xffffffff,0x55aa55aa]:
  for display_mode in [0,1,2]:
   for protected in [0,0x82]:
    case=len(rows);seed=case*17;pattern=0xa5 if case&1 else 0;registry_failure=case%3==0;query_failure=case%4==0;helper_calls=[];reads=[];diagnostics=[]
    uc.mem_write(DATA,bytes(0x100000));uc.mem_write(POOL,bytes([pattern])*0x2a491)
    # Actual fixture preallocation has observednull unused slots. Other bytes,
    # including initialdepth, retainpattern and mustfollow originalparentorder.
    for level in range(8):uc.mem_write(POOL+0x5b58+level*0x5370,bytes(37*8))
    put(GPU+0x1ec0,MEMORY);put(GPU+0x1f70,DISPLAY if display_mode else 0);uc.mem_write(DISPLAY+0x190a,bytes([display_mode==2]));put(CLOCK+0x1300,64000);put(MEMORY+0x8c0,STUB+0x10);uc.mem_write(MEMORY+0x4384,struct.pack('<I',word))
    for index in range(18):put(CLOCK+0x810+index*8,TABLE)
    put(CLOCK+0x140,TEXT+defined['_nv020153rm']['st_value']);put(CLOCK+0x218,TEXT+defined['_nv021074rm']['st_value']);put(CLOCK+0x1498,protected);put(CLOCK+0x14a0,0x12345678);put(CLOCK+0x8a0,0)
    put(CLOCK+0x800,TABLE+0x10000);uc.mem_write(TABLE+0x10000,struct.pack('<IIQQ',0x200,0,POOL,0))
    hashes=[]
    for invocation in range(2):
     for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
     uc.mem_write(STACK,bytes(0x10000));uc.reg_write(UC_X86_REG_RDI,GPU);uc.reg_write(UC_X86_REG_RSI,CLOCK);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);put(STACK+0xfff8,STOP)
     uc.emu_start(TEXT+functions['_nv020155rm'][0],STOP,count=1000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
     assert struct.unpack('<Q',uc.mem_read(CLOCK+0x8a0,8))[0]==POOL
     image=bytearray(uc.mem_read(POOL,0x2a491))
     for offset in range(0,len(image)-7,8):
      value=struct.unpack_from('<Q',image,offset)[0]
      if TEXT<=value<TEXT+len(text):value=value-TEXT+0x0616f810
      elif RO<=value<RO+len(rodata):value=value-RO+0x0111d660
      struct.pack_into('<Q',image,offset,value)
     fnv=14695981039346656037
     for byte in image:fnv=((fnv^byte)*1099511628211)&0xffffffffffffffff
     hashes.append(fnv)
     if options.dump_private_images:
      directory=Path(options.dump_private_images);directory.mkdir(parents=True,exist_ok=True);(directory/f'{case}-{invocation}.bin').write_bytes(image)
    assert reads==[0x101000] and len(helper_calls)==48
    rows.append({'word':word,'mask':mask,'display':display_mode,'protected':protected,'seed':seed,'pattern':pattern,'registry_failure':registry_failure,'query_failure':query_failure,'hashes':hashes})
    if len(rows)%12==0:print('original fullparent cases',len(rows),flush=True)
code='// Original020155 +actual8level020153 +actualpool/object resetinstructions.\n#[rustfmt::skip]\nconst REGISTRY_VECTORS:&[RegistryVector]=&[\n'
for row in rows:
 code+='RegistryVector{'+','.join(key+':'+str(value).lower() for key,value in row.items() if key!='hashes')+',hashes:['+','.join(map(str,row['hashes']))+']},\n'
code+='];\n'
dest=R/'src/nvidia/src/gpu/clock_registry_original_vectors.rs'
if options.check:assert dest.read_text()==code,'Fulloriginalparentimage vectors changed'
else:dest.write_text(code)
report={'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'parent_executions':len(rows)*2,'fresh8level_factories':len(rows),'factory_level_executions':len(rows)*8,'cases':rows,'executed_deactivation_bodies':sorted(executed_callbacks),'unexercised_deactivation_bodies':sorted(set(meta['deactivation_method_offsets'])-executed_callbacks),'scope':'Actualoriginal020155/153/711/712/418/45098/29329/20198/21074/21109/21101 18deactivationbodies admitted; actuallyexecuted bodies listed separately. Registry/FUSEmask/MMIO/logscripted. Noopaquelevel/resetfixtures, nohostkernel/physicalGPUexecution.'}
(R/'reports/gpu-clock-registry-binary.json').write_text(json.dumps(report,indent=2)+'\n');print(len(rows)*2,'originalfullparent executions')
