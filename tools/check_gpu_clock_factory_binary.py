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
names=['_nv020153rm','_nv020711rm','_nv020712rm','_nv020418rm','_nv045098rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=bytearray(e.get_section_by_name('.rodata').data());functions={n:(defined[n]['st_value'],defined[n]['st_size']) for n in names};maps={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO,e.get_section_index('.data'):0x21000000,e.get_section_index('.bss'):0x22000000};undefined={};hooks={}
 for name in ['_nv044886rm','_nv053907rm','_nv020158rm','_nv047869rm','_nv046745rm']:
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
for name in ['_nv020711rm','_nv020712rm']:hooks[TEXT+defined[name]['st_value']]=name

def put(address,value):uc.mem_write(address,struct.pack('<Q',value))
def ret(value=0):
 sp=uc.reg_read(UC_X86_REG_RSP);target=struct.unpack('<Q',uc.mem_read(sp,8))[0];uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,target)
def on_code(emu,address,size,user):
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if name is None:return
 if name=='__x86_indirect_thunk_rax':emu.reg_write(UC_X86_REG_RIP,emu.reg_read(UC_X86_REG_RAX));return
 if name in ('_nv020711rm','_nv020712rm'):
  target=emu.reg_read(UC_X86_REG_RDI);offset=target-(POOL+0x910+active_level*0x5370)
  helper_calls.append((name,offset));return # Execute complete original helper body.
 if name=='engine_mask':put(emu.reg_read(UC_X86_REG_RDX),1<<(seed%64));ret();return
 if name=='_nv044886rm':
  if not query_failure:emu.mem_write(emu.reg_read(UC_X86_REG_RDX),struct.pack('<I',0x3f))
  ret(0x51 if query_failure else 0);return
 if name=='_nv053907rm':
  offset=emu.reg_read(UC_X86_REG_RCX);assert offset==0x101000;reads.append(offset);ret(seed*0x9e3779b9&0xffffffff);return
 if name in ('_nv020158rm','_nv047869rm','_nv046745rm'):
  diagnostics.append((name,emu.reg_read(UC_X86_REG_RDI)));ret();return
 raise AssertionError('unexpectedcall '+name)
uc.hook_add(UC_HOOK_CODE,on_code)
rows=[]
for memory_word,present,failure,pattern in [(word,present,failure,pattern) for word in [13,14,15,16] for present in [False,True] for failure in [False,True] for pattern in [0,0xa5]]:
 seed=len(rows)*17;query_failure=failure;helper_calls=[];reads=[];diagnostics=[]; image_hashes=[]; image_fnv=[]
 uc.mem_write(DATA,bytes(0x100000));uc.mem_write(POOL,bytes([pattern])*0x2a490);put(GPU+0x1ec0,MEMORY);put(GPU+0x1f70,DISPLAY if present else 0);put(CLOCK+0x1300,1);put(MEMORY+0x8c0,STUB+0x10);uc.mem_write(MEMORY+0x4384,struct.pack('<I',memory_word))
 for index in range(32):put(CLOCK+0x810+index*8,TABLE)
 for active_level in range(8):
  for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:uc.reg_write(reg,0)
  uc.mem_write(STACK,bytes(0x10000));base=POOL+0x910+active_level*0x5370
  uc.reg_write(UC_X86_REG_RDI,GPU);uc.reg_write(UC_X86_REG_RSI,CLOCK);uc.reg_write(UC_X86_REG_RDX,base);uc.reg_write(UC_X86_REG_RCX,base-0x5370 if active_level else 0);uc.reg_write(UC_X86_REG_R8,POOL)
  uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);put(STACK+0xfff8,STOP)
  uc.emu_start(TEXT+functions['_nv020153rm'][0],STOP,count=50000)
  assert uc.reg_read(UC_X86_REG_RIP)==STOP
  expected=[('_nv020712rm',0x4ef8)]+[('_nv020711rm',v) for v in (0x3f58,0xbc8,0x3340,0x2528,0x1ab0)]
  assert helper_calls[-6:]==expected,helper_calls[-6:]
  image=bytearray(uc.mem_read(POOL,0x2a490))
  for offset in range(0,len(image),8):
   value=struct.unpack_from('<Q',image,offset)[0]
   if TEXT<=value<TEXT+len(text):value=value-TEXT+0x0616f810
   elif RO<=value<RO+len(rodata):value=value-RO+0x0111d660
   struct.pack_into('<Q',image,offset,value)
  image_hashes.append(hashlib.sha256(image).hexdigest())
  fnv=14695981039346656037
  for byte in image:fnv=((fnv^byte)*1099511628211)&0xffffffffffffffff
  image_fnv.append(fnv)
  if options.dump_private_images:
   directory=Path(options.dump_private_images);directory.mkdir(parents=True,exist_ok=True);(directory/f'{len(rows)}-{active_level}.bin').write_bytes(image)
 assert reads==[0x101000]
 rows.append({'memory4384':memory_word,'display_present':present,'query_failure':failure,'levels':8,'helpercalls':helper_calls,'MMIOrecordings':reads,'diagnostics':diagnostics,'normalized_image_sha256_perlevel':image_hashes,'normalized_image_fnv1a64_perlevel':image_fnv,'seed':seed,'initial_pool_pattern':pattern})
vectors='// Original complete020153 instruction outputs with scripted external services.\n#[rustfmt::skip]\nconst FACTORY_VECTORS:&[FactoryVector]=&[\n'
for row in rows:
 vectors+='FactoryVector{word:'+str(row['memory4384'])+',present:'+str(row['display_present']).lower()+',failure:'+str(row['query_failure']).lower()+',seed:'+str(row['seed'])+',pattern:'+str(row['initial_pool_pattern'])+',hashes:['+','.join(map(str,row['normalized_image_fnv1a64_perlevel']))+']},\n'
vectors+='];\n'
vdest=R/'src/nvidia/src/gpu/clock_level_original_vectors.rs'
if options.check:assert vdest.read_text()==vectors,'Original fullfactory image vectors changed'
else:vdest.write_text(vectors)
code='// Generated from actual complete020153/helper instruction execution.\nconst CONDITIONAL_OFFSETS: [usize; 5] = [0x3f58, 0xbc8, 0x3340, 0x2528, 0x1ab0];\n'
dest=R/'src/nvidia/src/gpu/clock_owned_call_offsets.rs'
if options.check:assert dest.read_text()==code,'Original nativecall placement changed'
else:dest.write_text(code)
report={'source_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'passed':True,'full_factory_executions':len(rows)*8,'native_helper_calls':len(rows)*48,'cases':rows,'invalidates':'Earlier41placement oracle2f67b063e4bf8da5 used stale scratchvariable bindings; INVALID as factoryplacement evidence. Original directhelper body comparisons remain separately scoped.','limits':'Actual original020153/711/712/418/45098 machineinstructions underUnicorn with scripted externalmaskquery/log/MMIO. Not nativekernel or physicalGPU execution; does not establish full factoryRustparity.'}
(R/'reports/gpu-clock-native-placement-binary.json').write_text(json.dumps(report,indent=2)+'\n');print(len(rows)*8,'original fullfactory instructions executed; actual48helper graph placements verified')
