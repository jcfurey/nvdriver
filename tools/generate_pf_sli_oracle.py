#!/usr/bin/env python3
"""Execute original logo wrapper/read callbacks in isolated Unicorn RAM only."""
from pathlib import Path
import hashlib,itertools,json,struct,warnings
warnings.filterwarnings('ignore', category=UserWarning, module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000; DATA=0x30000000; STACK=0x40000000; STOP=0x60000000; HOOK=0x70000000
names=['_nv030846rm','_nv030840rm','_nv030841rm','_nv030603rm','_nv031178rm','_nv023428rm','_nv023426rm','_nv024751rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols}
 text=bytearray(e.get_section_by_name('.text').data());text_index=e.get_section_index('.text')
 ranges=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in ranges):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax': value=HOOK+32+rel['r_addend']
  else:
   assert sym['st_shndx']==text_index, (sym.name,sym['st_shndx'])
   value=TEXT+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:value-=TEXT+off
  else:assert rel['r_info_type']==11
  struct.pack_into('<i',text,off,value)
 addresses={n:TEXT+syms[n]['st_value'] for n in names}
 helper=TEXT+syms['_nv029941rm']['st_value'];thunk=HOOK+32
 group_helper=TEXT+syms['_nv031434rm']['st_value']; gpu_helper=TEXT+syms['_nv030592rm']['st_value']
 uc=Uc(UC_ARCH_X86,UC_MODE_64);uc.mem_map(TEXT,(len(text)+4095)&~4095);uc.mem_write(TEXT,bytes(text))
 uc.mem_map(DATA,0x40000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096);uc.mem_map(HOOK,4096)
 def w32(a,v):uc.mem_write(a,struct.pack('<I',v))
 def w64(a,v):uc.mem_write(a,struct.pack('<Q',v))
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);rip=struct.unpack('<Q',uc.mem_read(rsp,8))[0]
  uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,rip)
 current={};trace=[]
 def hook(uc,address,size,user):
  if address==helper:ret(current['route'])
  elif address==group_helper:ret(current['group'])
  elif address==gpu_helper:ret(1<<current['device_view'])
  elif address==thunk:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif address==HOOK:
   reg=uc.reg_read(UC_X86_REG_RSI)&0xffffffff;trace.append(('read',reg))
   ret(current['period'] if reg&0x7ff==0x80 else current['duty'])
  elif address==HOOK+16:
   trace.append(('write',uc.reg_read(UC_X86_REG_RCX)&0xffffffff));ret(current['write_status'])
 uc.hook_add(UC_HOOK_CODE,hook)
 rows=[]
 initializers=[]
 for name in ['_nv030840rm','_nv030841rm']:
  for seed in [0,0xffffffff,0x76543210]:
   uc.mem_write(DATA,bytes(0x40000));w32(DATA+0x6b40,seed)
   uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);w64(STACK+0xfff8,STOP)
   uc.emu_start(addresses[name],STOP,count=100);assert uc.reg_read(UC_X86_REG_RIP)==STOP
   initializers.append({'function':name,'seed':seed,'value':struct.unpack('<I',uc.mem_read(DATA+0x6b40,4))[0]})
 for display,route,logo_brightness,sli_brightness,mode,group,device_view,write_status,period in itertools.product(range(4),[0xffffffff,0],[0xffffffff,101],[0xffffffff,55],[0,1,2,7],[0,1,3,7],range(3),[0,0x35],[0,100]):
  current.update(route=route,period=period,duty=0xc0000019,write_status=write_status,group=group,device_view=device_view);trace.clear()
  uc.mem_write(DATA,bytes(0x40000));w32(DATA+0x6aac,mode);w32(DATA+0x6ab0,0x12345678);w32(DATA+0x6ab4,0x11111111);w32(DATA+0x6ab8,logo_brightness);w32(DATA+0x6abc,sli_brightness)
  w64(DATA+0x668,addresses['_nv030603rm']);w64(DATA+0x670,addresses['_nv031178rm']);w64(DATA+0x1f70,DATA+0x10000 if display else 0)
  w32(DATA+0x10000+0x1ab8,0 if display==2 else 2)
  w64(DATA+0x10000+0x11e8,addresses['_nv023426rm'] if display==1 else addresses['_nv023428rm'])
  w64(DATA+0x10000+0x11e0,addresses['_nv024751rm'] if display==1 else HOOK+16)
  w64(DATA+0x10000+0x3d38,DATA+0x30000);w64(DATA+0x30000+0x50,DATA+0x31000)
  w64(DATA+0x31000,DATA+0x32000);w64(DATA+0x32000+0x28,HOOK)
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSP,STACK+0xfff8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000)
  w64(STACK+0xfff8,STOP);uc.emu_start(addresses['_nv030846rm'],STOP,count=5000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  rows.append(dict(display=display,route=route,logo_brightness=logo_brightness,sli_brightness=sli_brightness,mode=mode,group=group,device_view=device_view,write_status=write_status,period=period,status=status,out_mode=struct.unpack('<I',uc.mem_read(DATA+0x6aac,4))[0],out_sli_function=struct.unpack('<I',uc.mem_read(DATA+0x6ab0,4))[0],out_sli_brightness=struct.unpack('<I',uc.mem_read(DATA+0x6abc,4))[0],trace=list(trace)))

 out=['// Generated by executing original ELF instructions; no hardware access.','const SLI_ORIGINAL_CASES: &[SliCase] = &[']
 for c in rows:
  trace_code=', '.join(f'Trace::{op.title()}(0x{v:x})' for op,v in c['trace'])
  out.append('SliCase { '+', '.join(f'{k}: 0x{c[k]:x}' for k in ['display','route','logo_brightness','sli_brightness','mode','group','device_view','write_status','period','status','out_mode','out_sli_function','out_sli_brightness'])+f', trace: &[{trace_code}] '+'},')
 out.append('];');(R/'src/nvidia/src/gpu/pf_sli_vectors.rs').write_text('\n'.join(out)+'\n')
 report={'artifact_sha256':SHA,'original_functions_executed':names,'preinit_initializers':initializers,'cases':len(rows),'source':'original .text instructions with original relocations; group/own-mask queries, GPIO route and hardware read/write services intercepted in isolated RAM','limitations':['No physical GPU, native-driver execution or closed GPIO route helper execution in these wrapper vectors.','GPIO routing is independently source/REA recovered and tested separately.','Write is a required service interception, not claimed implemented hardware write.'],'rows':rows}
 (R/'reports/gpu-pf-sli-oracle.json').write_text(json.dumps(report,indent=2)+'\n');print(len(rows),'original instruction oracle cases')
