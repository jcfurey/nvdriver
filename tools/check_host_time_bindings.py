#!/usr/bin/env python3
"""Original RM-to-OS thunk relocations and nanosecond argument instructions only."""
import hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
TEXT=0x10000000;STUB=0x50000000;STACK=0x60000000;STOP=0x70000000
names={'_nv049597rm':'os_delay_us','_nv049812rm':'os_schedule'};functions={};hooks={};links=[]
uc=Uc(UC_ARCH_X86,UC_MODE_64);pages=set()
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in symbols};sec=e.get_section_by_name('.text')
 for name,target_name in names.items():
  sym=defined[name];start=sym['st_value'];size=sym['st_size'];functions[name]=(start,size)
  f.seek(sec['sh_offset']+start);code=bytearray(f.read(size))
  found=[]
  for rel in e.get_section_by_name('.rela.text').iter_relocations():
   off=rel['r_offset']
   if not start<=off<start+size:continue
   target=symbols[rel['r_info_sym']];assert target.name==target_name and target['st_shndx']=='SHN_UNDEF'
   stub=STUB+len(hooks)*16;hooks[stub]=target.name;assert rel['r_info_type'] in (2,4)
   struct.pack_into('<i',code,off-start,stub+rel['r_addend']-(TEXT+off));found.append(target.name)
  assert found==[target_name],(name,found)
  for page in range((TEXT+start)&~4095,(TEXT+start+size+4095)&~4095,4096):
   if page not in pages:uc.mem_map(page,4096);pages.add(page)
  uc.mem_write(TEXT+start,bytes(code));links.append({'function':name,'text_offset':hex(start),'bytes':size,'callee':target_name})
uc.mem_map(STUB,4096);uc.mem_map(STACK,4096);uc.mem_map(STOP,4096);observed=[]
def hook(emu,address,size,user):
 if address==STOP:emu.emu_stop();return
 if address not in hooks:return
 observed.append((hooks[address],emu.reg_read(UC_X86_REG_RDI)))
 sp=emu.reg_read(UC_X86_REG_RSP);ret=struct.unpack('<Q',emu.mem_read(sp,8))[0]
 emu.reg_write(UC_X86_REG_RAX,0x12345678);emu.reg_write(UC_X86_REG_RSP,sp+8);emu.reg_write(UC_X86_REG_RIP,ret)
uc.hook_add(UC_HOOK_CODE,hook);cases=[]
for name in names:
 for value in ([0,1,999,1000,1001,19999,20000,20001,1000000,50000000,0xfffffffe,0xffffffff] if name=='_nv049597rm' else [0]):
  observed=[];uc.reg_write(UC_X86_REG_RDI,value);uc.reg_write(UC_X86_REG_RSP,STACK+0xff8);uc.mem_write(STACK+0xff8,struct.pack('<Q',STOP))
  uc.emu_start(TEXT+functions[name][0],STOP,count=100)
  assert uc.reg_read(UC_X86_REG_RIP)==STOP and uc.reg_read(UC_X86_REG_RAX)==0x12345678
  expected=max(1,value//1000) if name=='_nv049597rm' else value
  assert observed==[(names[name],expected)],observed
  cases.append({'function':name,'input':value,'received_OS_argument':expected,'return_register_passthrough':True})
h=hashlib.sha256()
with P.open('rb') as f:
 for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
report={'passed':True,'original_sha256':h.hexdigest(),'relocation_bindings':links,'original_instruction_cases':cases,'scope':'Only original thunk instructions run under Unicorn; OS targets intercepted with argument/return recorder. No actual OS delay, native target or GPU execution.'}
(R/'reports/host-time-bindings.json').write_text(json.dumps(report,indent=2)+'\n');print(len(cases),'original RM/OS thunk cases')
