#!/usr/bin/env python3
"""Run original GR HAL selection in private CPU RAM; never access hardware."""
from pathlib import Path
import hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RSP,UC_X86_REG_RIP
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b'
assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STOP=0x50000000
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());ro=e.get_section_by_name('.rodata').data();target=syms['_nv005883rm'];start=target['st_value'];end=start+target['st_size'];parts=['_nv005883rm','_nv005886rm','_nv005887rm','_nv005888rm','_nv005889rm','_nv005890rm'];spans=[(syms[n]['st_value'],syms[n]['st_value']+syms[n]['st_size']) for n in parts];maps={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO};names={TEXT+s['st_value']:s.name for s in symbols if s['st_shndx']==e.get_section_index('.text') and s['st_info']['type']=='STT_FUNC'}
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<b for a,b in spans):continue
  symbol=symbols[rel['r_info_sym']];kind=rel['r_info_type'];assert symbol['st_shndx'] in maps,(symbol.name,symbol['st_shndx']);value=maps[symbol['st_shndx']]+symbol['st_value']+rel['r_addend']
  if kind in (2,4):value-=TEXT+off
  if kind==1:struct.pack_into('<Q',text,off,value)
  elif kind in (2,4,10,11):struct.pack_into('<I',text,off,value&0xffffffff)
  else:raise AssertionError(kind)
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,len(text)),(RO,len(ro)),(DATA,0x10000),(STACK,0x10000),(STOP,4096)]:uc.mem_map(base,(size+4095)&~4095)
uc.mem_write(TEXT,bytes(text));uc.mem_write(RO,ro)
OBJ=DATA;RUNTIME=DATA+0x8000;CHIP=DATA+0x9000
def guard(emu,address,size,user):
 if address!=STOP:assert any(TEXT+a<=address<TEXT+b for a,b in spans),hex(address)
uc.hook_add(UC_HOOK_CODE,guard)
rows=[]
for fill in [0,0xa5]:
 uc.mem_write(DATA,bytes([fill])*0x10000)
 # Same factor encoding used by the selected GV100 physical-PF legacy graph.
 uc.mem_write(RUNTIME,bytes(0x1000));uc.mem_write(CHIP,bytes(0x1000));uc.mem_write(RUNTIME+0x10,struct.pack('<H',3));uc.mem_write(CHIP+0x10,struct.pack('<H',35));uc.mem_write(STACK+0xfff8,struct.pack('<Q',STOP))
 for reg,value in [(UC_X86_REG_RDI,OBJ),(UC_X86_REG_RSI,RUNTIME),(UC_X86_REG_RDX,CHIP),(UC_X86_REG_RSP,STACK+0xfff8)]:uc.reg_write(reg,value)
 uc.emu_start(TEXT+start,STOP,count=20000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 data=bytes(uc.mem_read(OBJ,0x45f8));selected=[]
 for offset in range(0,len(data)-7,8):
  address=struct.unpack_from('<Q',data,offset)[0]
  if address in names:selected.append({'offset':hex(offset),'symbol':names[address],'ELF_text_offset':hex(address-TEXT)})
 rows.append({'initial_fill':hex(fill),'methods':selected,'result_sha256':hashlib.sha256(data).hexdigest()})
assert rows[0]['methods']==rows[1]['methods'];assert len(rows[0]['methods'])==633
evidence=json.loads((R/'reports/native-gr-bindings-complete-rea/index.json').read_text())
report={'scope':'Actual original005883 plus005886/887/888/889/890 HAL setter execution in Unicorn private RAM. Parameter factor codes runtime3/chip35. Selected methods only; no GR object ownership, hardware initialization, context execution or Rust parity proved.','artifact_sha256':SHA,'REA_evidence':[r for r in evidence if r['name'] in parts],'original_executions':len(rows),'actual_function_invocations':len(rows)*len(parts),'actual_functions':parts,'selected_method_count':len(rows[0]['methods']),'cases':rows}
(R/'reports/native-gr-hal-selection.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'original_executions':len(rows),'actual_function_invocations':len(rows)*len(parts),'actual_functions':parts,'selected_method_count':len(rows[0]['methods'])}))
