#!/usr/bin/env python3
"""Exact580 original method identities and relocation-backed template headers."""
from pathlib import Path
import argparse,hashlib,json,struct
from elftools.elf.elffile import ELFFile
r=Path(__file__).resolve().parent.parent;p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
f=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
with f.open('rb') as stream:
 e=ELFFile(stream);symbols=list(e.get_section_by_name('.symtab').iter_symbols());byname={s.name:s for s in symbols};rd=e.get_section_by_name('.rodata');rdidx=e.get_section_index('.rodata');data=rd.data();rels={v['r_offset']:v for v in e.get_section_by_name('.rela.rodata').iter_relocations()}
 methods={}
 for n in ['021082','021087','021096','021084','021089','021090','021095','021080','021094','021085','021088','021079','021081','021083','021086','021091','021092','021093','020586','020592','021059']:
  s=byname['_nv'+n+'rm'];assert e.get_section(s['st_shndx']).name=='.text';methods[n]=s['st_value']
 noop=byname['_nv021089rm'];assert e.get_section(noop['st_shndx']).data()[noop['st_value']:noop['st_value']+noop['st_size']]==bytes.fromhex('f30f1efac3')
 templates=[]
 for s in symbols:
  if s['st_shndx']!=rdidx or s['st_size']!=64 or not s.name.startswith('_nv0213'):continue
  slots=[]
  for i in range(8):
   off=s['st_value']+i*8;v=rels.get(off)
   if v is None:assert struct.unpack_from('<Q',data,off)[0]==0;slots.append(None)
   else:
    target=symbols[v['r_info_sym']];slots.append({'symbol':target.name,'addend':v['r_addend']})
  assert slots[0]=={'symbol':s.name,'addend':0}
  templates.append({'symbol':s.name,'section_offset':hex(s['st_value']),'slots':slots})
 assert len(templates)>20
 deactivation={n:v for n,v in methods.items() if n not in ('020586','020592','021059')}
 replacements={n:methods[n] for n in ('020586','020592','021059')}
 unknown_template_callbacks=sorted({t['slots'][1]['symbol'] for t in templates if t['slots'][1]}-{'_nv'+n+'rm' for n in deactivation})
 assert len(deactivation)==18 and not unknown_template_callbacks
code='// Generated from exact580 ELF .text offsets; arbitrary unknown bindings remain External.\nimpl OriginalMethod {\n    pub fn from_580_text_offset(offset: u32) -> Self {\n        match offset {\n'
for n,v in methods.items():code+=f'            0x{v:x} => Self::Nv{n},\n'
code+='            _ => Self::External,\n        }\n    }\n}\n'
report={'source_sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'method_text_offsets':{n:hex(v) for n,v in methods.items()},'deactivation_method_offsets':{n:hex(v) for n,v in deactivation.items()},'header_replacement_function_offsets':{n:hex(v) for n,v in replacements.items()},'unknown_template_deactivation_callbacks':unknown_template_callbacks,'original_noop_bytes':'f30f1efac3','template_count':len(templates),'templates':templates,'limits':'Original relocation-backed headers. Actual object-template and method token registry still must retain the constructed objects. No hardware execution.'}
for out,text in [(r/'src/nvidia/src/gpu/clock_object_methods.rs',code),(r/'reports/gpu-clock-object-metadata.json',json.dumps(report,indent=2)+'\n')]:
 if a.check:
  if out.read_text()!=text:raise SystemExit('Stale '+str(out))
 else:out.write_text(text)
print(f'Original clock-object metadata:{len(deactivation)}deactivation+{len(replacements)}header identities,{len(templates)}self-linked templates')
