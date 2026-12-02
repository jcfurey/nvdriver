#!/usr/bin/env python3
"""Read-only installed580 OS timer/queue relocation evidence, no execution."""
from pathlib import Path
from elftools.elf.elffile import ELFFile
import json,hashlib
R=Path(__file__).resolve().parents[1];M=Path('/lib/modules/5.15.0-202-generic/updates/dkms/nvidia.ko');wanted=['nv_create_nano_timer','nv_start_nano_timer','nv_cancel_nano_timer','nv_jiffy_timer_callback_typed_data','nv_nano_timer_callback_typed_data','nvidia_nano_timer_callback','os_queue_work_item','os_execute_work_item']
with M.open('rb')as f:
 e=ELFFile(f);ss=list(e.get_section_by_name('.symtab').iter_symbols());defs={s.name:s for s in ss};ti=e.get_section_index('.text');text=e.get_section_by_name('.text').data();byoff={s['st_value']:s.name for s in ss if s['st_shndx']==ti and s['st_info']['type']=='STT_FUNC'};records={name:{'present':name in defs,'references':[]}for name in wanted}
 for name in wanted:
  if name in defs:
   s=defs[name];records[name].update(module_text_offset=hex(s['st_value']),bytes=s['st_size'],prefix16=text[s['st_value']:s['st_value']+16].hex())
 for r in e.get_section_by_name('.rela.text').iter_relocations():
  off=r['r_offset'];owners=[name for name in wanted if name in defs and defs[name]['st_value']<=off<defs[name]['st_value']+defs[name]['st_size']]
  if not owners:continue
  s=ss[r['r_info_sym']];target=s.name
  if s['st_shndx']==ti and s['st_info']['type']!='STT_FUNC':
   at=s['st_value']+r['r_addend']+(4 if r['r_info_type']in[2,4]else 0);target=byoff.get(at,'text+'+hex(at))
  for name in owners:records[name]['references'].append({'offset':hex(off-defs[name]['st_value']),'type':r['r_info_type'],'target':target,'addend':r['r_addend']})
report={'read_only':True,'installed_module':str(M),'installed_module_sha256':hashlib.sha256(M.read_bytes()).hexdigest(),'functions':records,'claim':'Installed580 usesjiffytimer branch andqueuesRMwork; relocationfactsnotlivecallbackexecution.','tracing_changed':False};(R/'reports/timer-alarm-context-os-evidence.json').write_text(json.dumps(report,indent=2)+'\n')
for name,v in records.items():print(name,v['present'],[x['target']for x in v['references']])
