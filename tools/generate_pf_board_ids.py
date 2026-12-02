#!/usr/bin/env python3
"""Recover PF board policy from original Load instruction relocation operands."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess
from elftools.elf.elffile import ELFFile
R=Path(__file__).resolve().parent.parent
B=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args()
with B.open('rb') as f:
 e=ELFFile(f);symbols=e.get_section_by_name('.symtab')
 fn=next(s for s in symbols.iter_symbols() if s.name=='_nv031218rm')
 rel=e.get_section_by_name('.rela.text');sym=e.get_section(rel['sh_link'])
 operands=[]
 for offset in [0x18e,0x19b]:
  r=next(r for r in rel.iter_relocations() if r['r_offset']==fn['st_value']+offset)
  target=sym.get_symbol(r['r_info_sym']);assert e.get_section(target['st_shndx']).name=='.rodata'
  assert r['r_info_type']==11 # Original MOV/CMP signed32 immediate relocation.
  operands.append(target['st_value']+r['r_addend'])
 start,end=operands[0]-4,operands[1]
 assert (end-start)%4==0
 data=e.get_section_by_name('.rodata').data()[start:end]
 ids=list(struct.unpack('<'+str(len(data)//4)+'I',data));assert len(ids)==314 and ids[0]==0x1f8
generated='// Original580 _nv031218 board-ID policy, see reports/gpu-pf-board-ids.json.\npub const IDS: &[u32] = &['+','.join(hex(n) for n in ids)+'];\n'
generated=subprocess.check_output([str(Path.home()/'.cargo/bin/rustfmt'),'--edition','2024','--emit','stdout'],input=generated,text=True)
report={'original_rm_sha256':hashlib.sha256(B.read_bytes()).hexdigest(),'section':'.rodata','offset':hex(start),'end_exclusive':hex(end),'entry_width':4,'instruction_evidence':'reports/gpu-gv100-hal-audit-rea/_nv031218rm.rea.json','ids':ids,'data_sha256':hashlib.sha256(data).hexdigest(),'comparison':'Original MOVZX reads only low16 of each u32 entry; initial ID is immediate0x1f8.'}
out=R/'src/nvidia/src/gpu/pf_board_ids.rs';meta=R/'reports/gpu-pf-board-ids.json'
if args.check:
 if out.read_text()!=generated or json.loads(meta.read_text())!=report:raise SystemExit('Original PF board table differs')
else:out.write_text(generated);meta.write_text(json.dumps(report,indent=2)+'\n')
print('Original PF board policy verified:',len(ids),'entries')
