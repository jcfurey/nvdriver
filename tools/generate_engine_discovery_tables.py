#!/usr/bin/env python3
"""Extract exact580 immutable engine descriptor/type/name facts from original ELF."""
import hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
with P.open('rb') as f:
 e=ELFFile(f);ss=list(e.get_section_by_name('.symtab').iter_symbols());defined={s.name:s for s in ss};data=e.get_section_by_name('.rodata').data();textrel=list(e.get_section_by_name('.rela.text').iter_relocations());rs={r['r_offset']:r for r in e.get_section_by_name('.rela.rodata').iter_relocations()}
 def offset(name):
  s=defined[name];r=[r for r in textrel if s['st_value']<=r['r_offset']<s['st_value']+s['st_size'] and ss[r['r_info_sym']]['st_shndx']==e.get_section_index('.rodata')];assert len(r)==1;(rel,)=r;return rel['r_addend']
 meta_off=offset('_nv027854rm');dev_off=offset('_nv031279rm');rmrefs=[r for r in textrel if defined['_nv031280rm']['st_value']<=r['r_offset']<defined['_nv031280rm']['st_value']+defined['_nv031280rm']['st_size'] and ss[r['r_info_sym']]['st_shndx']==e.get_section_index('.rodata')];rm_off=min(r['r_addend'] for r in rmrefs)
 device=list(struct.unpack_from('<23I',data,dev_off));metadata=[]
 for i in range(15):
  off=meta_off+i*24;desc,rc,mc,reserved=struct.unpack_from('<4I',data,off);assert reserved==0;start=rs[off+16]['r_addend'];name=data[start:data.index(b'\0',start)];assert len(name)<16;metadata.append((desc,rc,mc,name.decode()))
 rms=[]
 for i in range(57):
  rm,cls,instance,reserved=struct.unpack_from('<4I',data,rm_off+i*16);rms.append(((cls<<8|instance)&0xffffffff,rm))
 assert rms[0][0]==0xd334df00
lines=['// Exact original ELF facts; tools/generate_engine_discovery_tables.py.','use super::Metadata;','#[rustfmt::skip]','pub const DEVICE_CLASS_MAP: [u32;23] = ['+','.join(hex(x) for x in device)+'];','#[rustfmt::skip]','pub const METADATA: [Metadata;15] = [']
for desc,rc,mc,name in metadata:lines.append('Metadata { descriptor:0x%x, rc_mask:0x%x, mc_index:0x%x, name:*b"%s" },'%(desc,rc,mc,name+'\\0'*(16-len(name))))
lines+= ['];','#[rustfmt::skip]','pub const RM_TYPES: &[(u32,u32)] = &['+','.join('(0x%x,0x%x)'%x for x in rms)+'];']
(R/'src/nvidia/src/mmu/engine_discovery_data.rs').write_text('\n'.join(lines)+'\n');(R/'reports/engine-discovery-data.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'source_relocation_functions':['_nv027854rm','_nv031279rm','_nv031280rm'],'rodata_offsets':{'engine_metadata':hex(meta_off),'device_classes':hex(dev_off),'RM_engine_types':hex(rm_off)},'metadata':metadata,'device_classes':device,'RM_engine_types':rms},indent=2)+'\n');print('Extracted15 engine metadata,23 device classes,57 RM types')
