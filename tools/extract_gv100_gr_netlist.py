#!/usr/bin/env python3
"""Extract the actually selected580 GV100 GR netlist; no target execution."""
from pathlib import Path
from elftools.elf.elffile import ELFFile
import hashlib,json,struct,zlib
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
selection=json.loads((R/'reports/native-gr-hal-selection.json').read_text());assert any(m['offset']=='0x12b8' and m['symbol']=='_nv032830rm'for m in selection['cases'][0]['methods'])
with P.open('rb')as f:
 e=ELFFile(f);raw=e.get_section_by_name('.rodata').data();ss=list(e.get_section_by_name('.symtab').iter_symbols());d=0x1148528-0x111d660;size,stored=struct.unpack_from('<II',raw,d);flags=struct.unpack_from('<I',raw,d+16)[0]
 rels=[r for r in e.get_section_by_name('.rela.rodata').iter_relocations()if r['r_offset']==d+8];assert len(rels)==1;rel=rels[0];symbol=ss[rel['r_info_sym']];assert symbol['st_shndx']==e.get_section_index('.rodata');offset=symbol['st_value']+rel['r_addend'];packed=raw[offset:offset+stored];decoder=zlib.decompressobj(-15);data=decoder.decompress(packed,size+1);assert decoder.eof and len(data)==size
word,count=struct.unpack_from('<II',data);assert count==38 and 8+count*12<=len(data);records=[]
for i in range(count):
 kind,length,start=struct.unpack_from('<III',data,8+i*12);assert start+length<=len(data);blob=data[start:start+length];matches=[]
 for file in Path('/lib/firmware/nvidia/gv100/gr').glob('*.bin'):
  if blob==file.read_bytes():matches.append(str(file))
 records.append({'id':kind,'bytes':length,'offset':start,'sha256':hashlib.sha256(blob).hexdigest(),'exact_whole_installed_file_matches':matches})
out=R/'analysis/gr-580';out.mkdir(exist_ok=True);(out/'gv100-netlist.packed').write_bytes(packed);(out/'gv100-netlist.bin').write_bytes(data)
report={'scope':'Selected GR12b8->032830->descriptor01148528, decoded by independent zlib. Original033300 calls017879 to decode; original032983 consumes the count at4 and12-byte id/size/offset records from8. Region meanings beyond exact whole-file matches remain consumer-dependent. No authentication, hardware boot, Rust decoder parity or GR initialization proven by extraction.','policy_condition':'Original033300 normal-container branch, index3 and emptymanager slot. Physical runtime branch selection/authentication is not observed here.','artifact_sha256':SHA,'HAL_selection':'reports/native-gr-hal-selection.json','descriptor_mapped_address':'0x1148528','descriptor_file_offset_in_rodata':d,'stored_offset_in_rodata':offset,'decoded_size':size,'stored_bytes':stored,'descriptor_flags':flags,'header_word0':word,'region_count':count,'decoded_file':str(out/'gv100-netlist.bin'),'packed_file':str(out/'gv100-netlist.packed'),'decoded_sha256':hashlib.sha256(data).hexdigest(),'packed_sha256':hashlib.sha256(packed).hexdigest(),'records':records}
(R/'reports/gv100-gr-netlist.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'decoded_bytes':len(data),'region_count':count,'decoded_file':report['decoded_file']}))
