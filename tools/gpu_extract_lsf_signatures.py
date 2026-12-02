#!/usr/bin/env python3
"""Recover bounded selected original ACR packed bundle storage, CPU-only.
Payloads are artifact evidence, not authenticated/ready firmware objects.
"""
from pathlib import Path
import struct,json,hashlib,zlib
from elftools.elf.elffile import ELFFile
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');OUT=R/'analysis/lsf-580';OUT.mkdir(parents=True,exist_ok=True)
with P.open('rb')as f:
 e=ELFFile(f);ss=list(e.get_section_by_name('.symtab').iter_symbols());bases={e.get_section_index('.rodata'):0x0111d660,e.get_section_index('.data'):0x00f7e890,e.get_section_index('.bss'):0x05fd2180,e.get_section_index('.text'):0x0616f810};raw={i:e.get_section(i).data()for i in bases if e.get_section(i).name!='.bss'};rel={}
 for i in raw:
  section=e.get_section_by_name('.rela'+e.get_section(i).name)
  if section:
   for x in section.iter_relocations():rel[(i,x['r_offset'])]=x
 def where(address):
  for i,b in bases.items():
   if i in raw and b<=address<b+len(raw[i]):return i,address-b
  raise ValueError(hex(address))
 def data(address,length):i,o=where(address);assert o+length<=len(raw[i]);return raw[i][o:o+length]
 def ptr(address):
  i,o=where(address);x=rel.get((i,o))
  if x is None:return int.from_bytes(raw[i][o:o+8],'little')
  s=ss[x['r_info_sym']];return bases[s['st_shndx']]+s['st_value']+x['r_addend']
 objects={}
 for s in ss:
  if s['st_shndx']in bases and s['st_info']['type']=='STT_OBJECT' and s['st_size']>0:objects.setdefault(bases[s['st_shndx']]+s['st_value'],[]).append((s.name,s['st_size']))

 records=[]
 for address in [0x01148cd8,0x01148e10,0x01149e90,0x01149410,0x0114a568]:
  header=data(address,24);size,stored,_,flags,last=struct.unpack('<IIQII',header);storage=ptr(address+8);compressed=data(storage,stored if flags&1 else size)
  if flags&1:
   decoder=zlib.decompressobj(-15);decoded=decoder.decompress(compressed)+decoder.flush();assert decoder.eof
  else:decoded=compressed[:size]
  assert len(decoded)==size
  name=f'{address:x}';(OUT/(name+'.packed')).write_bytes(compressed);(OUT/(name+'.decoded')).write_bytes(decoded)
  records.append({'descriptor':hex(address),'decoded_size':size,'stored_bytes':stored,'flags':flags,'word20':last,'storage':hex(storage),'decoded_sha256':hashlib.sha256(decoded).hexdigest(),'packed_file':str(OUT/(name+'.packed')),'decoded_file':str(OUT/(name+'.decoded')),'head':decoded[:96].hex()})
(R/'reports/gpu-lsf-signature-descriptors.json').write_text(json.dumps({'artifact_sha256':hashlib.sha256(P.read_bytes()).hexdigest(),'records':records,'runtime_id_assignment_proven':False,'physical_gpu_access':False},indent=2)+'\n')
for row in records:print(row)
