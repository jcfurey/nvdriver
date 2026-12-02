#!/usr/bin/env python3
"""Original PCI-ROM getter/comparison and formatted reader in isolated RAM."""
from pathlib import Path
import hashlib,itertools,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000
names=['_nv000893rm','_nv059839rm','_nv000892rm','_nv000890rm','_nv000891rm','_nv000071rm','_nv000066rm','_nv000056rm','_nv000063rm','_nv060166rm','_nv060179rm','_nv000068rm','_nv000069rm','_nv000070rm','_nv000307rm','_nv054392rm','_nv021800rm','_nv021799rm','_nv000062rm','_nv005958rm','_nv005815rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA)+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:
   value-=TEXT+off
  else:assert rel['r_info_type']==11
  struct.pack_into('<i',text,off,value)
 uc=Uc(UC_ARCH_X86,UC_MODE_64);uc.mem_map(TEXT,(len(text)+4095)&~4095);uc.mem_write(TEXT,bytes(text));uc.mem_map(RODATA,(len(rodata)+4095)&~4095);uc.mem_write(RODATA,rodata)
 uc.mem_map(DATA,0x400000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096)
 address=lambda n:TEXT+syms[n]['st_value']
 def w32(a,v):uc.mem_write(a,struct.pack('<I',v))
 def w64(a,v):uc.mem_write(a,struct.pack('<Q',v))
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);rip=struct.unpack('<Q',uc.mem_read(rsp,8))[0]
  uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,rip)
 trace=[];legacy_status=0;bit_status=0;selected_offset=0
 def hook(uc,pc,size,user):
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc in (address('_nv021800rm'),address('_nv021799rm')):trace.append(100 if pc==address('_nv021800rm') else 108)
  elif pc in (STOP+0x200,STOP+0x300):
   code=100 if pc==STOP+0x200 else 108;trace.append(code);status=legacy_status if code==100 else bit_status
   if status==0:w32(uc.reg_read(UC_X86_REG_RDX),selected_offset)
   ret(status)
  elif pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm'),address('_nv046747rm'),address('_nv046744rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 # dcb12d,legacyStatus,bitStatus,offset,DCBversion,DCBlen,magic,Bversion,iversion,Btoken,BITpresent,goodsum,platform,existing,declared
 base=[0,0,0,512,0x40,23,0x4edcbdcb,0x12340001,0x12340002,1,1,1,0,0,1024];specs=[]
 for index,values in [(3,[0,512,1008,1536,65535]),(4,[0,0x39,0x40,0x41,0x42,0x43,0x44,0x80]),(5,[22,23,25,27,35,52,53,60]),(6,[0x12345678]),(7,[0x98760001]),(8,[0x1234abcd,0x99990002]),(9,[0,2,3]),(10,[0]),(11,[0]),(12,[1]),(13,[0,32,128,99]),(14,[512,1024])]:
  for value in values:
   c=base.copy();c[index]=value;specs.append(c)
 c=base.copy();c[11]=0;c[12]=1;specs.append(c)
 def call(name,args):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=20000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 rows=[]
 for spec in specs:
  dcb12d,legacy_status,bit_status,selected_offset,version,length,magic,bversion,iversion,btoken,bitpresent,good,platform,existing,declared=spec
  data=bytearray(2048);struct.pack_into('<H',data,0,0xaa55);struct.pack_into('<H',data,0x18,0x40);struct.pack_into('<II',data,0x40,0x52494350,0x1db510de);data[0x4f]=3;data[0x50]=2;data[0x55]=0x80
  if bitpresent:
   data[0x80:0x86]=bytes([0xff,0xb8,0x42,0x49,0x54,0]);data[0x88:0x8b]=bytes([12,8,2]);data[0x8b]=(-sum(data[0x80:0x8b]))&255
   struct.pack_into('<BBHI',data,0x8c,0x42,btoken,22,0x100);struct.pack_into('<BBHI',data,0x94,0x69,1,11,0x180);struct.pack_into('<I',data,0x100,bversion);struct.pack_into('<I',data,0x180,iversion)
  if 0<selected_offset and selected_offset+12<=len(data):
   data[selected_offset:selected_offset+4]=bytes([version,length,5,8]);struct.pack_into('<I',data,selected_offset+(8 if version==0x43 else 6),magic)
  struct.pack_into('<H',data,0x36,selected_offset)
  data[1023]=(-sum(data[:1023])+(0 if good else 1))&255
  uc.mem_write(DATA,bytes(0x60000));uc.mem_write(DATA+0x100000,bytes(data));uc.mem_write(DATA+0x180000,bytes([0xa5])*32)
  vbios=DATA+0x20000;dcb=DATA+0x30000;method=DATA+0x40000;w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w32(DATA+0xcec,0x1db510de);uc.mem_write(DATA+0x92b,bytes([platform]));w64(vbios+0x2e8,DATA+0x180000);w32(vbios+0x2f0,0x1234);w32(vbios+0x2f8,existing);w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344);uc.mem_write(dcb+0x12d,bytes([dcb12d]));w64(dcb+0xf8,dcb);uc.mem_write(method+0x10,struct.pack('<H',35));uc.mem_write(method+0x110,struct.pack('<H',2));call('_nv005958rm',[dcb,method]);call('_nv005815rm',[dcb,method+0x100,method]);assert uc.mem_read(dcb+0x12d,1)==b'\x00';trace.clear()
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RDX,DATA+0x100000);uc.reg_write(UC_X86_REG_RCX,declared);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address('_nv000893rm'),STOP,count=1000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;outbit=struct.unpack('<I',uc.mem_read(vbios+0x2f8,4))[0];primary=struct.unpack('<I',uc.mem_read(vbios+0x510,4))[0];field=struct.unpack('<I',uc.mem_read(dcb+0x17c,4))[0]
  assert struct.unpack('<Q',uc.mem_read(vbios+0x2e8,8))[0]==DATA+0x180000 and struct.unpack('<I',uc.mem_read(vbios+0x2f0,4))[0]==0x1234
  assert bytes(uc.mem_read(DATA+0x100000,2048))==bytes(data) and bytes(uc.mem_read(DATA+0x180000,32))==bytes([0xa5])*32
  rows.append(dict(spec=spec,status=status,bit=outbit,primary=primary,dcb=field,trace=list(trace)))
 lines=['// Original complete replacement gate and transitive CPU parsers.','const SELECTED_CASES: &[SelectedCase] = &[']
 for c in rows:lines.append('SelectedCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', bit: '+str(c['bit'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+', count: '+str(len(c['trace']))+', trace: '+str(c['trace']+[0]*(2-len(c['trace'])))+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_dcb_selected_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-dcb-selected-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['Real original constructor HALbinder and policy, real selected100/108 bodies; callordering observed without substituting offsets/statuses','already-owned NVOC ancestor/typecast','pure memset','logs'],'rows':rows,'limits':['No native/hardware calls','Actual GV100 PF DCB factory selected; other chip/runtime implementations remain outside this subset','Old image pointer/length and bytes restored/unchanged in every case, candidate bytes unchanged; metadata sideeffects retained']},indent=2)+'\n');print(len(rows),'original selected-DCB replacement cases')
