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
names=['_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm']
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
 trace=[];register0=0;register1=0
 def hook(uc,pc,size,user):
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc==STOP+0x200:ret(0) # actual selected routing leaf says direct register
  elif pc==address('_nv053907rm'):
   register=uc.reg_read(UC_X86_REG_RCX)&0xffffffff;assert register in (0x200,0x204);trace.append(register);ret(register0 if register==0x200 else register1)
  elif pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);value=uc.reg_read(UC_X86_REG_RSI)&255;count=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dst,bytes([value])*count);ret(dst)
  elif pc in (address('_nv047869rm'),address('_nv047868rm'),address('_nv046745rm'),address('_nv046747rm')):ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 # patchOffset,oldROMunits,declared,stride,Btoken,Bsize,Bdata,PCIR,encoding,conditions,min,max,reg0,reg1,records,queryID,selectors,bitOffset
 base=[1024,3,3072,8,2,28,256,64,0,1,0,255,10,176,1,7,2,128];specs=[]
 for index,values in [(0,[0,512,1024,1025,1536]),(1,[0,1,2,3,7,8]),(2,[3072,3073,3074,3075]),(3,[5,6,7,8,12]),(4,[0,1,2,3]),(5,[27,28,32]),(6,[256,257]),(7,[64,65]),(8,[0,1,2,3,4]),(9,[0,1,2]),(10,[0,170,171,172]),(11,[0,170,171,255]),(12,[0,10,15,0x12345678]),(13,[0,176,240,0xabcdef01]),(14,[1,2]),(15,[7,9]),(16,[0,1,2,3]),(17,[0,128])]:
  for value in values:
   c=base.copy();c[index]=value;specs.append(c)
 def image(spec):
  patch,oldunits,declared,stride,token,bsize,bdata,pcir,encoding,conditions,minimum,maximum,reg0,reg1,records,query,selectors,bit=spec
  data=bytearray((i*5+17)&255 for i in range(4096));data[2]=oldunits;struct.pack_into('<H',data,0x18,pcir);struct.pack_into('<I',data,pcir,0x52494350);struct.pack_into('<H',data,pcir+0x10,oldunits)
  data[128:140]=bytes([0xff,0xb8,0x42,0x49,0x54,0,0,0,12,stride,1,0]);struct.pack_into('<BBH',data,140,0x42,token,bsize)
  if stride<8:struct.pack_into('<H',data,144,bdata)
  else:struct.pack_into('<I',data,144,bdata)
  struct.pack_into('<H',data,bdata+26,patch)
  if patch:
   data[patch:patch+16]=bytes([1,2,3,4,5,6,7,8])+struct.pack('<II',0xaabbccdd,0x12345678)
   table=patch+16;data[table:table+3]=bytes([1,13,2])
   for i,register in enumerate([0x200,0x204]):struct.pack_into('<BIII',data,table+3+i*13,0,register,0xaabbccdd,0x11223344)
   second=table+29;data[second:second+3]=bytes([1,3,selectors])
   definitions=[(7,0|(3<<5)),(7,4|(7<<5)|(1<<10)),(8,0|(31<<5))]
   for i in range(selectors):struct.pack_into('<BH',data,second+3+i*3,*definitions[i])
   record=second+3+selectors*3
   for i in range(records):
    skip=32+i*8
    payload=bytes([skip,3,0xde,0xad,0xbe]) if encoding==0 else bytes([0xff,3,0x2c,1,0xde,0xad,0xbe]) if encoding==1 else bytes([16,0])+bytes(j&255 for j in range(256)) if encoding==2 else bytes([2,1,3]) if encoding==3 else bytes([0xff,3,0xac,0x0d,0xde,0xad,0xbe])
    struct.pack_into('<IIBHBBB',data,record,0x12345678,len(payload),2 if i==records-1 else 0,0,0,0,conditions)
    cursor=record+14
    for c in range(conditions):struct.pack_into('<BII',data,cursor,query if c==0 else 8,minimum if c==0 else 0,maximum if c==0 else 0xffffffff);cursor+=9
    data[cursor:cursor+len(payload)]=payload;record=cursor+len(payload)
  return data
 rows=[]
 for spec in specs:
  data=image(spec);declared=spec[2];register0=spec[12];register1=spec[13]
  uc.mem_write(DATA,bytes(0x50000));uc.mem_write(DATA+0x100000,bytes(data));vbios=DATA+0x20000;register_owner=DATA+0x30000;w64(DATA+0x20c8,vbios);w64(DATA+0x1e78,register_owner);w64(register_owner+0x128,STOP+0x200);w64(vbios+0x2e8,DATA+0x100000);w32(vbios+0x2f0,declared);w32(vbios+0x2f8,spec[17]);trace.clear()
  uc.reg_write(UC_X86_REG_RDI,DATA);uc.reg_write(UC_X86_REG_RSI,vbios);uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP)
  try:uc.emu_start(address('_nv059879rm'),STOP,count=3000000)
  except Exception:print('failed',spec,hex(uc.reg_read(UC_X86_REG_RIP)));raise
  assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;length=struct.unpack('<I',uc.mem_read(vbios+0x2f0,4))[0];out=bytes(uc.mem_read(DATA+0x100000,4096));digest=0xcbf29ce484222325
  for value in out:digest=((digest^value)*0x100000001b3)&0xffffffffffffffff
  rows.append(dict(spec=spec,status=status,bytes=length,digest=digest,trace=list(trace)))
 lines=['// Original complete candidate transform and transitive CPU helpers.','const TRANSFORM_CASES: &[Case] = &[']
 for c in rows:
  assert len(c['trace'])<=16
  lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', bytes: '+str(c['bytes'])+', digest: '+str(c['digest'])+', count: '+str(len(c['trace']))+', trace: '+str(c['trace']+[0]*(16-len(c['trace'])))+' },')
 lines.append('];');(R/'src/nvidia/src/gpu/rom_transform_vectors.rs').write_text('\n'.join(lines)+'\n')
 (R/'reports/gpu-pf-rom-transform-oracle.json').write_text(json.dumps({'artifact_sha256':SHA,'functions':names,'cases':len(rows),'interceptions':['already-owned NVOC ancestor/typecast','actual register routing leaf fixed to direct mode, MMIO values supplied with readtrace','pure memset','logs'],'rows':rows,'limits':['No native/hardware calls','Actual GPU register routing/lifetime/access policy remains owning service','Every4096byte backing projected via FNV1a64 plus exact status/declaredlength/readtrace']},indent=2)+'\n');print(len(rows),'original candidate transformation cases')
