#!/usr/bin/env python3
"""Original selected-candidate constructor tail and descriptor sizing in isolated RAM."""
from pathlib import Path
import argparse,hashlib,itertools,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check',action='store_true',help='compare generated Rust vectors without rewriting them; refresh JSON evidence')
args=parser.parse_args()
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary')
SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000
names=['_nv059933rm', '_nv059989rm', '_nv016399rm', '_nv059879rm', '_nv060086rm', '_nv060057rm', '_nv060161rm', '_nv060156rm', '_nv060157rm', '_nv060158rm', '_nv060159rm', '_nv060160rm', '_nv060162rm', '_nv060164rm', '_nv060165rm', '_nv060166rm', '_nv060167rm', '_nv060207rm', '_nv060208rm', '_nv060209rm', '_nv060179rm', '_nv000068rm', '_nv000069rm', '_nv000070rm', '_nv000893rm', '_nv059839rm', '_nv000892rm', '_nv000890rm', '_nv000891rm', '_nv000071rm', '_nv000066rm', '_nv000056rm', '_nv000063rm', '_nv000307rm', '_nv054392rm', '_nv021800rm', '_nv021799rm', '_nv000062rm', '_nv005958rm', '_nv005815rm', '_nv060125rm', '_nv060195rm', '_nv059939rm', '_nv054394rm', '_nv059881rm', '_nv059882rm', '_nv059883rm', '_nv059884rm', '_nv059886rm', '_nv043742rm', '_nv049860rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata')
 spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]

 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']]
  if sym.name=='__x86_indirect_thunk_rax':value=STOP+0x100+rel['r_addend']
  else:
   assert sym['st_shndx'] in (tx,rd,e.get_section_index('.bss')),(sym.name,sym['st_shndx'])
   value=(TEXT if sym['st_shndx']==tx else RODATA if sym['st_shndx']==rd else 0x70000000)+sym['st_value']+rel['r_addend']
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
 BSS=0x70000000;uc.mem_map(BSS,0x10000)
 vbios=DATA+0x20000;dcb=DATA+0x30000;method=DATA+0x40000;temporary=DATA+0x100000;descriptor=DATA+0x150000;target=DATA+0x160000
 allocated=[];next_allocation=0;freed=[];stages=[];registry=[];statuses={};fwtrace=[];cache_active=False;cachefail=False;fwfail=0;fwsize=0;cachelocked=False
 stage_pcs={address(n):n for n in ['_nv060125rm','_nv016399rm','_nv000892rm','_nv059879rm','_nv000893rm','_nv059989rm','_nv059881rm','_nv059886rm']}
 log_pcs={address(n) for n in ['_nv047869rm','_nv047868rm','_nv046745rm','_nv046747rm','_nv046744rm']}
 def hook(uc,pc,size,user):
  global cache_active,fwsize,cachelocked,next_allocation
  if pc==STOP+0x100:uc.reg_write(UC_X86_REG_RIP,uc.reg_read(UC_X86_REG_RAX))
  elif pc in stage_pcs:
   stages.append(stage_pcs[pc])
   if pc==address('_nv059881rm'):cache_active=True
  elif pc==TEXT+(0x63cd795-0x616f810):statuses['parse']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==TEXT+(0x63cd7a5-0x616f810):statuses['normalize']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==TEXT+(0x63cd81a-0x616f810):statuses['transform']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==TEXT+(0x63cdb33-0x616f810):statuses['dcb']=uc.reg_read(UC_X86_REG_RAX)&0xffffffff
  elif pc==address('_nv049860rm'):
   count=uc.reg_read(UC_X86_REG_RCX);registry.append(list(uc.mem_read(uc.reg_read(UC_X86_REG_RDX),count))) # execute actual original LinuxNV56 body
  elif pc==address('_nv052687rm'):
   if cache_active and cachefail:ret(0);return
   count=uc.reg_read(UC_X86_REG_RDI);assert count<=4096
   value=DATA+0x200000+next_allocation*8192;next_allocation+=1;allocated.append(value);uc.mem_write(value,bytes(8192));ret(value)
  elif pc==address('_nv052701rm'):freed.append(uc.reg_read(UC_X86_REG_RDI));ret(0)
  elif pc==address('_nv052695rm'):
   count=uc.reg_read(UC_X86_REG_RCX);dst=uc.reg_read(UC_X86_REG_RDI);uc.mem_write(dst,bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RDX),count)));ret(dst)
  elif pc==address('_nv052705rm'):
   dst=uc.reg_read(UC_X86_REG_RDI);uc.mem_write(dst,bytes([uc.reg_read(UC_X86_REG_RSI)&255])*uc.reg_read(UC_X86_REG_RDX));ret(dst)
  elif pc in (address('_nv049086rm'),address('_nv005245rm')):ret(DATA)
  elif pc in log_pcs:ret(0)
  elif pc==address('_nv052743rm'):assert not cachelocked;cachelocked=True;ret(0)
  elif pc==address('_nv052747rm'):assert cachelocked;cachelocked=False;ret(0)
  elif pc==address('_nv043694rm'):
   fwtrace.append(1);fwsize=uc.reg_read(UC_X86_REG_RDX)
   if fwfail==1:ret(0x51)
   else:w64(uc.reg_read(UC_X86_REG_RDI),descriptor);ret(0)
  elif pc==address('_nv043691rm'):fwtrace.append(2);assert int.from_bytes(uc.mem_read(descriptor+0xa0,4),'little')==61;ret(0x51 if fwfail==2 else 0)
  elif pc==address('_nv043741rm'):
   fwtrace.append(3)
   if fwfail==3:ret(0x1f)
   else:w64(uc.reg_read(UC_X86_REG_R9),target);rsp=uc.reg_read(UC_X86_REG_RSP);w64(int.from_bytes(uc.mem_read(rsp+8,8),'little'),0x1234);ret(0)
  elif pc==address('_nv043775rm'):fwtrace.append(5);ret(0)
  elif pc==address('_nv043704rm'):fwtrace.append(6);ret(0)
  elif pc==address('_nv043699rm'):fwtrace.append(7);ret(0)
 uc.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8],args):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=3000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 def image(spec):
  bit,existing,patch,good,platform,managed,source,cache_fail,fw_fail,owners,field,prelist,declared=spec
  data=bytearray(4096)
  struct.pack_into('<H',data,0,0xaa55);data[2]=2;struct.pack_into('<H',data,0x18,0x40);struct.pack_into('<II',data,0x40,0x52494350,0x1db510de);data[0x4f]=3;struct.pack_into('<H',data,0x50,4);data[0x55]=0x80
  if bit:
   data[128:140]=bytes([0xff,0xb8,0x42,0x49,0x54,0,0,0,12,8,2,0]);data[139]=(-sum(data[128:139]))&255
   struct.pack_into('<BBHI',data,140,ord('B'),2 if patch else 1,28,256);struct.pack_into('<BBHI',data,148,ord('i'),1,11,384);struct.pack_into('<I',data,256,0x12340001);struct.pack_into('<I',data,384,0x12340002)
  struct.pack_into('<H',data,0x36,0x1a0);data[0x1a0:0x1a4]=bytes([0x40,23,5,8]);struct.pack_into('<I',data,0x1a6,0x4edcbdcb)
  if patch:
   struct.pack_into('<H',data,282,1024);data[1024:1040]=bytes([1,2,3,4,5,6,7,8])+struct.pack('<II',0xaabbccdd,0x12345678)
   data[1040:1046]=bytes([1,13,0,1,3,0]);struct.pack_into('<IIBHBBB',data,1046,0,5,2,0,0,0,0);data[1060:1065]=bytes([32,3,0xde,0xad,0xbe])
  if patch==2:struct.pack_into('<I',data,0x1a6,0x12345678)
  if patch==3:struct.pack_into('<I',data,384,0x99990002)
  if bit==2:struct.pack_into('<H',data,0,0x1234)
  data[2048:2052]=bytes([0xab,0xcd,0xef,0x12])
  data[2047]=(-sum(data[:2047])+(0 if good else 1))&255
  return data
 base=[1,0,0,1,0,1,7,0,0,0,0,0,2048];specs=[base.copy()]
 for i,vals in [(0,[0,2]),(1,[128,99]),(2,[1,2,3]),(3,[0]),(4,[1]),(5,[0]),(6,[0,9]),(7,[1]),(8,[1,2,3]),(9,[32]),(10,[0x10,0x20,0x30]),(11,[1]),(12,[2049,2050,2051])]:
  for v in vals:c=base.copy();c[i]=v;specs.append(c)
 for fw in [0,1,2,3]:c=base.copy();c[2]=1;c[8]=fw;specs.append(c)
 rows=[]
 for spec in specs:
  data=image(spec);uc.mem_write(DATA,bytes(0x400000));uc.mem_write(BSS,bytes(0x10000));w64(BSS+0x8898,1);allocated.clear();next_allocation=0;freed.clear();stages.clear();registry.clear();statuses.clear();fwtrace.clear();cache_active=False;cachefail=False;fwfail=0
  for owner in range(1,spec[9]+1):
   w64(DATA+0x100,0);uc.mem_write(DATA+0x200,bytes(8));call('_nv059881rm',[DATA+0x100,DATA+0x200,8,0,owner])
  uc.mem_write(temporary,bytes(data));w64(DATA+0x20c8,vbios);w64(DATA+0x20d0,dcb);w32(DATA+0xcec,0x1db510de);w64(DATA+0xd70,999);w32(DATA+0x530c,spec[10]);uc.mem_write(DATA+0x92b,bytes([spec[4]]));uc.mem_write(DATA+0x994,bytes([spec[5]]));w64(vbios+0x118,address('_nv059939rm'));w64(vbios+0x168,address('_nv060195rm'));w64(vbios+0x260,address('_nv059886rm'));w32(vbios+0x2f8,spec[1]);uc.mem_write(vbios+0x1248,b'\x34');w32(vbios+0x510,0xaabbccdd);w32(dcb+0x17c,0x11223344);w64(dcb+0xf8,dcb);uc.mem_write(method+0x10,struct.pack('<H',35));uc.mem_write(method+0x110,struct.pack('<H',2));call('_nv005958rm',[dcb,method]);call('_nv005815rm',[dcb,method+0x100,method])
  if spec[11]:w64(vbios+0xfd0,DATA+0x50000);uc.mem_write(DATA+0x50000,struct.pack('<IIIB3xQ',0,512,0,0,0))
  allocated.clear();freed.clear();stages.clear();registry.clear();statuses.clear();fwtrace.clear();cache_active=False;cachefail=bool(spec[7]);fwfail=spec[8]
  frame=STACK+0x8000;w64(frame+0x30,temporary);w32(frame+0x1c,spec[12]);w64(frame+0x10,vbios+0xfdc);uc.mem_write(vbios+0xfdc,bytes([spec[6]]));uc.reg_write(UC_X86_REG_RBP,frame);uc.reg_write(UC_X86_REG_RSP,STACK+0xf000)
  for i in range(5):w64(STACK+0xf000+i*8,0)
  w64(STACK+0xf028,STOP);uc.reg_write(UC_X86_REG_R12,DATA);uc.reg_write(UC_X86_REG_R13,vbios)
  try:uc.emu_start(TEXT+(0x63cd770-0x616f810),STOP,count=3000000)
  except Exception:print('failed',spec,hex(uc.reg_read(UC_X86_REG_RIP)));raise
  assert uc.reg_read(UC_X86_REG_RIP)==STOP,spec
  def u32(a):return int.from_bytes(uc.mem_read(a,4),'little')
  def digest(bs):
   v=0xcbf29ce484222325
   for x in bs:v=((v^x)*0x100000001b3)&0xffffffffffffffff
   return v
  ptr=int.from_bytes(uc.mem_read(vbios+0x2e8,8),'little');count=u32(BSS+0x8ba0);pub=ptr not in [0,temporary];fwptr=int.from_bytes(uc.mem_read(vbios+0x1720,8),'little')
  rows.append(dict(spec=spec,status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff,declared=u32(vbios+0x2f0),bit=u32(vbios+0x2f8),primary=u32(vbios+0x510),dcb=u32(dcb+0x17c),fd8=u32(vbios+0xfd8),diagnostic=uc.mem_read(vbios+0x1248,1)[0],checksum=u32(vbios+0x2f4),size=u32(vbios+0x124c),primary_size=u32(vbios+0x1250),digest=digest(bytes(uc.mem_read(temporary,4096))),published=pub,cache_count=count,cache_owners=u32(BSS+0x8da8),fw=bool(fwptr),fw_digest=digest(bytes(uc.mem_read(target,u32(vbios+0x2f0)))) if fwptr else 0,statuses=dict(statuses),registry_count=len(registry),registry_digest=digest(bytes(registry[0])) if registry else 0,freed_temp=temporary in freed,stages=list(stages),fwtrace=list(fwtrace)))
 assert all(c['freed_temp'] for c in rows)
 lines=['// Actual original selected-candidate constructor tail and transitive CPU algorithms.','const TAIL_CASES: &[Case] = &[']
 for c in rows:
  lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', declared: '+str(c['declared'])+', bit: '+str(c['bit'])+', primary: '+str(c['primary'])+', dcb: '+str(c['dcb'])+', fd8: '+str(c['fd8'])+', diagnostic: '+str(c['diagnostic'])+', checksum: '+str(c['checksum'])+', size: '+str(c['size'])+', primary_size: '+str(c['primary_size'])+', digest: '+str(c['digest'])+', published: '+str(c['published']).lower()+', cache_count: '+str(c['cache_count'])+', cache_owners: '+str(c['cache_owners'])+', fw: '+str(c['fw']).lower()+', fw_digest: '+str(c['fw_digest'])+', parse: '+str(c['statuses'].get('parse',0xffffffff))+', normalized: '+str(c['statuses'].get('normalize',0xffffffff))+', transform: '+str(c['statuses'].get('transform',0xffffffff))+', dcb_status: '+str(c['statuses'].get('dcb',0xffffffff))+', registry_count: '+str(c['registry_count'])+', registry_digest: '+str(c['registry_digest'])+' },')
 lines.append('];')
 vector_path=R/'src/nvidia/src/gpu/rom_tail_vectors.rs'
 generated=('\n'.join(lines)+'\n').encode('utf-8')
 matches=vector_path.is_file() and vector_path.read_bytes()==generated
 if not args.check:vector_path.write_bytes(generated)
 (R/'reports/gpu-pf-rom-tail-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,cases=len(rows),rows=rows,limits=['Source-selection prefix not executed; enters exact original063cd770 with owned temporary and frame contract','Pure memory allocation/copy/free/zero, cache serialization, registry call-argument observation with actual LinuxNV56 leaf execution and NVOC ancestor identity intercepted','Actual original parser/BIT/transform/DCB binding/cache/global BSS/FW wrapper execute; FW descriptor narrow OS leaves supplied','No native/physicalGPU execution']),indent=2)+'\n');print(len(rows),'whole selected-candidate tail cases')
 if args.check:
  if not matches:raise SystemExit('Generated Rust vectors differ: '+str(vector_path)+'; rerun without --check to regenerate')
  print('Rust vectors match:',vector_path.relative_to(R))
