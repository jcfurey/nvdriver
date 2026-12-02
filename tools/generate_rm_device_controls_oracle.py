#!/usr/bin/env python3
"""Exact580 Device cuInit control instructions in isolated RAM, no GPU/native calls."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
R=Path(__file__).resolve().parents[1];parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;DATA=0x30000000;STACK=0x40000000;RODATA=0x50000000;STOP=0x60000000;BSS=0x70000000
names=['_nv022229rm','_nv013913rm','_nv039407rm','_nv022202rm','_nv030463rm','_nv046884rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());rodata=e.get_section_by_name('.rodata').data();tx=e.get_section_index('.text');rd=e.get_section_index('.rodata');bs=e.get_section_index('.bss');spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names]
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  sym=symbols[rel['r_info_sym']];assert sym['st_shndx'] in (tx,rd,bs),(sym.name,sym['st_shndx'])
  value=({tx:TEXT,rd:RODATA,bs:BSS}[sym['st_shndx']])+sym['st_value']+rel['r_addend']
  if rel['r_info_type']==2:value-=TEXT+off
  else:assert rel['r_info_type']==11
  struct.pack_into('<i',text,off,value)
 uc=Uc(UC_ARCH_X86,UC_MODE_64);uc.mem_map(TEXT,(len(text)+4095)&~4095);uc.mem_write(TEXT,bytes(text));uc.mem_map(RODATA,(len(rodata)+4095)&~4095);uc.mem_write(RODATA,rodata);uc.mem_map(DATA,0x100000);uc.mem_map(STACK,0x10000);uc.mem_map(STOP,4096);uc.mem_map(BSS,0x10000)
 address=lambda n:TEXT+syms[n]['st_value']
 def w32(a,v):uc.mem_write(a,struct.pack('<I',v))
 def w64(a,v):uc.mem_write(a,struct.pack('<Q',v))
 def ret(value):
  rsp=uc.reg_read(UC_X86_REG_RSP);rip=int.from_bytes(uc.mem_read(rsp,8),'little');uc.reg_write(UC_X86_REG_RAX,value);uc.reg_write(UC_X86_REG_RSP,rsp+8);uc.reg_write(UC_X86_REG_RIP,rip)
 logs={address(n) for n in ['_nv047869rm','_nv047868rm','_nv046745rm']}
 def hook(uc,pc,size,user):
  if pc==address('_nv052687rm'):
   allocs.append(uc.reg_read(UC_X86_REG_RDI));ret(0 if len(allocs)==fail_alloc else DATA+0x60000+(len(allocs)-1)*0x1000)
  elif pc==address('_nv052701rm'):frees.append(uc.reg_read(UC_X86_REG_RDI));ret(0)
  elif pc==address('_nv049788rm'):
   queries.append(uc.reg_read(UC_X86_REG_RCX));dest=uc.reg_read(UC_X86_REG_RDX);uc.mem_write(dest,query_text+b'\0');ret(query_status)
  elif pc==address('_nv054248rm'):ret(api)
  elif pc in logs or pc in [address('_nv031390rm'),address('_nv031478rm')]:ret(0)
  elif pc==address('_nv052705rm'):
   uc.mem_write(uc.reg_read(UC_X86_REG_RDI),bytes([uc.reg_read(UC_X86_REG_RSI)&255])*uc.reg_read(UC_X86_REG_RDX));ret(0)
  elif pc==address('_nv052695rm'):
   dest=uc.reg_read(UC_X86_REG_RDI);uc.mem_write(dest,bytes(uc.mem_read(uc.reg_read(UC_X86_REG_RDX),uc.reg_read(UC_X86_REG_RCX))));ret(dest)
 uc.hook_add(UC_HOOK_CODE,hook)
 def call(name,params):
  for reg,value in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],params):uc.reg_write(reg,value)
  uc.reg_write(UC_X86_REG_RSP,STACK+0xffe8);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);w64(STACK+0xffe8,STOP);uc.emu_start(address(name),STOP,count=2000000);assert uc.reg_read(UC_X86_REG_RIP)==STOP;return uc.reg_read(UC_X86_REG_RAX)&0xffffffff
 device=DATA+0x10000;gpu_res=DATA+0x11000;output=DATA+0x12000;bus=DATA+0x13000;sys=DATA+0x14000;cl=DATA+0x15000;rows_at=DATA+0x40000;supp_at=DATA+0x50000
 api=True;hosts=[];allocs=[];frees=[];queries=[];fail_alloc=0;query_text=b'';query_status=0
 for present in [0,1]:
  for coherent in [0,1]:
   for vendor in [0,0x10de,0x8086]:
    for chip in [0x7ff,0x800,0x807,0x808,0xffff]:
     for br04 in [0,1]:
      uc.mem_write(DATA,bytes(0x70000));w64(BSS+syms['_nv029075rm']['st_value'],sys);w64(sys+0x208,cl);w64(device+0x128,gpu_res);w64(gpu_res+0xe0,DATA);w32(DATA+0xcac,32);w64(DATA+0x1f80,bus if present else 0);uc.mem_write(cl+0x6a,bytes([coherent]));uc.mem_write(cl+0xa8,struct.pack('<HH',chip,vendor));uc.mem_write(DATA+0x93f,bytes([br04]));uc.mem_write(output,b'\xa5\x5a\xff')
      status=call('_nv022229rm',[device,output]);hosts.append(dict(spec=[present,coherent,vendor,chip,br04],status=status,out=list(uc.mem_read(output,3))))
 def digest(data):
  result=0xcbf29ce484222325
  for byte in data:result=((result^byte)*0x100000001b3)&0xffffffffffffffff
  return result
 classes=[]
 for count in [0,1,2,10,200,201,240]:
  for pattern in [0,1,2]:
   for suppressed in [0,1,2]:
    for api in [0,1]:
     rows=[[(i+1 if pattern==0 else i//2+1 if pattern==1 else i%7),i%5] for i in range(count)];ids=[[],[1,3,5],[0,2,4,6]][suppressed]
     uc.mem_write(DATA,bytes(0x70000));w64(device+0x128,gpu_res);w64(gpu_res+0xe0,DATA);w64(DATA+0xdc8,rows_at);w32(DATA+0xdd8,count);uc.mem_write(DATA+0xddc,b'\x01');w64(DATA+0xdd0,supp_at if ids else 0);uc.mem_write(supp_at,struct.pack('<'+'I'*(len(ids)+1),len(ids)+1,*ids));
     if rows:uc.mem_write(rows_at,b''.join(struct.pack('<II',*row) for row in rows))
     uc.mem_write(output,bytes([0xa5])*804);status=call('_nv022202rm',[device,output]);data=uc.mem_read(output,804);classes.append(dict(spec=[count,pattern,suppressed,api],status=status,count=int.from_bytes(data[:4],'little'),digest=digest(data)))
 caches=[]
 for text_value in [b'',b'2080',b'0x2080',b'  c36f, 2080 ',b'xyz',b'fffffffff;1',b'80 80 2080',b'!A!B!C!',b'1'*255,b'1 '*127+b'!']:
  for query_status in [0,0xffff,0x56]:
   for fail_alloc in [0,1,2]:
    uc.mem_write(DATA,bytes(0x70000));w64(device+0x128,gpu_res);w64(gpu_res+0xe0,DATA);w64(DATA+0xdc8,rows_at);w32(DATA+0xdd8,0);query_text=text_value;allocs=[];frees=[];queries=[];uc.mem_write(output,bytes([0xa5])*804);api=True
    status=call('_nv022202rm',[device,output]);ptr=int.from_bytes(uc.mem_read(DATA+0xdd0,8),'little');values=[]
    if ptr:
     count=int.from_bytes(uc.mem_read(ptr,4),'little');assert 1<=count<=129;values=list(struct.unpack('<'+'I'*(count-1),uc.mem_read(ptr+4,(count-1)*4)))
    first_allocs=allocs.copy();first_frees=frees.copy();first_queries=len(queries);status2=call('_nv022202rm',[device,output]);assert status==status2 and allocs==first_allocs and len(queries)==first_queries
    caches.append(dict(text=text_value.decode(),query_status=query_status,fail_alloc=fail_alloc,status=status,initialized=uc.mem_read(DATA+0xddc,1)[0],values=values,allocs=allocs,free_count=len(frees),queries=len(queries)))
 lines=['// Actual580 022229/013913/039407 and022202/030463 cached-registry execution.','const HOST_CASES: &[HostCase] = &[']
 for c in hosts:lines.append('HostCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', out: '+str(c['out'])+' },')
 lines+= ['];','const CLASS_CASES: &[ClassCase] = &[']
 for c in classes:lines.append('ClassCase { spec: '+str(c['spec'])+', status: '+str(c['status'])+', count: '+str(c['count'])+', digest: '+str(c['digest'])+' },')
 lines+= ['];','const CACHE_CASES: &[CacheCase] = &[']
 for c in caches:lines.append('CacheCase { text: '+json.dumps(c['text'])+', query_status: '+str(c['query_status'])+', fail_alloc: '+str(c['fail_alloc'])+', values: &'+str(c['values'])+', allocations: &'+str(c['allocs'])+', frees: '+str(c['free_count'])+', queries: '+str(c['queries'])+' },')
 lines.append('];');generated=('\n'.join(lines)+'\n').encode();path=R/'src/nvidia/kernel/rm_device_control_vectors.rs';matches=path.is_file() and path.read_bytes()==generated
 if not args.check:path.write_bytes(generated)
 (R/'reports/rm-device-controls-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,host_cases=len(hosts),class_cases=len(classes),hosts=hosts,classes=classes,cache_cases=len(caches),caches=caches,limits=['Isolated original instructions, no physical/native calls','Original uncached suppression algorithm/parser execute; allocation and registry-result services are narrowly scripted, never hardware','RM API lock predicate and single-member serialization/logs are narrow intercepted services; no captured class/cap constants']),indent=2)+'\n');print(len(hosts),'hostcaps and',len(classes),'classlist original cases')
 if args.check and not matches:raise SystemExit('Rust Device control vectors differ')
