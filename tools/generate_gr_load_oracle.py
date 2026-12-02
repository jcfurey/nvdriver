#!/usr/bin/env python3
"""Execute complete original033664; dependencies are explicit scripted services."""
import argparse,hashlib,json,struct,warnings
from pathlib import Path
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args()
R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());ro=e.get_section_by_name('.rodata').data();target=syms['_nv033664rm'];start=target['st_value'];end=start+target['st_size'];maps={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO};hooks={TEXT+syms[n]['st_value']:n for n in ['_nv033468rm','_nv033298rm','_nv027641rm','_nv033505rm','_nv047869rm','_nv046747rm']};undefined={}
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not start<=off<end:continue
  s=symbols[rel['r_info_sym']];kind=rel['r_info_type']
  if s['st_shndx'] in maps:address=maps[s['st_shndx']]+s['st_value']
  elif s['st_shndx']=='SHN_UNDEF':address=undefined.setdefault(s.name,STUB+0x100+len(undefined)*16);hooks[address]=s.name
  else:raise AssertionError((s.name,s['st_shndx']))
  value=address+rel['r_addend']-(TEXT+off) if kind in (2,4) else address+rel['r_addend']
  if kind==1:struct.pack_into('<Q',text,off,value)
  elif kind in (2,4,10,11):struct.pack_into('<I',text,off,value&0xffffffff)
  else:raise AssertionError(kind)
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,len(text)),(RO,len(ro)),(DATA,0x10000),(STACK,0x10000),(STUB,4096),(STOP,4096)]:uc.mem_map(base,(size+4095)&~4095)
uc.mem_write(TEXT,bytes(text));uc.mem_write(RO,ro)
GPU=DATA;GR=DATA+0x1000;REG=DATA+0x7000;RVT=DATA+0x7100;F0=DATA+0x8000;F1=DATA+0x8100;FVT=DATA+0x8200;DEADLINE=DATA+0x9000
for i,name in enumerate(['read','write','query','falcon80','method1428','method1438']):hooks[STUB+0x200+i*16]=name

def put(a,v,n=8):uc.mem_write(a,v.to_bytes(n,'little'))
def ret(v=0):
 sp=uc.reg_read(UC_X86_REG_RSP);dest=int.from_bytes(uc.mem_read(sp,8),'little');uc.reg_write(UC_X86_REG_RAX,v);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,dest)
def on_code(emu,address,size,user):
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if name is None:return
 if name.startswith('__x86_indirect_thunk_'):
  emu.reg_write(UC_X86_REG_RIP,emu.reg_read(globals()['UC_X86_REG_'+name.split('_')[-1].upper()]));return
 a=[emu.reg_read(r)for r in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX]]
 if name=='read':assert a[:2]==[REG,0x400500];events.append((0,control));ret(control)
 elif name=='write':assert a[:2]==[REG,0x400500];events.append((1,a[2]));ret()
 elif name=='_nv033468rm':assert a[:2]==[GPU,GR];events.append((2,0));ret()
 elif name=='_nv033298rm':assert a==[GPU,GR,DEADLINE,1];events.append((3,1));ret(status)
 elif name=='_nv047869rm':assert a[:3]==[0xe474f82,0x2e51000,status];events.append((4,status));ret()
 elif name=='_nv046747rm':assert a[:2]==[status,0x2e5];events.append((5,0x2e5));ret()
 elif name=='_nv027641rm':assert a[:2]==[GPU,F0];events.append((6,0));ret()
 elif name=='query':assert a[:2]==[GPU,GR];events.append((7,query));ret(query)
 elif name=='falcon80':assert a[0]==GPU;events.append((8,0));ret()
 elif name=='_nv033505rm':assert a[:2]==[GPU,GR];events.append((9,0));ret()
 elif name=='method1428':assert a[:3]==[GPU,GR,flags];events.append((10,flags));ret()
 elif name=='method1438':assert a[:3]==[GPU,GR,flags];events.append((11,flags));ret()
 else:raise AssertionError((name,a))
uc.hook_add(UC_HOOK_CODE,on_code);rows=[]
for mask in range(16):
 for flags in [0,4,5,0xffffffff]:
  for query in [0,1,99]:
   for status in [0,0x1e,0x40]:
    case=len(rows);control=(case*0x9e3779b9+0x12345678)&0xffffffff;initial=case&1;events=[];uc.mem_write(DATA,bytes(0x10000));uc.mem_write(STACK,bytes(0x10000));put(GR+0x17a8,REG);put(REG,RVT);put(RVT+0x28,STUB+0x200);put(RVT+0x40,STUB+0x210);put(GR+0xc78,STUB+0x220);put(GR+0x15e8,F0);put(GR+0x15f0,F1);put(F1+0x80,STUB+0x230);put(GR+0x1428,STUB+0x240);put(GR+0x1438,STUB+0x250)
    for bit,offset in enumerate([0x15ab,0x1595,0x15d3,0x15e5]):put(GR+offset,(mask>>bit)&1,1)
    put(GR+0x1591,initial,1);put(STACK+0xfff8,STOP)
    for reg,value in [(UC_X86_REG_RDI,GPU),(UC_X86_REG_RSI,GR),(UC_X86_REG_RDX,DEADLINE),(UC_X86_REG_RCX,flags),(UC_X86_REG_RSP,STACK+0xfff8)]:uc.reg_write(reg,value)
    try:uc.emu_start(TEXT+start,STOP,count=10000)
    except Exception:
     print('failed',case,events,'rip',hex(uc.reg_read(UC_X86_REG_RIP)),'rax',hex(uc.reg_read(UC_X86_REG_RAX)),flush=True);raise
    assert uc.reg_read(UC_X86_REG_RIP)==STOP;actual_status=uc.reg_read(UC_X86_REG_RAX)&0xffffffff;assert actual_status==status
    rows.append((mask,flags,query,status,control,initial,int.from_bytes(uc.mem_read(GR+0x1591,1),'little'),events))
code='// Complete original033664; GR/Falcon/diagnostic leaves scripted.\n#[rustfmt::skip]\nconst ORIGINAL_CASES:&[Case]=&[\n'+''.join('Case{mask:%d,flags:%d,query:%d,status:%d,control:%d,initial:%s,final_byte:%s,events:&[%s]},\n'%(m,f,q,s,c,str(bool(i)).lower(),str(bool(o)).lower(),','.join('(%d,%d)'%tuple(event)for event in ev))for m,f,q,s,c,i,o,ev in rows)+'];\n';dest=R/'src/nvidia/tests/data/gr_load_vectors.rs'
if options.check:assert dest.read_text()==code
else:dest.write_text(code)
(R/'reports/native-gr-load-original.json').write_text(json.dumps({'scope':'Complete original033664 in Unicorn privateRAM; all child services scripted; no GPU access or originalchildimplementation equivalence claimed.','artifact_sha256':SHA,'original_executions':len(rows),'actual_function':'_nv033664rm','events':{0:'read400500',1:'write400500',2:'033468',3:'033298_initialize1',4:'047869_error',5:'046747_error',6:'027641',7:'selectedc78_query',8:'Falcon80',9:'033505',10:'selected1428',11:'selected1438'},'REA_records':'reports/native-gr-load-rea/index.json','rust_vectors_sha256':hashlib.sha256(code.encode()).hexdigest()},indent=2)+'\n')
print(len(rows),'complete original033664 executions')
