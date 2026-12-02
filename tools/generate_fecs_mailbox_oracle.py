#!/usr/bin/env python3
"""Whole031747 predicates and055403 poll; only explicit child services scripted."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1];P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
with P.open('rb')as f:
 e=ELFFile(f);ss=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in ss};text=bytearray(e.get_section_by_name('.text').data());ro=e.get_section_by_name('.rodata').data();parts=['_nv031747rm','_nv055403rm','_nv033685rm'];spans=[(syms[n]['st_value'],syms[n]['st_value']+syms[n]['st_size'])for n in parts];maps={e.get_section_index('.text'):TEXT,e.get_section_index('.rodata'):RO};hooks={TEXT+syms[n]['st_value']:n for n in ['_nv059492rm','_nv059509rm','_nv059505rm','_nv033180rm','_nv049819rm','_nv027616rm','_nv047869rm','_nv029329rm','_nv042890rm','_nv042848rm','_nv046745rm']};undefined={}
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<b for a,b in spans):continue
  s=ss[rel['r_info_sym']];kind=rel['r_info_type']
  if s['st_shndx']in maps:target=maps[s['st_shndx']]+s['st_value']
  elif s['st_shndx']=='SHN_UNDEF':target=undefined.setdefault(s.name,STUB+0x100+len(undefined)*16);hooks[target]=s.name
  else:raise AssertionError((s.name,s['st_shndx']))
  value=target+rel['r_addend']-(TEXT+off)if kind in(2,4)else target+rel['r_addend']
  if kind==1:struct.pack_into('<Q',text,off,value)
  elif kind in(2,4,10,11):struct.pack_into('<I',text,off,value&0xffffffff)
  else:raise AssertionError(kind)
uc=Uc(UC_ARCH_X86,UC_MODE_64)
for base,size in [(TEXT,len(text)),(RO,len(ro)),(DATA,0x40000),(STACK,0x20000),(STUB,4096),(STOP,4096)]:uc.mem_map(base,(size+4095)&~4095)
uc.mem_write(TEXT,bytes(text));uc.mem_write(RO,ro)
GPU=DATA;GR=DATA+0x10000;REG=DATA+0x20000;VT=DATA+0x21000;OUT=DATA+0x22000
hooks[STUB+0x200]='read';hooks[STUB+0x210]='gr_failure';hooks[STUB+0x220]='write'
mode='wait';prefix=[];CONTEXT=DATA+0x23000;LPWR=DATA+0x24000;CACHE=DATA+0x27000;CTXOWNER=DATA+0x28000
def put(a,v,n=8):uc.mem_write(a,v.to_bytes(n,'little'))
def ret(v=0):
 sp=uc.reg_read(UC_X86_REG_RSP);dest=int.from_bytes(uc.mem_read(sp,8),'little');uc.reg_write(UC_X86_REG_RAX,v);uc.reg_write(UC_X86_REG_RSP,sp+8);uc.reg_write(UC_X86_REG_RIP,dest)
def on_code(emu,address,size,user):
 global read_cursor,tick_cursor,entry,invalid_side
 if address==STOP:emu.emu_stop();return
 name=hooks.get(address)
 if name is None:
  assert any(TEXT+a<=address<TEXT+b for a,b in spans),hex(address)
  return
 if name.startswith('__x86_indirect_thunk_'):emu.reg_write(UC_X86_REG_RIP,emu.reg_read(globals()['UC_X86_REG_'+name.split('_')[-1].upper()]));return
 a=[emu.reg_read(r)for r in [UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9]]
 if name=='write':assert a[0]==REG;events.append((12,a[1],a[2]));ret();return
 if name=='_nv029329rm':assert mode=='submit' and a[:2]==[CTXOWNER,0x18];prefix.append((0,0));ret(CONTEXT);return
 if name=='_nv042890rm':assert mode=='submit' and a[:2]==[GPU,CACHE] and a[2]in[0,4];prefix.append((3,a[2]));ret(bool(profile&(8 if a[2]==0 else 16)));return
 if name=='_nv042848rm':assert mode=='submit' and a[:2]==[GPU,CACHE] and a[2]in[0,4];prefix.append((4,a[2]));ret();return
 if name=='_nv046745rm':assert mode=='submit' and a[0]==0x1191;prefix.append((2,a[0]));ret();return
 if mode=='submit' and name=='_nv047869rm':assert a[:2]==[0xe65e4fc,0x11910000];prefix.append((1,a[1]));ret();return
 if name=='read':
  assert a[:2]==[REG,0x409800+mailbox*4];value=reads[min(read_cursor,len(reads)-1)];read_cursor+=1;events.append((2,a[1],value));ret(value)
 elif name=='_nv059492rm':assert a[0]==GPU;events.append((0,reset_status,0));ret(reset_status)
 elif name=='_nv059509rm':
  assert a[0]==GPU+0x1e08;entry=a[1];events.append((1,a[2]&0xffffffff,a[3]&0xffffffff));ret()
 elif name=='_nv059505rm':
  assert a[:3]==[GPU+0x1e08,entry,0x43b];value=ticks[min(tick_cursor,len(ticks)-1)];tick_cursor+=1;events.append((4,value,0));ret(value)
 elif name=='_nv033180rm':assert a[:3]==[GPU,GR,0];events.append((5,0,0));ret()
 elif name=='_nv049819rm':events.append((6,0,0));ret()
 elif name=='_nv027616rm':assert a[:2]==[GPU,GR]and a[2]in[0x3000000,0x4000000]and a[3]==fvalue;events.append((7,a[2],a[3]));ret()
 elif name=='gr_failure':assert a[:2]==[GPU,GR];events.append((8,0,0));ret()
 elif name=='_nv047869rm':
  if a[0]==0xe65e4fc:
   assert a[1]in[0xb1e1000,0xb4f1000];invalid_side=1 if a[1]==0xb1e1000 else 2;events.append((3,invalid_side,a[2]));ret()
  elif a[0]==0xe3b5d95:
   assert a[2]==0x1234
   if a[1]==0x4511000:events.append((9,0x65,0))
   else:assert a[1]==0x45a1110 and a[3]==mailbox;events.append((9,a[3],a[4]))
   ret()
  else:raise AssertionError(a)
 else:raise AssertionError((name,a))
uc.hook_add(UC_HOOK_CODE,on_code)
def setup():
 global read_cursor,tick_cursor,events,entry,invalid_side
 read_cursor=0;tick_cursor=0;events=[];entry=0;invalid_side=0;uc.mem_write(DATA,bytes(0x40000));uc.mem_write(STACK,bytes(0x20000));put(GR+0x17a8,REG);put(REG,VT);put(VT+0x28,STUB+0x200);put(VT+0x40,STUB+0x220);put(GR+0x530,STUB+0x210);put(GPU+0xc9c,0x1234,4);put(OUT,0xaabbccdd,4);put(STACK+0x1fff8,STOP);uc.reg_write(UC_X86_REG_RBP,STACK+0x8000);uc.reg_write(UC_X86_REG_RSP,STACK+0x1fff8)
def run(name,args,stack_args):
 for reg,v in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9],args):uc.reg_write(reg,v)
 for i,v in enumerate(stack_args):put(STACK+0x20000+i*8,v)
 uc.emu_start(TEXT+syms[name]['st_value'],STOP,count=100000);assert uc.reg_read(UC_X86_REG_RIP)==STOP
 return uc.reg_read(UC_X86_REG_RAX)&0xffffffff,int.from_bytes(uc.mem_read(OUT,4),'little')
# Stack arguments live just beyond the return address, with enough mapped space.
# The mapped stack region above is extended for those actual SysV arguments.
uc.mem_map(STACK+0x20000,4096)
probes=[];mailbox=3;reset_status=0;ticks=[0x65]
for value in [0,1,2,7,0x80000000,0xfffffffe,0xffffffff]:
 for sop in [0,1,2,3,4,5,6,0xffffffff]:
  for fop in [0,1,2,3,4,5,6,0xffffffff]:
   for svalue,fvalue in [(0,0),(1,1),(3,4),(0x80000000,0x7fffffff),(0xffffffff,0xffffffff)]:
    reads=[value];setup();status,out=run('_nv031747rm',[GPU,GR,mailbox,OUT,sop,svalue],[fop,fvalue]);assert out==value and read_cursor==1;probes.append((value,sop,svalue,fop,fvalue,status,invalid_side))
scenarios=[([0x1234],[0],0,0),([0,0x1234],[0],0,0),([0,0xdead],[0],0,0),([0],[0x65],0,0),([0,0x1234],[0x65],0,0),([0,0xdead],[0x65],0,0),([0],[0],99,0),([0],[0],0,99),([0x1234],[0],0,99),([0,0,0],[0x40,0x65],0,0)];waits=[]
for scenario,(reads,ticks,sop,fop)in enumerate(scenarios):
 for mask in range(4):
  for interval in [1,0x1234,0xffffffff]:
   for extra in [0,1]:
    svalue=0x1234;fvalue=0xdead;mailbox=len(waits)%16;reset_status=0x40 if len(waits)&1 else 0;setup();put(GPU+0x90e,mask&1,1);put(GPU+0x4de2,(mask>>1)&1,1);put(GPU+0x1e18,interval,4);status,out=run('_nv055403rm',[GPU,GR,mailbox,OUT,sop,svalue],[fop,fvalue,extra]);waits.append((scenario,mask,interval,extra,mailbox,reset_status,status,out,events.copy()))
submissions=[];mode='submit'
for method in [0,6,8,0x10,0x71,0x1006,0x1008,0xffffffff]:
 for clear in [0,1,15]:
  for profile in [0,1,3,7,15,31]:
   number=len(submissions);data=number*0x9e3779b9&0xffffffff;clearvalue=number^0x12345678;prefix=[];setup();put(GR+0x15f8,CTXOWNER);put(GPU+0x22c8,LPWR if profile&1 else 0);put(LPWR+0x11c0,CACHE if profile&2 else 0);put(LPWR+0x248,1,1);put(CONTEXT+4,1 if profile&4 else 0,4);run('_nv033685rm',[GPU,GR,method,data,clear,clearvalue],[]);submissions.append((method,data,clear,clearvalue,events.copy(),prefix.copy()))
text='// Actual complete031747 predicates and055403/031747 polls.\n#[rustfmt::skip]\nconst ORIGINAL_PROBES:&[(u32,u32,u32,u32,u32,u32,u32)]=&[\n'+''.join('('+','.join(map(str,row))+'),\n'for row in probes)+'];\n#[rustfmt::skip]\nconst ORIGINAL_WAITS:&[WaitCase]=&[\n'+''.join('WaitCase{scenario:%d,mask:%d,interval:%d,extra:%s,index:%d,reset:%d,status:%d,value:%d,events:&[%s]},\n'%(sc,mask,iv,str(bool(ex)).lower(),ix,rs,st,val,','.join('(%d,%d,%d)'%ev for ev in events))for sc,mask,iv,ex,ix,rs,st,val,events in waits)+'];\n';text+='#[rustfmt::skip]\nconst ORIGINAL_SUBMISSIONS:&[SubmitCase]=&[\n'+''.join('SubmitCase{method:%d,data:%d,clear:%d,clear_value:%d,writes:&[%s]},\n'%(m,d,c,cv,','.join('(%d,%d)'%(a,b)for _,a,b in ev))for m,d,c,cv,ev,prefix in submissions)+'];\n';dest=R/'src/nvidia/tests/data/fecs_mailbox_vectors.rs'
if options.check:assert dest.read_text()==text
else:dest.write_text(text)
(R/'reports/fecs-mailbox-original.json').write_text(json.dumps({'scope':'Complete031747 and055403+031747 in private Unicorn RAM. Registervalues, threadreset/timer/scheduling/optionalwork and failure-report services scripted; no GPU or actual timeout-provider execution. Complete033685 additionally executes scripted context/Lpwr query+flush/diagnostic services; Rust submit comparison covers register writes only, not implementation of its mandatory preparation provider.','artifact_sha256':SHA,'original_predicate_cases':len(probes),'original_wait_cases':len(waits),'original_submit_cases':len(submissions),'submit_scripted_prefix_traces':[p for *_,p in submissions],'REA_records':'reports/fecs-mailbox-rea/index.json','vectors_sha256':hashlib.sha256(text.encode()).hexdigest()},indent=2)+'\n');print(len(probes),'original predicates;',len(waits),'whole original polls;',len(submissions),'original submits')
