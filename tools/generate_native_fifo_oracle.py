#!/usr/bin/env python3
"""Selected original580 whole028300 RAMFC instructions, CPU RAM only."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
names=['_nv028300rm','_nv028351rm','_nv046870rm','_nv027933rm','_nv028012rm','_nv028001rm','_nv028010rm','_nv028020rm','_nv027984rm','_nv028157rm','_nv046872rm','_nv028021rm','_nv027994rm','_nv027974rm','_nv028017rm','_nv027965rm','_nv027999rm','_nv027931rm','_nv028023rm','_nv027989rm','_nv028007rm','_nv027997rm','_nv027986rm','_nv027968rm','_nv028292rm','_nv028203rm','_nv027684rm','_nv027749rm','_nv005912rm','_nv040207rm','_nv040204rm','_nv040437rm','_nv040265rm','_nv005970rm','_nv005971rm','_nv005972rm','_nv027830rm']
with P.open('rb') as f:
 e=ELFFile(f);symbols=list(e.get_section_by_name('.symtab').iter_symbols());syms={s.name:s for s in symbols};text=bytearray(e.get_section_by_name('.text').data());ro=e.get_section_by_name('.rodata').data();ti=e.get_section_index('.text');ri=e.get_section_index('.rodata');spans=[(syms[n]['st_value'],syms[n]['st_size']) for n in names];external={}
 for rel in e.get_section_by_name('.rela.text').iter_relocations():
  off=rel['r_offset']
  if not any(a<=off<a+size for a,size in spans):continue
  symbol=symbols[rel['r_info_sym']]
  if symbol['st_shndx']==ti:target=TEXT+symbol['st_value']
  elif symbol['st_shndx']==ri:target=RO+symbol['st_value']
  elif symbol['st_shndx']=='SHN_UNDEF':target=external.setdefault(symbol.name,STUB+0x100+16*len(external))
  else:raise AssertionError((symbol.name,symbol['st_shndx']))
  value=target+rel['r_addend'];kind=rel['r_info_type'];assert kind in(2,4,11)
  if kind in(2,4):value-=TEXT+off
  struct.pack_into('<i',text,off,value)
 u=Uc(UC_ARCH_X86,UC_MODE_64)
 for addr,size in [(TEXT,len(text)),(RO,len(ro)),(DATA,0x50000),(STACK,0x10000),(STUB,4096),(STOP,4096)]:u.mem_map(addr,(size+4095)&~4095)
 u.mem_write(TEXT,bytes(text));u.mem_write(RO,ro)
 address=lambda n:TEXT+syms[n]['st_value']
 def w32(a,v):u.mem_write(a,struct.pack('<I',v))
 def w64(a,v):u.mem_write(a,struct.pack('<Q',v))
 def ret(v):
  rsp=u.reg_read(UC_X86_REG_RSP);rip=int.from_bytes(u.mem_read(rsp,8),'little');u.reg_write(UC_X86_REG_RSP,rsp+8);u.reg_write(UC_X86_REG_RAX,v);u.reg_write(UC_X86_REG_RIP,rip)
 gpu=DATA;fifo=DATA+0x10000;channel=DATA+0x12000;resource=DATA+0x14000;group=DATA+0x16000;bus=DATA+0x18000;kfifo=DATA+0x1a000;image=DATA+0x20000;graphics=DATA+0x24000;methods=DATA+0x26000
 logs={address(n) for n in ['_nv047869rm','_nv046745rm','_nv046747rm']};inverse={v:k for k,v in external.items()}
 def hook(_,pc,size,user):
  if pc in inverse:
   name=inverse[pc];assert name.startswith('__x86_indirect_thunk_'),name;reg=globals()['UC_X86_REG_'+name.rsplit('_',1)[-1].upper()];u.reg_write(UC_X86_REG_RIP,u.reg_read(reg))
  elif pc in logs or pc==address('_nv031390rm'):ret(0)
  elif pc==address('_nv052705rm'):u.mem_write(u.reg_read(UC_X86_REG_RDI),bytes([u.reg_read(UC_X86_REG_RSI)&255])*u.reg_read(UC_X86_REG_RDX));ret(0)
  elif pc==address('_nv027715rm'):events.append(0);ret(timeslice)
  elif pc==address('_nv030608rm'):ret(kfifo)
  elif pc==STUB+0x10:events.append(1);ret(engine)
  elif pc==STUB+0x20:events.append(2);ret(flush)
  elif pc in [address('_nv052743rm'),address('_nv052747rm'),address('_nv043745rm')]:ret(0)
  elif pc==address('_nv040361rm'):ret(0)
  elif pc==address('_nv040209rm'):w64(u.reg_read(UC_X86_REG_R8),DATA+0x28000);ret(0)
  elif pc==address('_nv043721rm'):ret(dma_address)
  elif pc==address('_nv040815rm'):ret(aperture)
  elif pc==address('_nv031448rm'):ret(0)
  elif pc in [address('_nv005245rm'),address('_nv049086rm')]:ret(gpu)
  elif pc==address('_nv040349rm'):w32(u.reg_read(UC_X86_REG_RDX),9);ret(0)
  elif pc==address('_nv053907rm'):ret(raw_ccsr)
  elif pc==address('_nv053912rm'):writes.append([u.reg_read(UC_X86_REG_RCX),u.reg_read(UC_X86_REG_R8)&0xffffffff]);ret(0)
 u.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:u.reg_write(reg,0)
  for reg,v in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9],args):u.reg_write(reg,v)
  u.mem_write(STACK+0xff00,bytes(128));w64(STACK+0xff00,STOP);u.reg_write(UC_X86_REG_RSP,STACK+0xff00);u.reg_write(UC_X86_REG_RBP,STACK+0x8000);u.emu_start(address(name),STOP,count=100000);assert u.reg_read(UC_X86_REG_RIP)==STOP;return u.reg_read(UC_X86_REG_RAX)&0xffffffff
 slots={0x450:'_nv028351rm',0x430:'_nv028012rm',0x458:'_nv028001rm',0x468:'_nv028010rm',0x438:'_nv028020rm',0x440:'_nv027984rm',0x528:'_nv028021rm',0x448:'_nv027994rm',0x460:'_nv027974rm',0x530:'_nv028017rm',0x560:'_nv027965rm',0x590:'_nv027999rm',0x598:'_nv027931rm',0x5b0:'_nv028023rm',0x5b8:'_nv027989rm',0x470:'_nv028007rm',0x568:'_nv027997rm',0x728:'_nv027986rm',0x538:'_nv027968rm',0x5a0:'_nv028292rm'}
 def digest(data):
  x=0xcbf29ce484222325
  for b in data:x=((x^b)*0x100000001b3)&0xffffffffffffffff
  return x
 cases=[]
 for variant in range(32):
  for timeout in [0,1,1000,0xffffffff]:
   for failure in range(4):
    timeslice=[0,0x65,0,0][failure];engine=[0,0,0x31,0][failure];flush=[0,0,0,0x51][failure];events=[];u.mem_write(DATA,bytes(0x50000))
    for off,n in slots.items():w64(fifo+off,address(n))
    w64(bus+0x4a8,STUB+0x20);w64(kfifo+0x1b8,STUB+0x10);w64(gpu+0x1f80,bus);w64(channel+0x470,resource);w64(channel+0x398,group)
    entries=1<<(1+variant%20);base=0x1234500000+variant*0x10000;chid=(variant*127)&0xfff;veid=variant*2;mask=0 if variant%2 else variant;default=variant%12;method=0x123456780000+variant*0x1000
    w32(resource+0x274,chid);w32(resource+0x3a4,veid);w32(channel+0x160,mask);w32(gpu+0xcb0,default);w32(fifo+0x818,timeout);u.mem_write(channel+0x36c,bytes([variant&1]));u.mem_write(channel+0x3f8,bytes([(variant>>1)&1]));u.mem_write(channel+0x3f9,bytes([(variant>>2)&1]));w64(gpu+0x2328,graphics if variant&8 else 0);w32(graphics+0x84c,2 if variant&16 else 1)
    if variant%3:w64(group+0x198,methods);w64(methods,method)
    u.mem_write(image,bytes([0xa5])*4096);status=call('_nv028300rm',[gpu,fifo,channel,image,base,entries]);out=bytes(u.mem_read(image,4096));cases.append(dict(spec=[variant,timeout,failure],status=status,digest=digest(out),events=events,words=[int.from_bytes(out[i:i+4],'little') for i in [0x30,0x218,0x220,0x224]]))
 u.mem_write(DATA,bytes(0x50000));u.mem_write(DATA+0x2a000+16,struct.pack('<H',0x23));u.mem_write(DATA+0x2b000+16,struct.pack('<H',2));call('_nv005912rm',[kfifo,DATA+0x2a000,DATA+0x2b000])
 for setter in ['_nv005970rm','_nv005971rm','_nv005972rm']:call(setter,[fifo,DATA+0x2a000,DATA+0x2b000])
 assert int.from_bytes(u.mem_read(fifo+0x4a0,8),'little')==address('_nv027830rm')
 channel_capacity=call('_nv027830rm',[]);assert channel_capacity==2048
 selected={0x1c8:'_nv040265rm',0x1d0:'_nv040397rm',0x1d8:'_nv040437rm',0x2c8:'_nv040204rm',0x2d0:'_nv040207rm'}
 for off,name in selected.items():assert int.from_bytes(u.mem_read(kfifo+off,8),'little')==address(name),(off,name)
 operations=[]
 for chid in [0,7,2047,4095]:
  for raw_ccsr in [0,1,0x11,0xffffffff,0xa5a55a5a]:
   for enabled,name in [(True,'_nv040207rm'),(False,'_nv040204rm')]:
    u.mem_write(DATA,bytes(0x50000));w32(resource+0x274,chid);writes=[];call(name,[gpu,kfifo,resource]);assert len(writes)==1;operations.append([chid,raw_ccsr,int(enabled),*writes[0]])
 tokens=[]
 for chid in [0,7,2047,4095]:
  u.mem_write(DATA,bytes(0x50000));w32(resource+0x274,chid);status=call('_nv040265rm',[gpu,kfifo,resource,image]);token=int.from_bytes(u.mem_read(image,4),'little');assert status==0 and token==chid;writes=[];status=call('_nv040437rm',[gpu,kfifo,token]);assert status==0 and writes==[[0x810090,chid]];tokens.append([chid,token])
 bindings=[];commands=[];userds=[]
 for dma_address in [0,0x12345000,0x1234500000,0xfffffff000]:
  for aperture in [0,2,3]:
   for chid in [0,7,2047,4095]:
    writes=[];u.mem_write(DATA,bytes(0x50000));w64(channel+0x470,resource);w32(resource+0x274,chid);status=call('_nv027684rm',[gpu,fifo,channel]);assert status==0 and len(writes)==1
    bindings.append([dma_address,aperture,chid,*writes[0]])
   u.mem_write(DATA,bytes(0x50000));u.mem_write(image,bytes([0xa5])*32);call('_nv027749rm',[fifo,image,methods]);userds.append([dma_address,aperture,int.from_bytes(u.mem_read(image+8,4),'little'),int.from_bytes(u.mem_read(image+12,4),'little')])
   for runlist in [0,1,7,15]:
    for count in [0,1,2,65535]:
     writes=[];u.mem_write(DATA,bytes(0x50000));status=call('_nv028203rm',[gpu,fifo,dma_address>>12,aperture,runlist,count]);assert status==0 and len(writes)==2
     commands.append([dma_address,aperture,runlist,count,writes[0][1],writes[1][1]])
 lines=['// Whole original028300 selected RAMFC instructions, required OS/metadata leaves scripted.','const ORIGINAL_CHANNEL_CAPACITY:u32 = '+str(channel_capacity)+';','const CASES: &[Case] = &[']
 for c in cases:lines.append('Case { spec: '+str(c['spec'])+', status: '+str(c['status'])+', digest: '+str(c['digest'])+', events: &'+str(c['events'])+' },')
 lines+= ['];','const BINDINGS: &[(u64,u32,u32,u32,u32)] = &[']
 for c in bindings:lines.append('('+','.join(map(str,c))+'),')
 lines+= ['];','const COMMANDS: &[(u64,u32,u32,u32,u32,u32)] = &[']
 for c in commands:lines.append('('+','.join(map(str,c))+'),')
 lines+= ['];','const USERDS: &[(u64,u32,u32,u32)] = &[']
 for c in userds:lines.append('('+','.join(map(str,c))+'),')
 lines+= ['];','const OPERATIONS: &[(u32,u32,bool,u32,u32)] = &[']
 for chid,raw,enabled,reg,value in operations:lines.append('('+str(chid)+','+str(raw)+','+str(bool(enabled)).lower()+','+str(reg)+','+str(value)+'),')
 lines+= ['];','const TOKENS: &[(u32,u32)] = &[']
 for c in tokens:lines.append('('+','.join(map(str,c))+'),')
 lines.append('];');generated='\n'.join(lines)+'\n';path=R/'src/nvidia/src/fifo_vectors.rs'
 if options.check:
  if not path.exists()or path.read_text()!=generated:raise SystemExit('FIFO Rust vectors differ')
 else:path.write_text(generated)
 (R/'reports/native-fifo-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,selected_slots={hex(o):n for o,n in slots.items()},cases=cases,bindings=bindings,commands=commands,userds=userds,operations=operations,tokens=tokens,selected_kernel_fifo={hex(off):name for off,name in selected.items()},selected_channel_capacity=channel_capacity,scope='Whole original028300 and actual selected byte-mutating children; only timeslice-registration, engine-metadata lookup, publication-flush and diagnostic/nonsli predicates intercepted; no GPU/native execution'),indent=2)+'\n');print(len(cases),'whole original RAMFC,',len(bindings),'CCSR,',len(commands),'runlist commands,',len(userds),'USERD,',len(operations),'enable/disable,',len(tokens),'doorbell token cases passed')
