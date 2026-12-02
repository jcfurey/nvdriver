#!/usr/bin/env python3
"""Selected original580 FIFO initialization instructions; modeled MMIO/allocator only."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_WRITE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
names=['_nv028300rm','_nv028351rm','_nv046870rm','_nv027933rm','_nv028012rm','_nv028001rm','_nv028010rm','_nv028020rm','_nv027984rm','_nv028157rm','_nv046872rm','_nv028021rm','_nv027994rm','_nv027974rm','_nv028017rm','_nv027965rm','_nv027999rm','_nv027931rm','_nv028023rm','_nv027989rm','_nv028007rm','_nv027997rm','_nv027986rm','_nv027968rm','_nv028292rm','_nv028203rm','_nv027684rm','_nv027749rm','_nv005912rm','_nv040207rm','_nv040204rm','_nv040437rm','_nv040265rm','_nv005970rm','_nv005971rm','_nv005972rm','_nv027830rm','_nv027729rm','_nv027874rm','_nv027982rm','_nv027979rm','_nv027660rm','_nv027665rm','_nv027667rm','_nv027753rm','_nv030171rm','_nv040227rm','_nv040413rm','_nv040275rm','_nv017752rm','_nv005948rm','_nv005949rm','_nv005950rm','_nv031094rm','_nv031092rm','_nv031264rm','_nv006001rm','_nv005951rm','_nv005952rm','_nv005953rm','_nv043609rm','_nv043605rm','_nv043611rm','_nv028145rm','_nv028143rm','_nv017686rm','_nv017682rm','_nv018640rm','_nv018450rm','_nv018468rm','_nv018641rm','_nv018636rm','_nv017883rm','_nv017897rm','_nv017899rm','_nv017901rm','_nv005978rm']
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
 inverse={v:k for k,v in external.items()};logs={address(n) for n in ['_nv047869rm','_nv046745rm','_nv046747rm']};events=[];reads={};executed_delay_status=0
 def hook(_,pc,size,user):
  if pc in inverse:
   name=inverse[pc];assert name.startswith('__x86_indirect_thunk_'),name;u.reg_write(UC_X86_REG_RIP,u.reg_read(globals()['UC_X86_REG_'+name.rsplit('_',1)[-1].upper()]))
  elif pc in logs:ret(0)
  elif pc==address('_nv053907rm'):
   reg=u.reg_read(UC_X86_REG_RCX)&0xffffffff;value=reads[reg];events.append([0,reg,value]);ret(value)
  elif pc==address('_nv053912rm'):
   events.append([1,u.reg_read(UC_X86_REG_RCX)&0xffffffff,u.reg_read(UC_X86_REG_R8)&0xffffffff]);ret(0)
  elif pc==address('_nv049598rm'):events.append([2,u.reg_read(UC_X86_REG_RDI),0]);ret(executed_delay_status)
  elif pc==STUB+0x10:events.append([3,u.reg_read(UC_X86_REG_RSI),0]);ret(executed_delay_status)
 def invalid(_,access,addr,size,value,user):
  pc=u.reg_read(UC_X86_REG_RIP);near=max((s for s in syms.values() if s['st_shndx']==ti and TEXT+s['st_value']<=pc),key=lambda s:s['st_value']);print('invalid',hex(addr),hex(pc),near.name,hex(pc-TEXT-near['st_value']),flush=True);return False
 def metadata(_,access,addr,size,value,user):
  if addr==gpu+0x96c:events.append([4,0,value&255])
  elif addr==bus+0x668:events.append([4,1,value&0xffffffff])
 u.hook_add(UC_HOOK_MEM_WRITE,metadata)
 u.hook_add(UC_HOOK_MEM_INVALID,invalid)
 u.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:u.reg_write(reg,0)
  for reg,v in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX],args):u.reg_write(reg,v)
  u.mem_write(STACK+0xff00,bytes(128));w64(STACK+0xff00,STOP);u.reg_write(UC_X86_REG_RSP,STACK+0xff00);u.reg_write(UC_X86_REG_RBP,STACK+0x8000);u.emu_start(address(name),STOP,count=100000);assert u.reg_read(UC_X86_REG_RIP)==STOP;return u.reg_read(UC_X86_REG_RAX)&0xffffffff
 u.mem_write(DATA,bytes(0x50000));u.mem_write(DATA+0x2a000+16,struct.pack('<H',0x23));u.mem_write(DATA+0x2b000+16,struct.pack('<H',2))
 w64(gpu+0x80,DATA+0x2a000);w64(gpu+0x88,DATA+0x2b000);call('_nv005978rm',[gpu]);
 for offset,target in {0x208:'_nv031264rm',0x210:'_nv031094rm',0x218:'_nv031092rm'}.items():assert int.from_bytes(u.mem_read(gpu+offset,8),'little')==address(target)
 call('_nv006001rm',[graphics,DATA+0x2a000,DATA+0x2b000]);assert int.from_bytes(u.mem_read(graphics+0x130,8),'little')==address('_nv043609rm');assert int.from_bytes(u.mem_read(graphics+0x138,8),'little')==address('_nv043605rm')
 for name in ['_nv005948rm','_nv005949rm','_nv005950rm']:call(name,[methods,DATA+0x2a000,DATA+0x2b000])
 assert int.from_bytes(u.mem_read(methods+0x608,8),'little')==address('_nv017686rm');assert int.from_bytes(u.mem_read(methods+0x610,8),'little')==address('_nv017682rm')
 for name in ['_nv005951rm','_nv005952rm','_nv005953rm']:call(name,[bus,DATA+0x2a000,DATA+0x2b000])
 for offset,name in {0x220:'_nv018640rm',0x210:'_nv018450rm',0x370:'_nv018468rm',0x230:'_nv018641rm',0x228:'_nv018636rm'}.items():assert int.from_bytes(u.mem_read(bus+offset,8),'little')==address(name)
 cases=[]
 for command in [0,7,0xf1000007]:
  for pmc in [0,0x100,0xffffffff,0xa5a5a5a5]:
   for intr in [0,8]:
    for receive in [0,0x800,0x80f]:
     for cached in [0,0xfffffff1]:
      for executed_delay_status in [0,0x65]:
       events=[];reads={0x88004:command,0x200:pmc,0x1100:intr,0x9084:0x12345,0x9088:0x67890,0x9080:0x11000000 if cached==0 else 0x201000,0x88714:receive}
       w64(gpu+0x80,DATA+0x2a000);w64(gpu+0x1e88,methods);w64(gpu+0x1e90,kfifo);w64(gpu+0x1ea0,graphics);w64(gpu+0x1f78,bus);w64(gpu+0x1f60,fifo)
       w64(gpu+0x210,address('_nv031094rm'));w64(gpu+0x218,address('_nv031092rm'));w64(gpu+0x208,address('_nv031264rm'));w64(fifo+0x180,STUB+0x10);w32(bus+0x668,cached);u.mem_write(gpu+0x96c,b'\x5a');events=[]
       status=call('_nv028145rm',[gpu,graphics]);assert status==0
       cache=int.from_bytes(u.mem_read(bus+0x668,4),'little');flag=u.mem_read(gpu+0x96c,1)[0];assert cache==cached|0xe and flag==1
       cases.append(dict(args=[command,pmc,intr,receive,cached],ops=events,cache=cache,flag=flag,delay_status=executed_delay_status))
 lines=['// Whole original028145→043611→selectedMC130043609 domain4, with actual BIF/Bus children.','const RESET_CASES: &[ResetCase] = &[']
 for c in cases:lines.append('ResetCase {args:'+str(c['args'])+',ops:&['+','.join('('+','.join(map(str,op))+')' for op in c['ops'])+'],cache:'+str(c['cache'])+',flag:'+str(c['flag'])+',delay_status:'+str(c['delay_status'])+'},')
 lines.append('];');generated='\n'.join(lines)+'\n';path=R/'src/nvidia/src/fifo/reset_vectors.rs'
 if options.check:assert path.read_text()==generated,'FIFO reset vectors differ'
 else:path.write_text(generated)
 (R/'reports/native-fifo-reset-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,cases=cases,scope='Whole original domain4 path including actual bitvector helpers/MC130/MC138/BIF608610/GPU config shadow/Bus220 and children; only MMIO/delay/diagnostics intercepted, no physical GPU'),indent=2)+'\n');print(len(cases),'whole original domain4 reset cases')
