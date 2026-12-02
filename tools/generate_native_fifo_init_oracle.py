#!/usr/bin/env python3
"""Selected original580 FIFO initialization instructions; modeled MMIO/allocator only."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
names=['_nv028300rm','_nv028351rm','_nv046870rm','_nv027933rm','_nv028012rm','_nv028001rm','_nv028010rm','_nv028020rm','_nv027984rm','_nv028157rm','_nv046872rm','_nv028021rm','_nv027994rm','_nv027974rm','_nv028017rm','_nv027965rm','_nv027999rm','_nv027931rm','_nv028023rm','_nv027989rm','_nv028007rm','_nv027997rm','_nv027986rm','_nv027968rm','_nv028292rm','_nv028203rm','_nv027684rm','_nv027749rm','_nv005912rm','_nv040207rm','_nv040204rm','_nv040437rm','_nv040265rm','_nv005970rm','_nv005971rm','_nv005972rm','_nv027830rm','_nv027729rm','_nv027874rm','_nv027982rm','_nv027979rm','_nv027660rm','_nv027665rm','_nv027667rm','_nv027753rm','_nv030171rm','_nv040227rm','_nv040413rm','_nv040275rm','_nv017752rm','_nv005948rm','_nv005949rm','_nv005950rm','_nv031094rm','_nv031092rm','_nv031264rm','_nv005978rm']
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
 config_values={};config_failure=0
 events=[];reads={};pre=post=0;pbdmas=0;next_alloc=DATA+0x30000
 def hook(_,pc,size,user):
  global next_alloc
  if pc in inverse:
   name=inverse[pc];assert name.startswith('__x86_indirect_thunk_'),name;reg=globals()['UC_X86_REG_'+name.rsplit('_',1)[-1].upper()];u.reg_write(UC_X86_REG_RIP,u.reg_read(reg))
  elif pc in logs:ret(0)
  elif pc==address('_nv052705rm'):
   u.mem_write(u.reg_read(UC_X86_REG_RDI),bytes([u.reg_read(UC_X86_REG_RSI)&255])*u.reg_read(UC_X86_REG_RDX));ret(0)
  elif pc==address('_nv053907rm'):
   reg=u.reg_read(UC_X86_REG_RCX)&0xffffffff;value=reads.get(reg,0xa5a5a5a5);events.append([0,reg,value]);ret(value)
  elif pc==address('_nv053912rm'):
   reg=u.reg_read(UC_X86_REG_RCX)&0xffffffff;value=u.reg_read(UC_X86_REG_R8)&0xffffffff;events.append([1,reg,value]);ret(0)
  elif pc==address('_nv030608rm'):ret(kfifo)
  elif pc==address('_nv030544rm'):ret(fifo)
  elif pc==STUB+0x40:
   offset=u.reg_read(UC_X86_REG_RSI);failure=0x31 if offset==config_failure else 0;events.append([4,offset,failure]);
   if not failure:w32(u.reg_read(UC_X86_REG_RDX),config_values[offset])
   ret(failure)
  elif pc==STUB+0x10:ret(pbdmas)
  elif pc==address('_nv027770rm'):events.append([2,0,pre]);ret(pre)
  elif pc==address('_nv027803rm'):events.append([3,0,post]);ret(post)
  elif pc==address('_nv052687rm'):
   ptr=next_alloc;next_alloc+=(u.reg_read(UC_X86_REG_RDI)+15)&~15;assert next_alloc<DATA+0x50000;u.mem_write(ptr,bytes(next_alloc-ptr));ret(ptr)
  elif pc==address('_nv017897rm'):
   base=u.reg_read(UC_X86_REG_RDI);bit=u.reg_read(UC_X86_REG_RDX);value=int.from_bytes(u.mem_read(base+bit//8,1),'little')|(1<<(bit%8));u.mem_write(base+bit//8,bytes([value]));ret(0)
  elif pc==address('_nv017901rm'):
   base=u.reg_read(UC_X86_REG_RDI);bit=u.reg_read(UC_X86_REG_RDX);ret((u.mem_read(base+bit//8,1)[0]>>(bit%8))&1)
  elif pc in [address('_nv043256rm'),address('_nv040228rm')]:ret(0)
  elif pc==address('_nv021627rm'):w64(u.reg_read(UC_X86_REG_RDI)+0x60,STUB+0x30);ret(0)
  elif pc==STUB+0x30:ret(0)
  elif pc==address('_nv040349rm'):w32(u.reg_read(UC_X86_REG_RSI),512);ret(0)
 u.hook_add(UC_HOOK_CODE,hook)
 def call(name,args):
  for reg in [UC_X86_REG_RAX,UC_X86_REG_RBX,UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_RSI,UC_X86_REG_RDI,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R12,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_R15]:u.reg_write(reg,0)
  for reg,v in zip([UC_X86_REG_RDI,UC_X86_REG_RSI,UC_X86_REG_RDX,UC_X86_REG_RCX,UC_X86_REG_R8,UC_X86_REG_R9],args):u.reg_write(reg,v)
  u.mem_write(STACK+0xff00,bytes(128));w64(STACK+0xff00,STOP);u.reg_write(UC_X86_REG_RSP,STACK+0xff00);u.reg_write(UC_X86_REG_RBP,STACK+0x8000);u.emu_start(address(name),STOP,count=100000);assert u.reg_read(UC_X86_REG_RIP)==STOP;return u.reg_read(UC_X86_REG_RAX)&0xffffffff
 def reset():
  global events,reads,next_alloc
  u.mem_write(DATA,bytes(0x50000));events=[];reads={};next_alloc=DATA+0x30000
  w64(kfifo+0x288,STUB+0x10);w64(fifo+0x630,address('_nv027874rm'))
 reset();u.mem_write(DATA+0x2a000+16,struct.pack('<H',0x23));u.mem_write(DATA+0x2b000+16,struct.pack('<H',2));call('_nv005912rm',[kfifo,DATA+0x2a000,DATA+0x2b000])
 for name in ['_nv005970rm','_nv005971rm','_nv005972rm']:call(name,[fifo,DATA+0x2a000,DATA+0x2b000])
 for name in ['_nv005948rm','_nv005949rm','_nv005950rm']:call(name,[graphics,DATA+0x2a000,DATA+0x2b000])
 assert int.from_bytes(u.mem_read(graphics+0x318,8),'little')==address('_nv017752rm')
 selected_fifo={0x118:'_nv027681rm',0x128:'_nv027662rm',0x140:'_nv028171rm',0x150:'_nv028320rm',0x160:'_nv027753rm',0x1a8:'_nv027729rm',0x1d0:'_nv027977rm',0x1d8:'_nv027979rm',0x500:'_nv027657rm',0x508:'_nv027665rm',0x510:'_nv028161rm',0x518:'_nv027667rm',0x540:'_nv027981rm',0x608:'_nv028104rm',0x630:'_nv027874rm',0x640:'_nv027660rm',0x660:'_nv027982rm',0x668:'_nv027972rm',0x710:'_nv028136rm',0x780:'_nv028288rm'}
 for offset,name in selected_fifo.items():assert int.from_bytes(u.mem_read(fifo+offset,8),'little')==address(name),(offset,name)
 assert int.from_bytes(u.mem_read(kfifo+0x118,8),'little')==address('_nv040413rm')
 static_fifo={0x108:'_nv027761rm',0x110:'_nv028307rm',0x118:'_nv028309rm',0x120:'_nv028312rm',0x128:'_nv028305rm',0x130:'_nv028310rm'}
 ro_relocations={r['r_offset']:r for r in e.get_section_by_name('.rela.rodata').iter_relocations()}
 for offset,name in static_fifo.items():
  rel=ro_relocations[0x4da5d80+offset];symbol=symbols[rel['r_info_sym']];assert symbol['st_shndx']==ti and symbol['st_value']+rel['r_addend']==syms[name]['st_value']
 cases=[]
 for flag911 in [0,1]:
  for flag93b in [0,1]:
   reset();u.mem_write(gpu+0x911,bytes([flag911]));u.mem_write(gpu+0x93b,bytes([flag93b]));call('_nv027982rm',[gpu,fifo]);cases.append([0,[flag911,flag93b],0,events])
 for pbdmas in [0,1,2,8,32]:
  for raw in [0,0xffffffff,0xa5a5a5a5]:
   reset();reads={0x4013c+i*0x2000:raw for i in range(pbdmas)};call('_nv027979rm',[gpu,fifo]);cases.append([1,[pbdmas,raw],0,events])
 for pbdmas in [0,1,2,8]:
  for raw in [0,0xffffffff,0xa5a5a5a5]:
   for timeout in [0,1,2,0xffffffff]:
    for flag in [0,1]:
     reset();reads={0x2a04:raw};w32(fifo+0x814,timeout);u.mem_write(fifo+0x7c7,bytes([flag]));
     for name in ['_nv027660rm','_nv027665rm','_nv027667rm']:call(name,[gpu,fifo])
     cases.append([2,[pbdmas,raw,timeout,flag],0,events])
 for entries in [[],[(0x2000,0xff,0x1),(0x3fff,0xffff,0x1234)],[(0x1fff,0,1),(0x4000,0,1),(0xf0002100,0xaaaa,0x5555)],[(0x2100,0xffffffff,0xabcdef01),(0x2100,0xffff,0x789)]]:
  reset();w32(gpu+0x6a40,len(entries));w64(gpu+0x6a38,methods)
  for i,(reg,mask,value) in enumerate(entries):w32(methods+i*12,reg);w32(methods+i*12+4,mask);w32(methods+i*12+8,value)
  call('_nv030171rm',[gpu,0x2000,0x3fff]);cases.append([3,[v for entry in entries for v in entry],0,events])
 for enabled in [0,1]:
  for count in [0,1,127,0x7fffffff,0x80000000,0xffffffff]:
   for pre,post in [(0,0),(0x31,0),(0,0x65)]:
    reset();status=call('_nv027753rm',[gpu,fifo,0,enabled,count]);cases.append([4,[enabled,count,pre,post],status,events])
 for low,high in [(0,0),(0xffffffff,0xffffffff),(0xabcdef01,0x12345678),(0x12345000,0x2000000)]:
  for config_failure in [0,0x14,0x18]:
   reset();w64(gpu+0x210,STUB+0x40);config_values={0x14:low,0x18:high};status=call('_nv017752rm',[gpu]);cases.append([5,[low,high,config_failure],status,events])
 for low,high in [(0,0),(0xffffffff,0xffffffff),(0xabcdef01,0x12345678),(0x12345000,0x2000000)]:
  reset();w64(gpu+0x210,address('_nv031094rm'));w64(gpu+0x218,address('_nv031092rm'));reads={0x88014:low,0x88018:high};status=call('_nv017752rm',[gpu]);cases.append([6,[low,high],status,events])
 capacities=[]
 for reported in [0,1,31,32,33,2048,4096]:
  for override in [None,0,1,32,1000,4096]:
   reset();reads={0x2008:reported};w64(kfifo+0x118,address('_nv040413rm'));w64(fifo+0x1a8,address('_nv027729rm'))
   if override is not None:u.mem_write(kfifo+0x456,b'\1');w32(kfifo+0x458,override)
   status=call('_nv040227rm',[gpu,kfifo]);table=int.from_bytes(u.mem_read(kfifo+0x2d8,8),'little');manager=int.from_bytes(u.mem_read(table,8),'little');count=int.from_bytes(u.mem_read(manager+0x20,4),'little');words=int.from_bytes(u.mem_read(manager+0x30,4),'little');bitmap=int.from_bytes(u.mem_read(manager+0x28,8),'little');tail=int.from_bytes(u.mem_read(bitmap+(words-1)*4,4),'little') if words else 0
   capacities.append([reported,override,status,count,words,tail]);assert count==min(reported,override) if override is not None else count==reported
 lines=['// Original580 FIFO MMIO bodies with intercepted MMIO, scheduling leaves and OS allocation.','const INIT_CASES: &[InitCase] = &[']
 for kind,args,status,ops in cases:lines.append('InitCase {kind:'+str(kind)+', args:&'+str(args)+',status:'+str(status)+',ops:&['+','.join('('+','.join(map(str,op))+')' for op in ops)+']},')
 lines+= ['];','const CAPACITY_CASES: &[CapacityCase] = &[']
 for reported,override,status,count,words,tail in capacities:lines.append('('+','.join([str(reported),'None' if override is None else 'Some('+str(override)+')',str(status),str(count),str(words),str(tail)])+'),')
 lines.append('];');generated='\n'.join(lines)+'\n';path=R/'src/nvidia/src/fifo/init_vectors.rs'
 if options.check:
  assert path.read_text()==generated,'FIFO init vectors differ'
 else:path.write_text(generated)
 (R/'reports/native-fifo-init-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,selected_fifo={hex(k):v for k,v in selected_fifo.items()},static_fifo={hex(k):v for k,v in static_fifo.items()},selected_bif_318='_nv017752rm',cases=cases,capacities=capacities,scope='Actual selected MMIO bodies and whole ordinary040227 CHID/TSG manager control flow; MMIO/allocator/list/heap and engine scheduling leaf results are modeled, no hardware execution'),indent=2)+'\n')
 print(len(cases),'original MMIO/ordering cases;',len(capacities),'whole original CHID/TSG constructor cases')
