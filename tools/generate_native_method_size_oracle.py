#!/usr/bin/env python3
"""Selected original580 CE method-buffer sizing instructions, CPU RAM only."""
from pathlib import Path
import argparse,hashlib,json,struct,warnings
warnings.filterwarnings('ignore',category=UserWarning,module='unicorn')
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');options=p.parse_args();R=Path(__file__).resolve().parents[1]
P=Path('/home/geodd/nvidia-driver/analysis-580.178.04/extracted/kernel/nvidia/nv-kernel.o_binary');SHA='5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b';assert hashlib.sha256(P.read_bytes()).hexdigest()==SHA
TEXT=0x10000000;RO=0x18000000;DATA=0x30000000;STACK=0x40000000;STUB=0x50000000;STOP=0x60000000
names=['_nv005954rm','_nv005912rm','_nv018898rm','_nv018880rm','_nv040337rm']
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
  elif pc==STUB+0x30:ret(pce_mask)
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
 ce=DATA+0x30000;info=DATA+0x31000;vt=DATA+0x32000;chip=DATA+0x33000;runtime=DATA+0x34000
 u.mem_write(chip+16,struct.pack('<H',0x23));u.mem_write(runtime+16,struct.pack('<H',2))
 call('_nv005954rm',[ce,chip,runtime]);assert int.from_bytes(u.mem_read(ce+0x378,8),'little')==address('_nv018898rm');assert int.from_bytes(u.mem_read(ce+0x320,8),'little')==address('_nv018880rm')
 call('_nv005912rm',[kfifo,chip,runtime]);assert int.from_bytes(u.mem_read(kfifo+0x190,8),'little')==address('_nv040337rm');runqueues=call('_nv040337rm',[]);assert runqueues==2
 w64(ce+0x578,info);w64(info,vt);w64(vt+0x28,STUB+0x30)
 masks=set([0,0xffff,0xffffffff,0x10000,0x5555,0xaaaa]+[1<<i for i in range(32)]+[(1<<i)-1 for i in range(17)])
 value=0x12345678
 for i in range(512):value=(value*1664525+1013904223)&0xffffffff;masks.add(value)
 cases=[]
 for pce_mask in sorted(masks):cases.append(dict(mask=pce_mask,bytes=call('_nv018898rm',[gpu,ce])))
 lines=['// Whole selected018898→018880 original instructions, actual pure HAL setters.', 'const ORIGINAL_RUNQUEUES:usize = '+str(runqueues)+';', 'const CASES: &[Case] = &[']
 for c in cases:lines.append('Case {mask:'+str(c['mask'])+',bytes:'+str(c['bytes'])+'},')
 lines.append('];');generated='\n'.join(lines)+'\n';out=R/'src/nvidia/src/fifo/method_vectors.rs'
 if options.check:
  if not out.is_file()or out.read_text()!=generated:raise SystemExit('Method buffer vectors differ')
 else:out.write_text(generated)
 (R/'reports/native-fifo-method-size-oracle.json').write_text(json.dumps(dict(artifact_sha256=SHA,functions=names,ce_setter='005954',chip_hal=35,runtime_hal=2,selected_slots={'CE320':'018880','CE378':'018898','KernelFifo190':'040337'},runqueues=runqueues,cases=cases,scope='Exact original CE getter/size body and original pure HAL setters. Only EngineInfo virtual cached-field read is scripted; no physical PCE register or GPU access.'),indent=2)+'\n');print(len(cases),'original CE size cases plus actual2-runqueue binding passed')
