#!/usr/bin/env python3
from pathlib import Path
import json,subprocess,os,time,hashlib
ROOT=Path('/home/geodd/nvidia-driver/analysis-580.178.04');OUT=Path('/home/geodd/nvidia-driver-rs/reports/native-vram-selected-rea');OUT.mkdir(parents=True,exist_ok=True)
config=json.loads(Path('/home/geodd/.agents/agents.json').read_text())['mcp']['servers']['rea'];env=dict(os.environ);env.update(config['env']);env.update(REA_GHIDRA_PROJECT_PATH=str(ROOT/'ghidra-projects/rm_all_580.gpr'),REA_GHIDRA_PROGRAM_NAME='nv-kernel.o_binary',GHIDRA_HEADLESS_MAXMEM='12G',GHIDRA_HEADLESS_JAVA_OPTIONS='-XX:ActiveProcessorCount=4')
for key in ['REA_GHIDRA_CHECKPOINT_DIR','REA_GHIDRA_DISABLED_ANALYZERS','REA_GHIDRA_PRESET']:env.pop(key,None)
log=(OUT/'rea-stderr.log').open('w');p=subprocess.Popen([config['command'],*config['args']],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,text=True,env=env);request_id=0

def rpc(method,params=None):
 global request_id
 request_id+=1;i=request_id;p.stdin.write(json.dumps({'jsonrpc':'2.0','id':i,'method':method,'params':params or {}})+'\n');p.stdin.flush()
 while True:
  line=p.stdout.readline()
  if not line:raise RuntimeError('REA exited: '+str(p.poll()))
  r=json.loads(line)
  if r.get('id')==i:
   if 'error' in r:raise RuntimeError(str(r['error']))
   return r['result']
def decode(result):
 if 'structuredContent' in result:return result['structuredContent']
 return json.loads(next(c['text'] for c in result['content'] if c.get('type')=='text'))
def tool(name,args,dest):
 result=rpc('tools/call',{'name':name,'arguments':args});dest.write_text(json.dumps(result)+'\n')
 if result.get('isError'):raise RuntimeError('Tool failed '+name+':'+str(decode(result))[:1000])
 return decode(result)
try:
 identity=rpc('initialize',{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'cold55-gap-investigation','version':'1'}});(OUT/'rea-server-identity.json').write_text(json.dumps(identity,indent=2)+'\n');p.stdin.write(json.dumps({'jsonrpc':'2.0','method':'notifications/initialized'})+'\n');p.stdin.flush()
 tool('open_binary',{'path':str(ROOT/'extracted/kernel/nvidia/nv-kernel.o_binary'),'provider_id':'ghidra'},OUT/'rea-open-binary.json')
 names=['_nv006600rm','_nv005935rm','_nv005925rm','_nv005936rm','_nv043988rm','_nv043995rm','_nv044068rm','_nv043812rm','_nv041622rm','_nv041679rm','_nv044084rm','_nv043992rm']
 rows=[json.loads(l) for l in (ROOT/'decompiled/kernel-rm-all/original-symbol-export-map.jsonl').open()]
 records=[]
 for name in names:
  row=next(r for r in rows if r['name']==name);address='ram:0x'+row['mapped_entry'];evidence=tool('read_function_instructions' if name.startswith('_nv005') else 'analyze_function',{'procedure':address} if name.startswith('_nv005') else {'procedure':address,'detail':'complete'},OUT/(name+'.rea.json'))
  records.append({'name':name,'address':address,'evidence_id':evidence.get('evidence_id'),'file':str(OUT/(name+'.rea.json'))})
  print(name,evidence.get('evidence_id'),flush=True)
 (OUT/'index.json').write_text(json.dumps(records,indent=2)+'\n')
 tool('close_binary',{},OUT/'rea-close-binary.json');tool('reset_investigation',{'save_path':str(OUT/'rea-evidence-bundle.json'),'overwrite':True},OUT/'rea-reset.json')
finally:
 p.stdin.close()
 try:p.wait(timeout=10)
 except subprocess.TimeoutExpired:p.terminate();p.wait(timeout=10)
 log.close()
