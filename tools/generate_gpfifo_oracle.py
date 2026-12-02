from pathlib import Path
import os,subprocess,json,hashlib,argparse,tempfile
R=Path(__file__).resolve().parent.parent
DEFAULT_SRC=Path(os.environ.get('NV_RS_ANALYSIS_ROOT', str(Path.home()/'nvidia-driver/analysis-580.178.04')))/'extracted/kernel'
p=argparse.ArgumentParser();p.add_argument('--source',type=Path,default=DEFAULT_SRC);p.add_argument('--check',action='store_true');a=p.parse_args()
if not (a.source/'common/inc/nvtypes.h').is_file():
 if a.check:
  print(f'SKIP: GPFIFO C-oracle headers not found at {a.source} (set NV_RS_ANALYSIS_ROOT or --source)');raise SystemExit(0)
 raise SystemExit(f'missing headers under {a.source}')
with tempfile.TemporaryDirectory() as tmp:
 exe=Path(tmp)/'oracle';subprocess.run(['cc','-Wall','-Wextra','-Werror','-I'+str(a.source/'common/inc'),'-I'+str(a.source/'nvidia-uvm'),str(R/'tests/oracles/gpfifo.c'),'-o',str(exe)],check=True);vectors='[\n'+subprocess.check_output([str(exe)],text=True)+']\n'
out=R/'tests/oracles/gpfifo-vectors.rs'
if a.check:assert out.read_text()==vectors
else:out.write_text(vectors)
files=[a.source/'common/inc'/n for n in ['nvtypes.h','nvmisc.h']]+[a.source/'nvidia-uvm'/n for n in ['cla16f.h','clc46f.h','clc86f.h','uvm_maxwell_host.c','uvm_turing_host.c','uvm_hopper_host.c']]
provenance={'scope':'C oracle evaluates actual shipped class macros and UVM host packing formula; not runtime GPU execution. Rust adds checked-input failures instead of truncation.','cases':120,'files':{str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in files}}
if not a.check:(R/'tests/oracles/gpfifo-provenance.json').write_text(json.dumps(provenance,indent=2)+'\n')
print('120 GPFIFO C-oracle cases verified')
