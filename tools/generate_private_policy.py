#!/usr/bin/env python3
from pathlib import Path
import json
root=Path(__file__).resolve().parents[1];p=Path('/home/geodd/nvidia-driver/analysis-580.178.04/reports/deep-private-controls-contracts.json');j=json.loads(p.read_text())['control_20808159'];out=['// Original RM .data+0x40760:146 records. No runtime hardware coverage implied.','pub const POLICIES: [(u16,[u8;6]);146] = [']
for r in j['packed_policy_table']:out.append('('+r['pci_device_id']+',['+','.join(str(v)for v in bytes.fromhex(r['packed_policy_bytes']))+']),')
out+= ['];','pub const SELECTOR_BITS: [(usize,usize,u8);33] = [','(0,5,0),']+[f"({r['selector']},{r['packed_byte']},{r['bit']}),"for r in j['selector_map_partially_automated']]+['];'];(root/'src/nvidia/src/controls/policy_data.rs').write_text('\n'.join(out)+'\n')

import subprocess
subprocess.run([str(Path.home()/".cargo/bin/rustfmt"),"--edition","2024",str(Path(__file__).resolve().parents[1]/"src/nvidia/src/controls/policy_data.rs")],check=True)
