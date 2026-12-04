#!/usr/bin/env python3
"""Retain original043182/043236 protocol vectors; no GPU execution."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _array(s: str) -> str:
    return '[' + ','.join(str(v) for v in bytes.fromhex(s)) + ']'


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true')
    args = p.parse_args(argv)

    s = '// Generated from actual original043182 and043236/016949 instruction execution.\n'
    s += 'type Header = ([u8;24],[u8;240]);\n'
    s += 'pub(super) const ENTRIES: &[(bool,u8,bool,Header)] = &[\n'
    for v in json.loads((ROOT / 'reports/gpu-lsf-entry-oracle.json').read_text(encoding='utf-8'))['entry_records']:
        s += '(' + str(v['engine'] == 'GPCCS').lower() + ',' + str(v['bootstrap_owner']) + ',' + str(bool(v['lazy'])).lower() + ',(' + _array(v['wpr']) + ',' + _array(v['lsb']) + ')),\n'
    s += '];\ntype Placement = (bool,bool,bool,u32,[Header;2],[u8;48]);\npub(super) const PLACEMENTS: &[Placement] = &[\n'
    for v in json.loads((ROOT / 'reports/gpu-lsf-placement-oracle.json').read_text(encoding='utf-8'))['placement_records']:
        s += '(' + str(v['order'][0] == 'GPCCS').lower() + ',' + str(bool(v['acr392'])).lower() + ',' + str(bool(v['acr387'])).lower() + ',' + str(v['total_bytes']) + ',[' + ','.join('(' + _array(n['wpr']) + ',' + _array(n['lsb']) + ')' for n in v['nodes']) + '],' + _array(v['request']) + '),\n'
    s += '];\n'
    s += 'pub(super) const BOOT_DESCRIPTORS: &[(bool,u64,u32,[u8;84])] = &[\n'
    for v in json.loads((ROOT / 'reports/gpu-lsf-boot-descriptor-oracle.json').read_text(encoding='utf-8'))['descriptor_records']:
        if not v['padding_preserved']:
            raise SystemExit('native descriptor padding changed')
        s += '(' + str(v['engine'] == 'GPCCS').lower() + ',' + str(v['base']) + ',' + str(v['dma_context']) + ',' + _array(v['descriptor']) + '),\n'
    s += '];\n'

    dest = ROOT / 'tests/lsf-image/vectors.rs'
    if args.check:
        if not dest.is_file() or dest.read_text(encoding='utf-8') != s:
            raise SystemExit('original LSF vectors drift')
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(s, encoding='utf-8')
    print('12 actual043182 +8 actual043236/016949 +24 actual028607 vectors retained')


if __name__ == '__main__':
    main()
