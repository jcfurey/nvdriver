#!/usr/bin/env python3
"""Compare the selected UVM bridge with the installed stock nvidia-uvm.ko.

Checks:
1. Every undefined symbol in stock nvidia-uvm.ko that is provided by stock nvidia.ko
   (76 nvUvmInterface* symbols for 580.178.04, 79 for 615.71.09) is exported by kernel-open/uvm_bridge/nvidia_rs_uvm_bridge.ko.
2. Every CONFIG_MODVERSIONS CRC in stock nvidia-uvm.ko matches nvidia_rs_uvm_bridge.ko's
   Module.symvers (so stock nvidia-uvm.ko loads cleanly without --force).
3. Every nv_rs_uvm_iface_* symbol imported by nvidia_rs_uvm_bridge.ko is defined in
   kernel-open/nvidia/nv-rust.o_binary and exported by kernel-open/nvidia_rs.ko with
   matching CRC. The 615 bridge declines RetainChannel before acquiring a handle.
4. nvidia_rs.ko itself does NOT export nvUvmInterface* directly (preserving side-by-side
   Dual-GPU Parity compatibility with stock nvidia.ko on the host).
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterator

ROOT = Path(__file__).resolve().parents[1]
RUST_OBJ = ROOT / "kernel-open/nvidia/nv-rust.o_binary"
NVIDIA_RS_KO = ROOT / "kernel-open/nvidia_rs.ko"
NVIDIA_RS_SYMVERS = ROOT / "kernel-open/Module.symvers"
BRIDGE_KO = ROOT / "kernel-open/uvm_bridge/nvidia_rs_uvm_bridge.ko"
BRIDGE_SYMVERS = ROOT / "kernel-open/uvm_bridge/Module.symvers"
REPORT_OUT = ROOT / "reports/uvm-symbol-conformance.json"


def run(*args: str) -> str:
    return subprocess.check_output(args, text=True)


@contextmanager
def uncompressed_ko(path: Path) -> Iterator[Path]:
    suffix = path.suffix
    if suffix not in (".zst", ".xz", ".gz"):
        yield path
        return
    cmd = {".zst": ["zstd", "-dc"], ".xz": ["xz", "-dc"], ".gz": ["gzip", "-dc"]}[suffix]
    with tempfile.TemporaryDirectory(prefix="nvrs-ko-") as tmpdir:
        out = Path(tmpdir) / path.stem
        out.write_bytes(subprocess.check_output(cmd + [str(path)]))
        yield out


def parse_elf_symbols(path: Path) -> tuple[set[str], set[str]]:
    defined: set[str] = set()
    undefined: set[str] = set()
    with uncompressed_ko(path) as ko:
        for line in run("readelf", "-sW", str(ko)).splitlines():
            parts = line.split()
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            bind, ndx, name = parts[4], parts[6], parts[7]
            if ndx == "UND":
                undefined.add(name)
            elif bind == "GLOBAL":
                defined.add(name)
    return defined, undefined


def parse_modversions(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with uncompressed_ko(path) as ko:
        for line in run("modprobe", "--dump-modversions", str(ko)).splitlines():
            parts = line.split()
            if len(parts) == 2:
                out[parts[1]] = parts[0]
    return out


def parse_symvers(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2:
            out[parts[1]] = parts[0]
    return out


def main() -> int:
    for p in (RUST_OBJ, NVIDIA_RS_KO, NVIDIA_RS_SYMVERS, BRIDGE_KO, BRIDGE_SYMVERS):
        if not p.exists():
            print(f"ERROR: missing build artifact: {p}", file=sys.stderr)
            return 2

    stock_uvm_ko = Path(run("modinfo", "-n", "nvidia-uvm").strip())
    stock_nv_ko = Path(run("modinfo", "-n", "nvidia").strip())

    bridge_version = run("modinfo", "-F", "version", str(BRIDGE_KO)).strip()
    stock_version = run("modinfo", "-F", "version", str(stock_uvm_ko)).strip()
    expected_interfaces = {"580.178.04": 76, "615.71.09": 79}.get(bridge_version)

    _, stock_uvm_und = parse_elf_symbols(stock_uvm_ko)
    stock_nv_def, _ = parse_elf_symbols(stock_nv_ko)
    required_uvm_syms = sorted(stock_uvm_und & stock_nv_def)

    stock_uvm_crcs = parse_modversions(stock_uvm_ko)
    bridge_symvers = parse_symvers(BRIDGE_SYMVERS)
    bridge_def, bridge_und = parse_elf_symbols(BRIDGE_KO)
    bridge_modvers = parse_modversions(BRIDGE_KO)

    nv_rs_symvers = parse_symvers(NVIDIA_RS_SYMVERS)
    rust_def, _ = parse_elf_symbols(RUST_OBJ)

    missing_bridge_exports = [s for s in required_uvm_syms if s not in bridge_symvers or s not in bridge_def]
    crc_mismatches = [
        {"symbol": s, "stock_crc": stock_uvm_crcs.get(s), "bridge_crc": bridge_symvers.get(s)}
        for s in required_uvm_syms
        if stock_uvm_crcs.get(s) != bridge_symvers.get(s)
    ]

    bridge_nv_rs_imports = sorted(s for s in bridge_und if s.startswith("nv_rs_uvm_iface_"))
    missing_rust_defs = [s for s in bridge_nv_rs_imports if s not in rust_def]
    missing_nv_rs_exports = [s for s in bridge_nv_rs_imports if s not in nv_rs_symvers]
    bridge_to_nv_rs_crc_mismatches = [
        {"symbol": s, "bridge_crc": bridge_modvers.get(s), "nv_rs_crc": nv_rs_symvers.get(s)}
        for s in bridge_nv_rs_imports
        if bridge_modvers.get(s) != nv_rs_symvers.get(s)
    ]
    nv_rs_direct_uvm_collisions = sorted(s for s in nv_rs_symvers if s.startswith("nvUvmInterface"))
    required_uvm_iface_syms = [s for s in required_uvm_syms if s.startswith("nvUvmInterface")]

    expected_handlers = 75 if bridge_version == "615.71.09" else 76
    checks = {
        "stock_uvm_version_matches_bridge": stock_version == bridge_version,
        "stock_uvm_required_symbol_count": len(required_uvm_iface_syms) == expected_interfaces,
        "all_stock_uvm_symbols_exported_by_bridge": len(missing_bridge_exports) == 0,
        "all_stock_uvm_modversions_crcs_match": len(crc_mismatches) == 0,
        "rust_ffi_handlers_linked_and_exported": (
            len(bridge_nv_rs_imports) == expected_handlers
            and ("nv_rs_uvm_iface_retain_channel" in bridge_nv_rs_imports) == (bridge_version != "615.71.09")
            and len(missing_rust_defs) == 0
            and len(missing_nv_rs_exports) == 0
        ),
        "bridge_to_nvidia_rs_modversions_crcs_match": len(bridge_to_nv_rs_crc_mismatches) == 0,
        "no_direct_nvUvmInterface_collision_in_nvidia_rs": len(nv_rs_direct_uvm_collisions) == 0,
    }
    passed = all(checks.values())

    report = {
        "passed": passed,
        "stock_uvm_version": stock_version,
        "bridge_version": bridge_version,
        "stock_uvm_ko": str(stock_uvm_ko),
        "stock_nvidia_ko": str(stock_nv_ko),
        "required_symbol_count": len(required_uvm_syms),
        "bridge_exported_count": len(required_uvm_syms) - len(missing_bridge_exports),
        "exact_crc_match_count": len(required_uvm_syms) - len(crc_mismatches),
        "rust_ffi_backing_count": len(bridge_nv_rs_imports),
        "checks": checks,
        "missing_bridge_exports": missing_bridge_exports,
        "crc_mismatches": crc_mismatches,
        "missing_rust_defs": missing_rust_defs,
        "missing_nv_rs_exports": missing_nv_rs_exports,
        "bridge_to_nv_rs_crc_mismatches": bridge_to_nv_rs_crc_mismatches,
        "nv_rs_direct_uvm_collisions": nv_rs_direct_uvm_collisions,
    }
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({
        "passed": passed,
        "required_symbols": len(required_uvm_syms),
        "exact_crc_matches": report["exact_crc_match_count"],
        "rust_ffi_backing": report["rust_ffi_backing_count"],
        "checks": checks,
    }))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
