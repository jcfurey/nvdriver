#!/usr/bin/env python3
"""Generate or verify original ACR signature patching vectors in isolated private RAM."""
import argparse
import hashlib
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from _falcon_acr_oracle_elf import (  # noqa: E402
    GPU,
    STUB,
    TEXT,
    OracleUnicornHarness,
    discover_rm_object,
    load_relocated_rm_object,
    write_or_check_bytes,
    write_or_check_json,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify ACR signature patching oracle vectors."
    )
    parser.add_argument("--rm-object", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    opt = parser.parse_args(argv)

    loaded = load_relocated_rm_object(discover_rm_object(opt.rm_object))
    state = {"register_word": 0, "debug_fuse": False, "signature_version": 0}

    def on_custom(harness, emu, name):
        x86 = harness.x86
        if name == "read_leaf":
            reg = emu.reg_read(x86.UC_X86_REG_RCX)
            if reg != 0x10AC08:
                raise RuntimeError(f"Unexpected register read offset {reg:#x}, expected 0x10ac08")
            harness.ret(state["register_word"])
            return True
        if name == "debug_fuse_leaf":
            harness.ret(int(state["debug_fuse"]))
            return True
        if name == "signature_version_leaf":
            harness.ret(state["signature_version"])
            return True
        return False

    harness = OracleUnicornHarness(loaded, custom_handler=on_custom)
    out_base = 0x30000000
    harness.uc.mem_map(out_base, 0x400000)
    harness.hooks[TEXT + harness.defined["_nv053907rm"]] = "read_leaf"
    pmu = GPU + 0x8000
    acr = GPU + 0x9000
    harness.hooks[STUB + 0x9000] = "debug_fuse_leaf"
    harness.hooks[STUB + 0x9010] = "signature_version_leaf"
    harness.uc.mem_write(GPU + 0x2120, struct.pack("<Q", pmu))
    harness.uc.mem_write(pmu + 0x3D8, struct.pack("<Q", STUB + 0x9000))
    harness.uc.mem_write(acr + 0x370, struct.pack("<Q", STUB + 0x9010))

    rows = []
    out_dir = ROOT / "analysis/acr-580/signature-oracle"
    rng = random.Random(580)
    for count in (1, 2, 3, 4):
        for signature_version in (0, 1, 2, 4, 7):
            for debug_fuse in (False, True):
                for unaligned in (0, 1):
                    state["signature_version"] = signature_version
                    state["debug_fuse"] = debug_fuse
                    image = bytes(rng.getrandbits(8) for _ in range(512))
                    prod = bytes(rng.getrandbits(8) for _ in range(512))
                    debug_bytes = bytes(rng.getrandbits(8) for _ in range(512))
                    location = 64 + unaligned
                    index = 1
                    sigbytes = count * 16
                    maximum = 4
                    harness.uc.mem_write(out_base, image)
                    harness.uc.mem_write(out_base + 0x1000, prod)
                    harness.uc.mem_write(out_base + 0x2000, debug_bytes)
                    harness.uc.mem_write(out_base + 0x3000, struct.pack("<II", location, index))
                    status = harness.call(
                        "_nv016965rm",
                        [
                            GPU,
                            acr,
                            out_base,
                            out_base + 0x1000,
                            out_base + 0x2000,
                            out_base + 0x3000,
                            out_base + 0x3004,
                            sigbytes,
                            count,
                            maximum,
                            0,
                            0,
                        ],
                    )
                    if status != 0:
                        raise SystemExit(f"Expected status 0 from _nv016965rm, got {status:#x}")
                    result = bytes(harness.uc.mem_read(out_base, 512))
                    n = len(rows)
                    for suffix, value in (
                        ("image", image),
                        ("production", prod),
                        ("debug", debug_bytes),
                        ("expected", result),
                    ):
                        write_or_check_bytes(
                            out_dir / f"{n}-{suffix}.bin",
                            value,
                            opt.check,
                            f"ACR signature oracle vector {n}-{suffix}",
                        )
                    rows.append(
                        {
                            "id": n,
                            "signature_count": count,
                            "signature_bytes": sigbytes,
                            "signature_version": signature_version,
                            "debug_fuse": debug_fuse,
                            "maximum_version": maximum,
                            "patch_location": location,
                            "patch_index": index,
                            "expected_sha256": hashlib.sha256(result).hexdigest(),
                        }
                    )

    debug_vectors = []
    for register_word in [0, 0xFFFFFFFF, 0x100000, 0xEFFFFFFF, *[1 << i for i in range(32)]]:
        state["register_word"] = register_word
        val = harness.call("_nv052308rm", [GPU])
        debug_vectors.append([register_word, val])

    report = {
        "cases": rows,
        "debug_read_vectors": debug_vectors,
        "artifact_sha256": loaded["digest"],
        "original_body": "016965",
        "mandatory_callbacks_scripted": [
            "PMU3d8 actual debug fuse predicate",
            "ACR370 actual signature version",
        ],
        "physical_gpu_access": False,
        "signature_authentication": False,
    }
    write_or_check_json(
        ROOT / "reports/gpu-acr-signature-oracle.json",
        report,
        opt.check,
        "ACR signature oracle report",
    )
    print(len(rows), "original016965 cases", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
