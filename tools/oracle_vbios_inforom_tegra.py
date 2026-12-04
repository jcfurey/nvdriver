#!/usr/bin/env python3
"""Unicorn binary oracle for Pillar 3D: InfoROM, VBIOS BIT/DCB, and Shared Tegra SoC
descriptors against the original 580.178.04 `nv-kernel.o_binary`.

Exports `run_checks()` returning a list of:
    {"name": str, "passed": bool, "diffs": list[str]}
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

if TYPE_CHECKING:
    from rmapi_binary_emulator import Emulator


# ---------------------------------------------------------------------------
# Reference Rust-equivalent implementations (exact mirrors of Rust code)
# ---------------------------------------------------------------------------

def rust_inforom_packed_object_size(fmt: bytes) -> int:
    i = 0
    total = 0
    n = len(fmt)
    while i < n and fmt[i] != 0:
        has_digits = 0x30 <= fmt[i] <= 0x39
        count = 0
        if has_digits:
            while i < n and 0x30 <= fmt[i] <= 0x39:
                count = (count * 10 + (fmt[i] - 0x30)) & 0xFFFFFFFF
                i += 1
            if (count & 0xFFFF) == 0:
                count = 1
        else:
            count = 1
        if i >= n or fmt[i] == 0:
            return 0
        ch = fmt[i]
        i += 1
        if ch in (ord("s"), ord("b"), ord("x")):
            total = (total + count) & 0xFFFFFFFF
        elif ch == ord("w"):
            total = (total + count * 2) & 0xFFFFFFFF
        elif ch == ord("t"):
            total = (total + count * 3) & 0xFFFFFFFF
        elif ch == ord("d"):
            total = (total + count * 4) & 0xFFFFFFFF
        elif ch == ord("q"):
            total = (total + count * 8) & 0xFFFFFFFF
        elif ch == ord("n"):
            if (not has_digits) or (count & 1) != 0:
                return 0
            total = (total + ((count & 0xFFFF) >> 1)) & 0xFFFFFFFF
        else:
            return 0
    return total


def rust_inforom_unpack_object(fmt: bytes, packed: bytes) -> tuple[bool, bytes]:
    fi = 0
    pi = 0
    out = bytearray()
    n = len(fmt)
    while fi < n and fmt[fi] != 0:
        count = 1
        if 0x30 <= fmt[fi] <= 0x39:
            acc = 0
            while fi < n and 0x30 <= fmt[fi] <= 0x39:
                acc = (acc * 10 + (fmt[fi] - 0x30)) & 0xFFFF
                fi += 1
            count = 1 if acc == 0 else acc
        if fi >= n or fmt[fi] == 0:
            return (False, b"")
        ch = fmt[fi]
        fi += 1
        if ch == ord("x"):
            out.extend(packed[pi : pi + count])
            pad = ((count + 3) & ~3) - count
            out.extend(b"\x00" * pad)
            pi += count
        elif ch == ord("n"):
            if (count & 1) != 0:
                return (False, b"")
            for _ in range(count // 2):
                b = packed[pi]
                pi += 1
                out.extend(struct.pack("<II", b & 0xF, (b >> 4) & 0xF))
        elif ch == ord("s"):
            for _ in range(count):
                b = packed[pi]
                pi += 1
                val = (b | 0xFFFFFF00) if (b & 0x80) else b
                out.extend(struct.pack("<I", val))
        elif ch == ord("b"):
            for _ in range(count):
                out.extend(struct.pack("<I", packed[pi]))
                pi += 1
        elif ch == ord("w"):
            for _ in range(count):
                out.extend(struct.pack("<I", struct.unpack_from("<H", packed, pi)[0]))
                pi += 2
        elif ch == ord("t"):
            for _ in range(count):
                v = packed[pi] | (packed[pi + 1] << 8) | (packed[pi + 2] << 16)
                out.extend(struct.pack("<I", v))
                pi += 3
        elif ch == ord("d"):
            for _ in range(count):
                out.extend(packed[pi : pi + 4])
                pi += 4
        elif ch == ord("q"):
            for _ in range(count):
                out.extend(packed[pi : pi + 8])
                pi += 8
        else:
            return (False, b"")
    return (True, bytes(out))


def rust_inforom_validate_object_header(tag: bytes, size: int, packed: bytes) -> int:
    actual_size = struct.unpack_from("<H", packed, 5)[0]
    if actual_size != size:
        return 0x25
    if packed[0:3] != tag[0:3]:
        return 0x25
    return 0


def rust_inforom_validate_rfr_block(header16: bytes, payload112: bytes) -> int:
    if ((header16[0] >> 3) & 1) != 0:
        return 0
    s = 0
    for i, b in enumerate(header16):
        if i != 8:
            s = (s + b) & 0xFF
    for b in payload112:
        s = (s + b) & 0xFF
    return 0 if header16[8] == ((0 - s) & 0xFF) else 0x25


def rust_inforom_first_nonzero_parity(words: list[int]) -> int:
    for w in words:
        if w != 0:
            return bin(w & 0xFFFFFFFF).count("1") & 1
    return 0


def rust_bios_calc_sizes(fmt: bytes) -> tuple[int, int]:
    i = 0
    packed = 0
    unpacked = 0
    n = len(fmt)
    while i < n and fmt[i] != 0:
        if 0x30 <= fmt[i] <= 0x39:
            count = 0
            while i < n and 0x30 <= fmt[i] <= 0x39:
                count = (count * 10 + (fmt[i] - 0x30)) & 0xFFFFFFFF
                i += 1
            if count == 0:
                count = 1
        else:
            count = 1
        if i >= n or fmt[i] == 0:
            break
        ch = fmt[i]
        i += 1
        if ch in (ord("b"), ord("s")):
            packed += count
            unpacked += count * 4
        elif ch == ord("w"):
            packed += count * 2
            unpacked += count * 4
        elif ch == ord("d"):
            packed += count * 4
            unpacked += count * 4
    return (packed, unpacked)


def rust_bios_unpack_data(fmt: bytes, src: bytes) -> tuple[int, list[int], int, int]:
    fi = 0
    si = 0
    out: list[int] = []
    n = len(fmt)
    while fi < n and fmt[fi] != 0:
        if 0x30 <= fmt[fi] <= 0x39:
            count = 0
            while fi < n and 0x30 <= fmt[fi] <= 0x39:
                count = (count * 10 + (fmt[fi] - 0x30)) & 0xFFFFFFFF
                fi += 1
            if count == 0:
                count = 1
        else:
            count = 1
        if fi >= n or fmt[fi] == 0:
            return (0xFFFF, out, 0, 0)
        ch = fmt[fi]
        fi += 1
        for _ in range(count):
            if ch == ord("b"):
                out.append(src[si])
                si += 1
            elif ch == ord("s"):
                b = src[si]
                si += 1
                out.append((b | 0xFFFFFF00) if (b & 0x80) else b)
            elif ch == ord("w"):
                out.append(struct.unpack_from("<H", src, si)[0])
                si += 2
            elif ch == ord("d"):
                out.append(struct.unpack_from("<I", src, si)[0])
                si += 4
            else:
                return (0xFFFF, out, 0, 0)
    return (0, out, len(out) * 4, len(out))


def rust_boot_id_decode(boot0: int, boot42: int) -> dict[str, int]:
    arch_impl_42 = (boot42 >> 20) & 0xFFFFFFFF
    return {
        "architecture": arch_impl_42 & 0x3F0,
        "implementation": arch_impl_42 & 0xF,
        "chip_id": arch_impl_42 & 0x3FF,
        "major_rev": (boot42 >> 16) & 0xF,
        "minor_rev": (boot42 >> 12) & 0xF,
        "minor_ext_rev": (boot42 >> 8) & 0xF,
        "boot0_arch": (((boot0 >> 3) & 0x20) | ((boot0 >> 24) & 0x1F)) << 4,
        "boot0_impl": (boot0 >> 20) & 0xF,
        "boot0_major": (boot0 >> 4) & 0xF,
        "boot0_minor": boot0 & 0xF,
    }


def rust_firmware_capability(boot42: int, soc_display: bool, vgpu_host: bool) -> tuple[bool, bool]:
    arch = (boot42 >> 24) & 0x3F
    supported = soc_display or (arch > 0x17 if vgpu_host else arch > 0x15)
    default_enabled = supported and (not soc_display) and not (arch == 0x1B and ((boot42 >> 20) & 0xF) == 0xB)
    return (supported, default_enabled)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _alloc_zero(emu: Emulator, size: int) -> int:
    return emu.allocate(size, fill=0)


def _alloc_bytes(emu: Emulator, data: bytes) -> int:
    addr = emu.allocate(max(len(data), 16), fill=0)
    emu.write(addr, data)
    return addr


# ---------------------------------------------------------------------------
# Unicorn Binary Oracle Checks
# ---------------------------------------------------------------------------

def check_inforom_packed_object_size(emu: Emulator) -> dict:
    diffs: list[str] = []
    formats = [
        b"3s2bwb",
        b"3s2bwb16b4w32b",
        b"3s2bwbd116b",
        b"3s2bwbd111b3d89b",
        b"3s2bwb504b",
        b"3s2bwb3b128q5b",
        b"3s2bwb3b40q5b",
        b"3s2bwb3b128q64d1b",
        b"3s2bwb26d",
        b"3s2bwb104x",
        b"3s2bwb664x",
        b"3s2bwb6144x8b",
        b"2n1t1q",
        b"4n2s",
        b"3n",      # invalid odd nibble count
        b"n",       # invalid uncounted nibble
        b"1z",      # invalid format char
        b"",
    ]
    for fmt in formats:
        ptr = _alloc_bytes(emu, fmt + b"\x00")
        # _nv036917rm returns NvU16 (AX); upper 16 bits of EAX are caller-ignored scratch.
        got = emu.call("_nv036917rm", ptr) & 0xFFFF
        exp = rust_inforom_packed_object_size(fmt)
        if got != exp:
            diffs.append(f"_nv036917rm({fmt!r}): got {got}, expected {exp}")
    return {"name": "inforom_calc_packed_object_size_nv036917rm", "passed": not diffs, "diffs": diffs}


def check_inforom_unpack_object(emu: Emulator) -> dict:
    diffs: list[str] = []
    cases = [
        (b"3s2bwb", bytes([ord("O"), ord("B"), ord("D"), 1, 0, 0x80, 0x00, 0xAB])),
        (b"3s2bwb", bytes([0xFF, 0x80, 0x7F, 2, 1, 0x40, 0x00, 0x11])),
        (b"2n1t1q", bytes([0xA5, 0x11, 0x22, 0x33, 1, 2, 3, 4, 5, 6, 7, 8])),
        (b"3s2bwb16b4w", bytes(range(1, 33))),
        (b"3s2bwb5x2b", bytes([ord("G"), ord("X"), ord("I"), 1, 0, 15, 0, 0xCC, 10, 20, 30, 40, 50, 0xAA, 0xBB])),
        (b"3n", bytes([0x12, 0x34])),  # invalid
        (b"1z", bytes([0x00])),        # invalid
    ]
    for fmt, packed in cases:
        fmt_ptr = _alloc_bytes(emu, fmt + b"\x00")
        in_ptr = _alloc_bytes(emu, packed)
        out_ptr = _alloc_zero(emu, 0x400)
        got_ok = (emu.call("_nv037381rm", fmt_ptr, in_ptr, out_ptr) & 0xFF) != 0
        exp_ok, exp_bytes = rust_inforom_unpack_object(fmt, packed)
        if got_ok != exp_ok:
            diffs.append(f"_nv037381rm({fmt!r}) ok: got {got_ok}, expected {exp_ok}")
        elif exp_ok:
            got_bytes = bytes(emu.cpu.mem_read(out_ptr, len(exp_bytes)))
            if got_bytes != exp_bytes:
                diffs.append(
                    f"_nv037381rm({fmt!r}) data mismatch:\n  got={got_bytes.hex()}\n  exp={exp_bytes.hex()}"
                )
    return {"name": "inforom_unpack_object_nv037381rm", "passed": not diffs, "diffs": diffs}


def check_inforom_validate_object_header(emu: Emulator) -> dict:
    diffs: list[str] = []
    cases = [
        (b"OBD", 128, bytes([ord("O"), ord("B"), ord("D"), 1, 0, 128, 0, 0])),
        (b"IMG", 64, bytes([ord("I"), ord("M"), ord("G"), 1, 0, 64, 0, 0])),
        (b"OBD", 128, bytes([ord("O"), ord("B"), ord("D"), 1, 0, 64, 0, 0])),   # bad size
        (b"OBD", 128, bytes([ord("O"), ord("E"), ord("M"), 1, 0, 128, 0, 0])),  # bad tag
    ]
    for tag, sz, packed in cases:
        tag_ptr = _alloc_bytes(emu, tag + b"\x00")
        pkt_ptr = _alloc_bytes(emu, packed)
        got = emu.call("_nv013828rm", tag_ptr, sz, pkt_ptr) & 0xFFFFFFFF
        exp = rust_inforom_validate_object_header(tag, sz, packed)
        if got != exp:
            diffs.append(f"_nv013828rm({tag!r}, {sz}): got 0x{got:x}, expected 0x{exp:x}")
    return {"name": "inforom_validate_object_header_nv013828rm", "passed": not diffs, "diffs": diffs}


def check_inforom_rfr_block_checksum(emu: Emulator) -> dict:
    diffs: list[str] = []
    # _nv013819rm(block_obj, payload_112) where block_obj+0x18 holds 16B header (checksum at +0x20)
    payload = bytes((i * 13 + 7) & 0xFF for i in range(0x70))
    hdr_good = bytearray(16)
    hdr_good[0] = 0x01  # bit 3 clear -> checksum checked
    hdr_good[1:4] = b"RFR"
    s = (sum(b for i, b in enumerate(hdr_good) if i != 8) + sum(payload)) & 0xFF
    hdr_good[8] = (0 - s) & 0xFF

    hdr_bad = bytearray(hdr_good)
    hdr_bad[8] ^= 0x01

    hdr_skip = bytearray(hdr_bad)
    hdr_skip[0] |= 0x08  # bit 3 set -> skip checksum

    for label, hdr in [("valid", bytes(hdr_good)), ("corrupt", bytes(hdr_bad)), ("skip_bit3", bytes(hdr_skip))]:
        obj = _alloc_zero(emu, 0x40)
        emu.cpu.mem_write(obj + 0x18, hdr)
        pay_ptr = _alloc_bytes(emu, payload)
        got = emu.call("_nv013819rm", obj, pay_ptr) & 0xFFFFFFFF
        exp = rust_inforom_validate_rfr_block(hdr, payload)
        if got != exp:
            diffs.append(f"_nv013819rm({label}): got 0x{got:x}, expected 0x{exp:x}")
    return {"name": "inforom_rfr_block_checksum_nv013819rm", "passed": not diffs, "diffs": diffs}


def check_inforom_sen_parity(emu: Emulator) -> dict:
    diffs: list[str] = []
    vectors = [
        [0] * 26,
        [0, 0, 0b1011] + [0] * 23,
        [0, 0b1100, 0b111] + [0] * 23,
        [0xFFFFFFFF] + [0] * 25,
        [0x80000000] + [0] * 25,
    ]
    for idx, words in enumerate(vectors):
        arr_ptr = _alloc_bytes(emu, struct.pack("<26I", *words))
        out_ptr = _alloc_zero(emu, 8)
        st = emu.call("_nv037098rm", arr_ptr, 26, out_ptr) & 0xFFFFFFFF
        got = emu.cpu.mem_read(out_ptr, 1)[0]
        exp = rust_inforom_first_nonzero_parity(words)
        if st != 0 or got != exp:
            diffs.append(f"_nv037098rm(vec {idx}): st=0x{st:x} got={got}, expected={exp}")
    return {"name": "inforom_sen_parity_nv037098rm", "passed": not diffs, "diffs": diffs}


def check_vbios_calc_sizes_and_unpack(emu: Emulator) -> dict:
    diffs: list[str] = []
    formats = [
        b"1w1d1w4b",
        b"2b2w",
        b"2b1w1d",
        b"4b1w",
        b"1d",
        b"1d1w",
        b"1s1b1w1d",
        b"5d",
    ]
    for fmt in formats:
        fmt_ptr = _alloc_bytes(emu, fmt + b"\x00")
        p_sz = _alloc_zero(emu, 8)
        u_sz = _alloc_zero(emu, 8)
        emu.call("_nv000069rm", fmt_ptr, p_sz, u_sz)
        got_p = struct.unpack("<I", bytes(emu.cpu.mem_read(p_sz, 4)))[0]
        got_u = struct.unpack("<I", bytes(emu.cpu.mem_read(u_sz, 4)))[0]
        exp_p, exp_u = rust_bios_calc_sizes(fmt)
        if (got_p, got_u) != (exp_p, exp_u):
            diffs.append(f"_nv000069rm({fmt!r}): got {(got_p, got_u)}, expected {(exp_p, exp_u)}")

    # Unpack check (_nv000070rm)
    sample = bytes([0x80, 0x7F, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0xAA, 0xBB, 0xCC, 0xDD])
    for fmt in [b"1s1b1w1d", b"2b2w", b"2b1w1d", b"1w1d1w4b", b"1q"]:
        fmt_ptr = _alloc_bytes(emu, fmt + b"\x00")
        src_ptr = _alloc_bytes(emu, sample)
        dst_ptr = _alloc_zero(emu, 0x100)
        ub_ptr = _alloc_zero(emu, 8)
        fc_ptr = _alloc_zero(emu, 8)
        got_st = emu.call("_nv000070rm", fmt_ptr, src_ptr, dst_ptr, ub_ptr, fc_ptr) & 0xFFFFFFFF
        exp_st, exp_vals, exp_ub, exp_fc = rust_bios_unpack_data(fmt, sample)
        if got_st != exp_st:
            diffs.append(f"_nv000070rm({fmt!r}) status: got 0x{got_st:x}, expected 0x{exp_st:x}")
        elif exp_st == 0:
            got_ub = struct.unpack("<I", bytes(emu.cpu.mem_read(ub_ptr, 4)))[0]
            got_fc = struct.unpack("<I", bytes(emu.cpu.mem_read(fc_ptr, 4)))[0]
            got_vals = list(struct.unpack(f"<{exp_fc}I", bytes(emu.cpu.mem_read(dst_ptr, exp_fc * 4))))
            if (got_ub, got_fc, got_vals) != (exp_ub, exp_fc, exp_vals):
                diffs.append(
                    f"_nv000070rm({fmt!r}): got {(got_ub, got_fc, got_vals)}, expected {(exp_ub, exp_fc, exp_vals)}"
                )
    return {"name": "vbios_calc_sizes_and_unpack_nv000069rm_nv000070rm", "passed": not diffs, "diffs": diffs}


def check_boot_id_and_tegra_gsp_capability(emu: Emulator) -> dict:
    diffs: list[str] = []
    # _nv030823rm(pGpu): reads boot0 at +0xde0, boot42 at +0xde4, writes decoded fields at +0xd00..+0xd34
    boot_cases = [
        ("GV100", 0x1400_00A1, 0x1401_0000),
        ("T194/GV11B", 0x0000_1940, 0x14B1_0000),
        ("T234/GA10B", 0x0000_2340, 0x17B1_0000),
        ("T264/GB20B", 0x0000_2640, 0x1BB1_0000),
        ("GH100", 0x1800_00A1, 0x1801_0203),
    ]
    for name, b0, b42 in boot_cases:
        gpu = _alloc_zero(emu, 0x1000)
        emu.cpu.mem_write(gpu + 0xDE0, struct.pack("<II", b0, b42))
        emu.call("_nv030823rm", gpu)
        got = {
            "architecture": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD00, 4)))[0],
            "implementation": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD04, 4)))[0],
            "chip_id": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD0C, 4)))[0],
            "major_rev": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD2C, 4)))[0],
            "minor_rev": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD30, 4)))[0],
            "minor_ext_rev": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD34, 4)))[0],
            "boot0_arch": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD14, 4)))[0],
            "boot0_impl": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD10, 4)))[0],
            "boot0_major": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD18, 4)))[0],
            "boot0_minor": struct.unpack("<I", bytes(emu.cpu.mem_read(gpu + 0xD1C, 4)))[0],
        }
        exp = rust_boot_id_decode(b0, b42)
        if got != exp:
            diffs.append(f"_nv030823rm({name}): got {got}, expected {exp}")

    # _nv031458rm(boot42, gpu, soc_display, &default_enabled)
    # Hook _nv036619rm (vgpu_host predicate) -> return 0 (bare-metal / SoC)
    emu.install("_nv036619rm", lambda _args: 0)
    cap_cases = [
        ("GV100", 0x1400_0000, False),
        ("TU102", 0x1620_0000, False),
        ("GA100", 0x1700_0000, False),
        ("GB202", 0x1B20_0000, False),
        ("GB20B_discrete", 0x1BB0_0000, False),
        ("T194_soc_disp", 0x14B0_0000, True),
        ("T234_soc_disp", 0x17B0_0000, True),
        ("T264_soc_disp", 0x1BB0_0000, True),
    ]
    for name, b42, soc_disp in cap_cases:
        def_ptr = _alloc_zero(emu, 8)
        got_sup = (emu.call("_nv031458rm", b42, 0, 1 if soc_disp else 0, def_ptr) & 0xFF) != 0
        got_def = emu.cpu.mem_read(def_ptr, 1)[0] != 0
        exp_sup, exp_def = rust_firmware_capability(b42, soc_disp, False)
        if (got_sup, got_def) != (exp_sup, exp_def):
            diffs.append(f"_nv031458rm({name}): got {(got_sup, got_def)}, expected {(exp_sup, exp_def)}")
    return {"name": "boot_id_and_tegra_gsp_capability_nv030823rm_nv031458rm", "passed": not diffs, "diffs": diffs}


def run_offline_checks() -> list[dict]:
    """Run pure-Python InfoROM/VBIOS/boot-ID reference self-checks without Unicorn."""
    diffs: list[str] = []
    if rust_inforom_packed_object_size(b"3s2bwdq") != 3 + 2 + 2 + 4 + 8:
        diffs.append("rust_inforom_packed_object_size mismatch")
    if rust_inforom_packed_object_size(b"3n") != 0:
        diffs.append("odd nibble count must return 0")
    ok, unpacked = rust_inforom_unpack_object(b"2bw", bytes([0x11, 0x22, 0x34, 0x12]))
    expected = struct.pack("<III", 0x11, 0x22, 0x1234)
    if not ok or unpacked != expected:
        diffs.append(
            f"rust_inforom_unpack_object unexpected result: ok={ok} got={unpacked.hex()} expected={expected.hex()}"
        )
    if rust_inforom_first_nonzero_parity([0, 0, 0x07]) != 1:
        diffs.append("rust_inforom_first_nonzero_parity mismatch")
    return [{"name": "vbios_inforom_tegra_reference_offline", "passed": not diffs, "diffs": diffs}]


def run_checks() -> list[dict]:
    from rmapi_binary_emulator import Emulator

    emu = Emulator()
    # Stub _nv047869rm / _nv046744rm / _nv046745rm (RM logging/asserts) and _nv028876rm (memcpy)
    for noop in ("_nv047869rm", "_nv046744rm", "_nv046745rm"):
        if noop in emu.by_name:
            emu.install(noop, lambda _args: 0)

    if "_nv028876rm" in emu.by_name:
        def _memcpy(args):
            dst, src, cnt = args[0], args[1], args[2] & 0xFFFFFFFF
            if cnt:
                emu.write(dst, emu.read(src, cnt))
            return dst

        emu.install("_nv028876rm", _memcpy)

    checks = [
        check_inforom_packed_object_size(emu),
        check_inforom_unpack_object(emu),
        check_inforom_validate_object_header(emu),
        check_inforom_rfr_block_checksum(emu),
        check_inforom_sen_parity(emu),
        check_vbios_calc_sizes_and_unpack(emu),
        check_boot_id_and_tegra_gsp_capability(emu),
    ]
    return checks


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Binary & reference oracle for InfoROM, VBIOS, and Tegra SoC.")
    ap.add_argument(
        "--check-offline",
        action="store_true",
        help="Run pure-Python InfoROM/VBIOS reference self-checks without Unicorn",
    )
    ap.add_argument("--json", action="store_true", help="Print structured JSON output only")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    results = run_offline_checks() if args.check_offline else run_checks()
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    if args.json:
        print(json.dumps({"passed": passed, "total": total, "all_passed": passed == total, "results": results}, indent=2))
    else:
        for r in results:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"[{status}] {r['name']}")
            for d in r["diffs"]:
                print(f"    DIFF: {d}")
        print(json.dumps({"passed": passed, "total": total, "all_passed": passed == total}))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
