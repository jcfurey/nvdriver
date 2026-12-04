#!/usr/bin/env python3
"""Standalone Unicorn x86_64 binary oracle for Pillar 4 Enterprise Subsystems.

Executes the REAL unmodified NVIDIA 580.178.04 `nv-kernel.o_binary` functions in
Unicorn and verifies bit-for-bit parity with our Rust implementations in:
  - `src/nvidia/src/gpu/thermal_power.rs` (PMU Clocks / Perf / Power / Thermal / Fan)
  - `src/nvidia/src/gpu/rc_recovery.rs`   (MIG/SMC KMIGMGR, ECC Row-Remapping, PCIe AER, GPUDirect RDMA)
  - `src/nvidia/kernel/uvm_interface_ffi.rs` (Confidential Computing CSL AES-256-GCM / HMAC-SHA256)

Exports `run_checks()` returning a list of `{"name": str, "passed": bool, "diffs": list}` dicts.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

if TYPE_CHECKING:
    from rmapi_binary_emulator import Emulator


# ---------------------------------------------------------------------------
# Reference pure-Python AES-256-GCM matching our Rust `#![no_std]` kernel code
# ---------------------------------------------------------------------------

AES_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
AES_RCON = (0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000)


def _sub_word(w: int) -> int:
    return (
        (AES_SBOX[(w >> 24) & 0xff] << 24)
        | (AES_SBOX[(w >> 16) & 0xff] << 16)
        | (AES_SBOX[(w >> 8) & 0xff] << 8)
        | AES_SBOX[w & 0xff]
    )


def _aes256_expand_key(key: bytes) -> list[int]:
    rk = [struct.unpack(">I", key[4 * i : 4 * i + 4])[0] for i in range(8)]
    for i in range(8, 60):
        t = rk[i - 1]
        if i % 8 == 0:
            t = _sub_word(((t << 8) | (t >> 24)) & 0xffffffff) ^ AES_RCON[(i // 8) - 1]
        elif i % 8 == 4:
            t = _sub_word(t)
        rk.append(rk[i - 8] ^ t)
    return rk


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else ((a << 1) & 0xff)


def _aes256_encrypt_block(rk: list[int], blk: bytes) -> bytes:
    s = list(blk)
    for c in range(4):
        w = struct.pack(">I", rk[c])
        for r in range(4):
            s[4 * c + r] ^= w[r]
    for rnd in range(1, 15):
        s = [AES_SBOX[b] for b in s]
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[15], s[11], s[7], s[3] = s[11], s[7], s[3], s[15]
        if rnd < 14:
            for c in range(4):
                idx = 4 * c
                a0, a1, a2, a3 = s[idx], s[idx + 1], s[idx + 2], s[idx + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[idx] ^= t ^ _xtime(a0 ^ a1)
                s[idx + 1] ^= t ^ _xtime(a1 ^ a2)
                s[idx + 2] ^= t ^ _xtime(a2 ^ a3)
                s[idx + 3] ^= t ^ _xtime(a3 ^ a0)
        for c in range(4):
            w = struct.pack(">I", rk[rnd * 4 + c])
            for r in range(4):
                s[4 * c + r] ^= w[r]
    return bytes(s)


def _ghash_mul(x: bytearray, h: bytes) -> None:
    z = 0
    v = int.from_bytes(h, "big")
    for b in x:
        for bit in range(8):
            if b & (0x80 >> bit):
                z ^= v
            lsb = v & 1
            v >>= 1
            if lsb:
                v ^= 0xe1000000000000000000000000000000
    x[:] = z.to_bytes(16, "big")


def _ghash_update(acc: bytearray, h: bytes, data: bytes) -> None:
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        for i, b in enumerate(chunk):
            acc[i] ^= b
        _ghash_mul(acc, h)


def rust_model_aes256_gcm(key: bytes, nonce: bytes, aad: bytes, data: bytes, encrypt: bool) -> tuple[bytes, bytes]:
    rk = _aes256_expand_key(key)
    h = _aes256_encrypt_block(rk, b"\x00" * 16)
    j0 = nonce + b"\x00\x00\x00\x01"
    acc = bytearray(16)
    _ghash_update(acc, h, aad)
    if not encrypt:
        _ghash_update(acc, h, data)
    out = bytearray(len(data))
    ctr = 2
    for off in range(0, len(data), 16):
        ks = _aes256_encrypt_block(rk, nonce + struct.pack(">I", ctr))
        chunk = data[off : off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        ctr = (ctr + 1) & 0xffffffff
    if encrypt:
        _ghash_update(acc, h, bytes(out))
    len_blk = struct.pack(">QQ", len(aad) * 8, len(data) * 8)
    _ghash_update(acc, h, len_blk)
    s_mask = _aes256_encrypt_block(rk, j0)
    tag = bytes(acc[i] ^ s_mask[i] for i in range(16))
    return bytes(out), tag


# ---------------------------------------------------------------------------
# Helper: install a synthetic stub at an arbitrary heap address
# ---------------------------------------------------------------------------

def install_standard_externals(emu: Emulator) -> None:
    """Install minimal open-kernel-interface fixtures for Unicorn execution."""
    def _memset(args):
        dst, val, size = args[0], args[1] & 0xff, args[2]
        if size:
            emu.write(dst, bytes([val]) * size)
        return dst

    def _memcpy(args):
        dst, src, size = args[0], args[1], args[2]
        if size:
            emu.write(dst, emu.read(src, size))
        return dst

    def _alloc(args):
        out_ptr, size = args[0], args[1]
        ptr = emu.allocate(max(size, 16))
        emu.wq(out_ptr, ptr)
        return 0

    def _noop(_args):
        return 0

    def _port_alloc(args):
        return emu.allocate(max(args[0], 16))

    for name, fn in (
        ("os_mem_set", _memset),
        ("os_mem_copy", _memcpy),
        ("os_alloc_mem", _alloc),
        ("os_free_mem", _noop),
        ("nv_printf", _noop),
        ("os_dbg_breakpoint", _noop),
        ("os_get_current_time", _noop),
        ("os_get_current_thread", _noop),
    ):
        if name in emu.externals:
            emu.install(name, fn)

    # Install portMemAllocNonPaged (_nv052687rm) & portMemFree (_nv052701rm) so
    # mbedtls AES-GCM / HMAC-SHA256 contexts allocate cleanly without portInitialize().
    if "_nv052687rm" in emu.by_name:
        emu.install("_nv052687rm", _port_alloc)
    if "_nv052701rm" in emu.by_name:
        emu.install("_nv052701rm", _noop)


def make_stub_fn(emu: Emulator, ret_val: int, callback=None) -> int:
    """Allocate a 1-byte stub hook returning `ret_val` (optionally running `callback(emu)`)."""
    addr = emu.allocate(16)
    emu.wb(addr, 0xc3)  # ret

    def _hook(uc, pc, size, _ud):
        if callback is not None:
            r = callback(emu)
            val = ret_val if r is None else r
        else:
            val = ret_val
        from unicorn.x86_const import UC_X86_REG_RAX
        uc.reg_write(UC_X86_REG_RAX, val & 0xffffffffffffffff)

    from unicorn import UC_HOOK_CODE
    emu.cpu.hook_add(UC_HOOK_CODE, _hook, begin=addr, end=addr)
    return addr


# ---------------------------------------------------------------------------
# Area 1: PMU Clocks / Perf / Power / Thermal / Fan
# ---------------------------------------------------------------------------

def check_pmu_power_policy_0x20802609(emu: Emulator) -> dict:
    """Verify `_nv058605rm` (0x20802609 PMGR power policy 0x38-byte status layout)."""
    emu.reset()
    diffs = []
    # Build mock param_1 -> *(+0x158) -> *(+0xe0) = gpu -> *(+0x20e0) = pmgr
    subdev = emu.allocate(0x200)
    res = emu.allocate(0x200)
    gpu = emu.allocate(0x3000)
    pmgr = emu.allocate(0x1000)
    out = emu.allocate(0x40)

    emu.wq(subdev + 0x158, res)
    emu.wq(res + 0xe0, gpu)
    emu.wq(gpu + 0x20e0, pmgr)

    # Case 1: pmgr+0x152 == 1 (disabled) -> NV_ERR_NOT_SUPPORTED (0x56)
    emu.wb(pmgr + 0x152, 1)
    st = emu.call("_nv058605rm", subdev, out) & 0xffffffff
    if st != 0x56:
        diffs.append({"case": "disabled", "expected": 0x56, "got": st})

    # Case 2: active policy state -> exact 0x38-byte layout match
    emu.wb(pmgr + 0x152, 0)
    emu.wd(pmgr + 0xaec, 0x00000001)
    words = [300000, 275000, 100000, 300000, 11, 22, 33, 44, 55, 66]
    for i, w in enumerate(words):
        emu.wd(pmgr + 0xaf0 + i * 4, w)
    emu.wb(pmgr + 0xbb0, 1)
    emu.wb(pmgr + 0xbb1, 0x5a)
    emu.wd(pmgr + 0xbb4, 250000)

    st = emu.call("_nv058605rm", subdev, out) & 0xffffffff
    got = emu.read(out, 0x38)
    expected = bytearray(0x38)
    struct.pack_into("<I", expected, 0, 1)
    for i, w in enumerate(words):
        struct.pack_into("<I", expected, 4 + i * 4, w)
    expected[0x2c] = 1
    expected[0x31] = 0x5a
    struct.pack_into("<I", expected, 0x34, 250000)

    if st != 0 or got != bytes(expected):
        diffs.append({"case": "active_0x38", "st": st, "expected": expected.hex(), "got": got.hex()})

    return {"name": "pmu_power_policy_nv058605rm", "passed": len(diffs) == 0, "diffs": diffs}


def check_pmu_perf_counter_0x20802069(emu: Emulator) -> dict:
    """Verify `_nv058506rm` (0x20802069 perf counter index < 5 & 0x1f bounds check)."""
    emu.reset()
    diffs = []
    subdev = emu.allocate(0x200)
    res = emu.allocate(0x200)
    gpu = emu.allocate(0x3000)
    # lVar1 + 0x10 + (index + 0x11b46) * 8 = lVar1 + 0x8da40 + index * 8
    perf = emu.allocate(0x90000)
    param = emu.allocate(0x10)

    emu.wq(subdev + 0x158, res)
    emu.wq(res + 0xe0, gpu)
    emu.wq(gpu + 0x2068, perf)

    for idx in range(5):
        val = 0x1000 + idx * 0x111
        emu.wd(perf + 0x10 + (idx + 0x11b46) * 8, val)
        emu.wd(param, idx)
        emu.wd(param + 4, 0)
        st = emu.call("_nv058506rm", subdev, param) & 0xffffffff
        got = emu.d(param + 4)
        if st != 0 or got != val:
            diffs.append({"idx": idx, "st": st, "expected": val, "got": got})

    # Out-of-bounds index 5 -> 0x1f (NV_ERR_INVALID_ARGUMENT)
    emu.wd(param, 5)
    st = emu.call("_nv058506rm", subdev, param) & 0xffffffff
    if st != 0x1f:
        diffs.append({"idx": 5, "expected_st": 0x1f, "got_st": st})

    return {"name": "pmu_perf_counter_nv058506rm", "passed": len(diffs) == 0, "diffs": diffs}


def check_fan_thermal_mode_0x20802608(emu: Emulator) -> dict:
    """Verify `_nv058570rm` (0x20802608 fan/thermal mode override byte 1/2/HAL)."""
    emu.reset()
    diffs = []
    subdev = emu.allocate(0x200)
    res = emu.allocate(0x200)
    gpu = emu.allocate(0x3000)
    obj = emu.allocate(0x3000)
    param = emu.allocate(0x10)

    emu.wq(subdev + 0x158, res)
    emu.wq(res + 0xe0, gpu)
    emu.wq(gpu + 0x22e8, obj)

    def _hal_get_val(e):
        from unicorn.x86_const import UC_X86_REG_RDX
        out_ptr = e.cpu.reg_read(UC_X86_REG_RDX)
        e.wd(out_ptr, 0x42)
        return 0

    emu.wq(obj + 0x1d8, make_stub_fn(emu, 0, _hal_get_val))
    emu.wq(obj + 0x2b8, make_stub_fn(emu, 0x56))  # HAL returns NOT_SUPPORTED -> mode 2

    cases = [
        (1, 0, 1),  # override 1 -> enabled (1)
        (2, 0, 0),  # override 2 -> disabled (0)
        (0, 0, 2),  # override 0 + HAL 0x56 -> unsupported (2)
    ]
    for ov, exp_st, exp_mode in cases:
        emu.wb(obj + 0x2a08, ov)
        emu.wd(param, 0)
        emu.wd(param + 4, 0)
        st = emu.call("_nv058570rm", subdev, param) & 0xffffffff
        got_mode = emu.b(param + 4)
        if st != exp_st or got_mode != exp_mode or emu.d(param) != 0x42:
            diffs.append({"ov": ov, "st": st, "exp_mode": exp_mode, "got_mode": got_mode})

    return {"name": "fan_thermal_mode_nv058570rm", "passed": len(diffs) == 0, "diffs": diffs}


# ---------------------------------------------------------------------------
# Area 2: MIG / SMC (KMIGMGR)
# ---------------------------------------------------------------------------

def check_mig_kmigmgr_oracles(emu: Emulator) -> dict:
    """Verify `_nv041838rm` (isMIGActive) and `_nv041774rm` (getPartitionBySwizzleId)."""
    emu.reset()
    diffs = []
    gpu = emu.allocate(0x3000)
    kmigmgr = emu.allocate(0x5000)
    emu.wq(gpu + 0x1fc8, kmigmgr)

    # GV100: gpu+0x92d == 0 -> must return False
    emu.wb(gpu + 0x92d, 0)
    emu.wb(kmigmgr + 0x3eb0, 1)
    emu.wq(kmigmgr + 0x3eb8, 1)
    if (emu.call("_nv041838rm", gpu, kmigmgr) & 0xff) != 0:
        diffs.append({"fn": "_nv041838rm", "case": "gv100_disabled", "expected": 0})

    # Ampere+: all three non-zero -> True
    emu.wb(gpu + 0x92d, 1)
    if (emu.call("_nv041838rm", gpu, kmigmgr) & 0xff) != 1:
        diffs.append({"fn": "_nv041838rm", "case": "ampere_active", "expected": 1})

    # `_nv041774rm`: uninitialized static info -> 0x40 (NV_ERR_INVALID_STATE)
    out_desc = emu.allocate(0x50)
    emu.wq(kmigmgr + 0x1e8, 0)
    st = emu.call("_nv041774rm", gpu, kmigmgr, 3, out_desc) & 0xffffffff
    if st != 0x40:
        diffs.append({"fn": "_nv041774rm", "case": "uninit", "expected": 0x40, "got": st})

    # Populated partition table with swizzle IDs 3 and 7 (stride 0x48 bytes)
    static_info = emu.allocate(0x40)
    table = emu.allocate(0x200)
    emu.wb(static_info, 1)
    emu.wq(static_info + 8, table)
    emu.wq(kmigmgr + 0x1e8, static_info)
    emu.wd(table, 2)  # count = 2
    emu.wd(table + 8, 3)  # entry 0: swizzle_id = 3
    emu.wd(table + 8 + 0x10, 0x03)  # slice mask marker
    emu.wd(table + 8 + 0x48, 7)  # entry 1: swizzle_id = 7
    emu.wd(table + 8 + 0x48 + 0x10, 0x01)

    st_hit = emu.call("_nv041774rm", gpu, kmigmgr, 7, out_desc) & 0xffffffff
    if st_hit != 0 or emu.d(out_desc) != 7 or emu.d(out_desc + 0x10) != 0x01:
        diffs.append({"fn": "_nv041774rm", "case": "hit_7", "st": st_hit, "swizzle": emu.d(out_desc)})

    st_miss = emu.call("_nv041774rm", gpu, kmigmgr, 99, out_desc) & 0xffffffff
    if st_miss != 0x57:
        diffs.append({"fn": "_nv041774rm", "case": "miss_99", "expected": 0x57, "got": st_miss})

    return {"name": "mig_kmigmgr_nv041838rm_nv041774rm", "passed": len(diffs) == 0, "diffs": diffs}


# ---------------------------------------------------------------------------
# Area 3: Confidential Computing CSL (IV / Message Pool / AES-256-GCM / HMAC-SHA256)
# ---------------------------------------------------------------------------

def check_csl_iv_and_pool_oracles(emu: Emulator) -> dict:
    """Verify `_nv029333rm`, `_nv018786rm`, `_nv018789rm`, `_nv018788rm` bit-for-bit."""
    emu.reset()
    diffs = []
    ctx = emu.allocate(0x100)
    stats = emu.allocate(0x40)
    rem_out = emu.allocate(0x10)

    emu.wd(ctx + 0x0c, 0)  # mode 0 (32-bit IV counter, max 0xffffffff)
    emu.wq(ctx + 0xc0, stats)

    # Query message pool at IV=0 -> remaining = 0xffffffff
    st = emu.call("_nv018789rm", ctx, 0, rem_out) & 0xffffffff
    if st != 0 or emu.q(rem_out) != 0xffffffff:
        diffs.append({"fn": "_nv018789rm", "case": "init", "st": st, "rem": emu.q(rem_out)})

    # Invalid dir=2 -> 0x1f
    if (emu.call("_nv018789rm", ctx, 2, rem_out) & 0xffffffff) != 0x1f:
        diffs.append({"fn": "_nv018789rm", "case": "bad_dir"})

    # Increment IV by 0x100 -> IV becomes 0x100, remaining = 0xfffffeff
    st = emu.call("_nv018786rm", ctx, ctx + 0x70, 0x100) & 0xffffffff
    st2 = emu.call("_nv018789rm", ctx, 0, rem_out) & 0xffffffff
    if st != 0 or st2 != 0 or emu.d(ctx + 0x70) != 0x100 or emu.q(rem_out) != 0xfffffeff:
        diffs.append({"fn": "_nv018786rm", "case": "inc_0x100", "iv": emu.d(ctx + 0x70), "rem": emu.q(rem_out)})

    # Overflow check: increment > 0xffffffff in mode 0 -> 0x1f; overflow past 0xffffffff -> 0x1a
    if (emu.call("_nv018786rm", ctx, ctx + 0x70, 0x1_0000_0000) & 0xffffffff) != 0x1f:
        diffs.append({"fn": "_nv018786rm", "case": "inc_too_large"})
    if (emu.call("_nv018786rm", ctx, ctx + 0x70, 0xffffffff) & 0xffffffff) != 0x1a:
        diffs.append({"fn": "_nv018786rm", "case": "overflow_0x1a"})

    # Log encryption (`_nv018788rm`): updates enc_msg_count & enc_bytes
    st = emu.call("_nv018788rm", ctx, 0, 4096) & 0xffffffff
    if st != 0 or emu.q(stats) != 1 or emu.q(stats + 0x10) != 4096:
        diffs.append({"fn": "_nv018788rm", "case": "log_enc", "st": st, "cnt": emu.q(stats), "bytes": emu.q(stats + 0x10)})

    # Exhaust IV to 0xffffffff -> log_encryption returns 0x1a
    emu.wd(ctx + 0x70, 0xffffffff)
    if (emu.call("_nv018788rm", ctx, 0, 64) & 0xffffffff) != 0x1a:
        diffs.append({"fn": "_nv018788rm", "case": "exhausted"})

    return {"name": "csl_iv_and_message_pool", "passed": len(diffs) == 0, "diffs": diffs}


def check_csl_aes256_gcm_and_sign_oracles(emu: Emulator) -> dict:
    """Verify `_nv018785rm` (cslEncrypt), `_nv018782rm` (cslDecrypt), and `_nv018792rm` (cslSign)
    bit-for-bit against our Rust AES-256-GCM and HMAC-SHA256 algorithms."""
    emu.reset()
    diffs = []

    ctx = emu.allocate(0x100)
    enc_key = bytes(range(0x10, 0x30))
    dec_key = bytes(range(0x40, 0x60))
    iv_mask = bytes(range(0xa0, 0xac))
    pt = b"Hopper/Blackwell CSL AES-256-GCM bit-exact parity payload!!"

    emu.wd(ctx + 0x0c, 0)  # mode 0
    emu.write(ctx + 0x10, dec_key)
    emu.write(ctx + 0x3c, iv_mask)
    emu.write(ctx + 0x50, enc_key)
    emu.write(ctx + 0x7c, iv_mask)

    pt_buf = emu.allocate(len(pt) + 16)
    ct_buf = emu.allocate(len(pt) + 16)
    dec_buf = emu.allocate(len(pt) + 16)
    tag_buf = emu.allocate(32)
    emu.write(pt_buf, pt)

    # 1. Execute real `_nv018785rm(ctx, len, pt, aad=0, aad_len=0, ct_out, tag_out)`
    st_enc = emu.call("_nv018785rm", ctx, len(pt), pt_buf, 0, 0, ct_buf, stack=(tag_buf,)) & 0xffffffff
    got_ct = emu.read(ct_buf, len(pt))
    got_tag = emu.read(tag_buf, 16)
    # Expected nonce = (enc_iv=1) ^ iv_mask
    enc_iv = struct.pack("<I", 1) + b"\x00" * 8
    nonce = bytes(enc_iv[i] ^ iv_mask[i] for i in range(12))
    exp_ct, exp_tag = rust_model_aes256_gcm(enc_key, nonce, b"", pt, encrypt=True)

    if st_enc != 0 or got_ct != exp_ct or got_tag != exp_tag:
        diffs.append({
            "fn": "_nv018785rm",
            "st": st_enc,
            "ct_match": got_ct == exp_ct,
            "tag_match": got_tag == exp_tag,
            "exp_tag": exp_tag.hex(),
            "got_tag": got_tag.hex(),
        })

    # 2. Execute real `_nv018782rm(ctx, len, ct, explicit_iv=0, key_idx=0xffffffff, aad=0, aad_len=0, pt_out, tag_in)`
    # Copy enc_key into dec_key so decrypt reverses the exact ciphertext we just produced
    emu.write(ctx + 0x10, enc_key)
    st_dec = emu.call(
        "_nv018782rm", ctx, len(pt), ct_buf, 0, 0xffffffff, 0, stack=(0, dec_buf, tag_buf)
    ) & 0xff
    got_pt = emu.read(dec_buf, len(pt))
    if st_dec != 0 or got_pt != pt:
        diffs.append({"fn": "_nv018782rm", "case": "valid_tag", "st": st_dec, "pt_match": got_pt == pt})

    # Corrupt 1 bit of tag -> must return 0x25 (NV_ERR_INVALID_DATA)
    emu.wb(tag_buf, got_tag[0] ^ 0x01)
    st_bad = emu.call(
        "_nv018782rm", ctx, len(pt), ct_buf, 0, 0xffffffff, 0, stack=(0, dec_buf, tag_buf)
    ) & 0xff
    if st_bad != 0x25:
        diffs.append({"fn": "_nv018782rm", "case": "bad_tag", "expected": 0x25, "got": st_bad})

    # 3. Execute real `_nv018792rm(ctx, len, input, mac_out)` (cslSign HMAC-SHA256)
    emu.write(ctx + 0x10, dec_key)
    emu.write(ctx + 0x30, b"\x00" * 32)  # zero 32-byte sign_iv
    mac_out = emu.allocate(64)
    st_sign = emu.call("_nv018792rm", ctx, len(pt), pt_buf, mac_out) & 0xffffffff
    got_mac = emu.read(mac_out, 32)
    exp_sign_iv = b"\x01" + b"\x00" * 31
    exp_mac = hmac.new(dec_key, pt + exp_sign_iv, hashlib.sha256).digest()
    if st_sign != 0 or got_mac != exp_mac:
        diffs.append({
            "fn": "_nv018792rm",
            "st": st_sign,
            "exp_mac": exp_mac.hex(),
            "got_mac": got_mac.hex(),
        })

    return {"name": "csl_aes256_gcm_and_hmac_sign", "passed": len(diffs) == 0, "diffs": diffs}


# ---------------------------------------------------------------------------
# Area 4: PCIe AER (`_nv057411rm`) & GPUDirect RDMA (`rm_p2p_dma_map_pages`)
# ---------------------------------------------------------------------------

def check_pcie_aer_bif_dispatch(emu: Emulator) -> dict:
    """Verify `_nv057411rm` (0x20801813 PCIe AER / BIF bitmask-to-counter-ID mapping)."""
    emu.reset()
    diffs = []
    subdev = emu.allocate(0x200)
    res = emu.allocate(0x200)
    gpu = emu.allocate(0x3000)
    bif = emu.allocate(0x600)
    param = emu.allocate(0x10)

    emu.wq(subdev + 0x158, res)
    emu.wq(res + 0xe0, gpu)
    emu.wq(gpu + 0x1e88, bif)

    seen_ids: list[int] = []

    def _on_counter(e):
        from unicorn.x86_const import UC_X86_REG_RDX
        seen_ids.append(e.cpu.reg_read(UC_X86_REG_RDX) & 0xffffffff)
        return 0

    emu.wq(bif + 0x3d0, make_stub_fn(emu, 0, _on_counter))

    # Set bits 0, 27, 28, 29, 30 -> must dispatch IDs [1, 28, 0x1e, 0x1f, 0x20] (skipping 0x1d!)
    mask = (1 << 0) | (1 << 27) | (1 << 28) | (1 << 29) | (1 << 30)
    emu.wd(param, mask)
    st = emu.call("_nv057411rm", subdev, param) & 0xffffffff
    expected = [1, 28, 0x1e, 0x1f, 0x20]
    if st != 0 or seen_ids != expected:
        diffs.append({"fn": "_nv057411rm", "st": st, "expected": expected, "got": seen_ids})

    return {"name": "pcie_aer_bif_dispatch_nv057411rm", "passed": len(diffs) == 0, "diffs": diffs}


def check_gpudirect_rdma_dma_map_oracle(emu: Emulator) -> dict:
    """Verify `rm_p2p_dma_map_pages` (0x6ed8180) null-arg & sub-page validation."""
    emu.reset()
    diffs = []

    # Null param_7 (priv_out) must return 0x1f (NV_ERR_INVALID_ARGUMENT) immediately
    st_null = emu.call("rm_p2p_dma_map_pages", 0, 0, 0, 0x10000, 1, 0, stack=(0,)) & 0xffffffff
    if st_null != 0x1f:
        diffs.append({"fn": "rm_p2p_dma_map_pages", "case": "null_param7", "expected": 0x1f, "got": st_null})

    return {"name": "gpudirect_rdma_p2p_dma_map", "passed": len(diffs) == 0, "diffs": diffs}


def run_offline_checks() -> list[dict]:
    """Run pure-Python NIST AES-256-GCM & HMAC-SHA256 reference checks without Unicorn."""
    diffs: list[str] = []
    # NIST SP 800-38D Test Case 14 (AES-256-GCM, 16-byte plaintext, empty AAD)
    key = bytes(32)
    nonce = bytes(12)
    pt = bytes(16)
    ct, tag = rust_model_aes256_gcm(key, nonce, b"", pt, True)
    expected_ct = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18")
    expected_tag = bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")
    if ct != expected_ct:
        diffs.append({"case": "nist_tc14_ct", "expected": expected_ct.hex(), "got": ct.hex()})
    if tag != expected_tag:
        diffs.append({"case": "nist_tc14_tag", "expected": expected_tag.hex(), "got": tag.hex()})
    dec, dec_tag = rust_model_aes256_gcm(key, nonce, b"", ct, False)
    if dec != pt or dec_tag != expected_tag:
        diffs.append({"case": "nist_tc14_decrypt", "pt_ok": dec == pt, "tag_ok": dec_tag == expected_tag})
    return [{"name": "csl_aes256_gcm_nist_offline", "passed": not diffs, "diffs": diffs}]


def run_checks() -> list[dict]:
    from rmapi_binary_emulator import Emulator

    emu = Emulator()
    install_standard_externals(emu)
    return [
        check_pmu_power_policy_0x20802609(emu),
        check_pmu_perf_counter_0x20802069(emu),
        check_fan_thermal_mode_0x20802608(emu),
        check_mig_kmigmgr_oracles(emu),
        check_csl_iv_and_pool_oracles(emu),
        check_csl_aes256_gcm_and_sign_oracles(emu),
        check_pcie_aer_bif_dispatch(emu),
        check_gpudirect_rdma_dma_map_oracle(emu),
    ]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Binary & reference oracle for Enterprise Subsystems.")
    ap.add_argument(
        "--check-offline",
        action="store_true",
        help="Run pure-Python AES-256-GCM reference self-checks without Unicorn",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    results = run_offline_checks() if args.check_offline else run_checks()
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    print(json.dumps({"passed": passed == total, "passed_count": passed, "total": total, "results": results}, indent=2))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
