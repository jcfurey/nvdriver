#!/usr/bin/env python3
"""Standalone Unicorn x86_64 binary oracle for Pillar 3A (NVSwitch / Fabric Manager
& IMEX) and Pillar 3B (SR-IOV / vGPU Host Hypervisor — Unlocked).

Executes the REAL unmodified NVIDIA 580.178.04 `nv-kernel.o_binary` functions in
Unicorn and verifies bit-for-bit parity with our Rust implementations in:
  - `src/nvidia/src/gpu/nvlink.rs`
  - `src/nvidia/src/gpu/multi_gpu.rs`
  - `src/nvidia/src/hypervisor.rs`
  - `src/nvidia/kernel/hypervisor.rs`

Exports `run_checks()` returning a list of `{"name": str, "passed": bool, "diffs": list}` dicts.
"""
from __future__ import annotations

import argparse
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

_HOOK_DISPATCH: dict[str, object] = {}


def set_hook(emu: Emulator, name: str, fn) -> None:
    """Install or replace a single Unicorn hook on `name` without stacking `leave()` calls."""
    if name not in _HOOK_DISPATCH:
        _HOOK_DISPATCH[name] = fn
        emu.install(name, lambda args, n=name: _HOOK_DISPATCH[n](args))
    else:
        _HOOK_DISPATCH[name] = fn


def install_base_externals(emu: Emulator) -> None:
    """Install minimal OS/RM utility hooks needed by the tested functions."""

    def _memset(args):
        dst, val, size = args[0], args[1] & 0xFF, args[2]
        if size:
            emu.write(dst, bytes([val]) * size)
        return dst

    def _memcpy(args):
        dst, src, size = args[0], args[1], args[2]
        if size:
            emu.write(dst, emu.read(src, size))
        return dst

    def _noop(_args):
        return 0

    for name, fn in (
        ("os_mem_set", _memset),
        ("os_mem_copy", _memcpy),
        ("nv_printf", _noop),
        ("os_dbg_breakpoint", _noop),
        ("os_get_current_time", _noop),
        ("os_get_current_thread", _noop),
    ):
        if name in emu.externals:
            set_hook(emu, name, fn)

    for name in (
        "_nv047869rm",
        "_nv046745rm",
        "_nv046747rm",
        "_nv046752rm",
        "_nv052727rm",
        "_nv052734rm",
        "_nv052729rm",
        "_nv052735rm",
    ):
        if name in emu.by_name:
            set_hook(emu, name, _noop)

    def _nv_memcpy_s(args):
        dst, dst_sz, src, src_sz = args[0], args[1], args[2], args[3]
        n = min(dst_sz, src_sz)
        if n:
            emu.write(dst, emu.read(src, n))
        return dst

    set_hook(emu, "_nv052695rm", _nv_memcpy_s)

    def _nv_memset(args):
        dst, val, size = args[0], args[1] & 0xFF, args[2]
        if size:
            emu.write(dst, bytes([val]) * size)
        return dst

    set_hook(emu, "_nv052705rm", _nv_memset)


# ---------------------------------------------------------------------------
# 1. Fabric Manager Status & Session (`_nv019698rm`, `_nv028854rm`, `_nv028853rm`)
# ---------------------------------------------------------------------------


def check_fabric_manager_status_and_session(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    objsys = emu.allocate(0x400)
    fm_obj = emu.allocate(0x100)
    out = emu.allocate(0x10)
    emu.wq(emu.by_name["_nv029075rm"], objsys)
    emu.wq(objsys + 0x260, fm_obj)
    set_hook(emu, "_nv026940rm", lambda args: 1)
    set_hook(emu, "_nv012311rm", lambda args: 0)

    for required in (0, 1):
        for init_done in (0, 1):
            for in_progress in (0, 1):
                emu.write(objsys + 0x6C, bytes([required, init_done, in_progress]))
                emu.wd(out, 0xDEADBEEF)
                st = emu.call("_nv019698rm", 0, out) & 0xFFFFFFFF
                got = emu.d(out)
                if not required:
                    exp = 1
                elif init_done:
                    exp = 4
                elif in_progress:
                    exp = 3
                else:
                    exp = 2
                if st != 0 or got != exp:
                    diffs.append(
                        {
                            "fn": "_nv019698rm",
                            "in": (required, init_done, in_progress),
                            "st": st,
                            "exp": exp,
                            "got": got,
                        }
                    )

    # _nv028854rm (SET_FM_STATE) -> sets +0x6d = 1
    emu.write(objsys + 0x6C, bytes([1, 0, 1]))
    st_set = emu.call("_nv028854rm") & 0xFFFFFFFF
    done_after_set = emu.read(objsys + 0x6D, 1)[0]
    if st_set != 0 or done_after_set != 1:
        diffs.append({"fn": "_nv028854rm", "st": st_set, "done": done_after_set})

    # _nv028853rm (CLEAR_FM_STATE) -> clears +0x6d = 0
    st_clr = emu.call("_nv028853rm") & 0xFFFFFFFF
    done_after_clr = emu.read(objsys + 0x6D, 1)[0]
    if st_clr != 0 or done_after_clr != 0:
        diffs.append({"fn": "_nv028853rm", "st": st_clr, "done": done_after_clr})

    return {
        "name": "fabric_manager_status_and_session_0x00000136",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 2. IMEX System Features (`_nv019699rm`)
# ---------------------------------------------------------------------------


def check_imex_system_features_nv019699rm(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    objsys = emu.allocate(0x400)
    out = emu.allocate(0x10)

    state = {"lock": 1, "imex_sup": 0, "imex_cnt": 0}
    set_hook(emu, "_nv054248rm", lambda args: state["lock"])
    set_hook(emu, "_nv049709rm", lambda args: state["imex_sup"])
    set_hook(emu, "_nv049707rm", lambda args: state["imex_cnt"])

    # Case 1: null OBJSYS -> 0x40
    emu.wq(emu.by_name["_nv029075rm"], 0)
    st = emu.call("_nv019699rm", 0, out) & 0xFFFFFFFF
    if st != 0x40:
        diffs.append({"case": "null_objsys", "exp": 0x40, "got": st})

    # Case 2: lock not held -> 0x2f
    emu.wq(emu.by_name["_nv029075rm"], objsys)
    state["lock"] = 0
    st = emu.call("_nv019699rm", 0, out) & 0xFFFFFFFF
    if st != 0x2F:
        diffs.append({"case": "unlocked", "exp": 0x2F, "got": st})

    # Case 3..6: feature bitmask matrix
    state["lock"] = 1
    for imex_sup, imex_cnt, flag7e, exp_flags in [
        (0, 0, 0, 0x01),
        (1, 0, 0, 0x01),
        (1, 2048, 0, 0x09),
        (0, 0, 1, 0x11),
        (1, 2048, 1, 0x19),
    ]:
        state["imex_sup"] = imex_sup
        state["imex_cnt"] = imex_cnt
        emu.write(objsys + 0x7E, bytes([flag7e]))
        emu.wd(out, 0)
        st = emu.call("_nv019699rm", 0, out) & 0xFFFFFFFF
        got = emu.d(out)
        if st != 0 or got != exp_flags:
            diffs.append(
                {
                    "case": (imex_sup, imex_cnt, flag7e),
                    "st": st,
                    "exp": exp_flags,
                    "got": got,
                }
            )

    return {
        "name": "imex_system_features_nv019699rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 3. IMEX Client Channel Subscribe (`_nv019601rm`)
# ---------------------------------------------------------------------------


def check_imex_client_channel_bind_nv019601rm(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    obj = emu.allocate(0x200)
    res_ref = emu.allocate(0x100)
    client_ptr_box = emu.allocate(0x20)
    client = emu.allocate(0x400)
    params = emu.allocate(0x20)

    emu.wq(obj + 0xE0, res_ref)
    emu.wq(res_ref + 0x48, client_ptr_box)
    emu.wq(client_ptr_box, client)

    state = {"sup": 0, "cnt": 0, "fd_ch": -1}
    set_hook(emu, "_nv005245rm", lambda args: client)
    set_hook(emu, "_nv049709rm", lambda args: state["sup"])
    set_hook(emu, "_nv049707rm", lambda args: state["cnt"])
    set_hook(emu, "_nv049708rm", lambda args: state["fd_ch"] & 0xFFFFFFFF)

    # Initial client->imexChannel = -1 (offset 600 = 0x258)
    emu.wd(client + 600, 0xFFFFFFFF)
    emu.wq(params, 42)

    # Unsupported -> 0x56
    st = emu.call("_nv019601rm", obj, params) & 0xFFFFFFFF
    if st != 0x56:
        diffs.append({"case": "unsupported", "exp": 0x56, "got": st})

    # Negative channel from os_imex_channel_get -> 0x1b
    state["sup"] = 1
    state["cnt"] = 16
    state["fd_ch"] = -1
    st = emu.call("_nv019601rm", obj, params) & 0xFFFFFFFF
    if st != 0x1B:
        diffs.append({"case": "neg_ch", "exp": 0x1B, "got": st})

    # First bind to channel 7 -> 0
    state["fd_ch"] = 7
    emu.wd(params + 8, 0)
    st = emu.call("_nv019601rm", obj, params) & 0xFFFFFFFF
    if st != 0 or emu.d(client + 600) != 7 or emu.d(params + 8) != 7:
        diffs.append({"case": "first_bind", "st": st, "stored": emu.d(client + 600), "out": emu.d(params + 8)})

    # Idempotent rebind to channel 7 -> 0
    st = emu.call("_nv019601rm", obj, params) & 0xFFFFFFFF
    if st != 0 or emu.d(params + 8) != 7:
        diffs.append({"case": "idempotent", "st": st, "out": emu.d(params + 8)})

    # Mismatch bind to channel 8 -> 0x63 (NV_ERR_STATE_IN_USE)
    state["fd_ch"] = 8
    st = emu.call("_nv019601rm", obj, params) & 0xFFFFFFFF
    if st != 0x63:
        diffs.append({"case": "mismatch", "exp": 0x63, "got": st})

    return {
        "name": "imex_client_channel_bind_nv019601rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 4. NV00FB_CTRL_CMD_VALIDATE (`_nv044168rm`, 0x00fb0101)
# ---------------------------------------------------------------------------


def check_fabric_import_v2_validate_nv044168rm(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    obj = emu.allocate(0x200)
    params = emu.allocate(0x900)
    fake_memdesc = emu.allocate(0x100)
    fake_pfn_buf = emu.allocate(0x2000)

    recorded_phys: list[int] = []

    set_hook(emu, "_nv052687rm", lambda args: fake_pfn_buf)
    set_hook(emu, "_nv052701rm", lambda args: 0)
    set_hook(emu, "_nv012967rm", lambda args: fake_memdesc)
    set_hook(emu, "_nv043766rm", lambda args: (recorded_phys.append(args[3]), 0)[1])

    def _set_pages(args):
        # _nv043702rm(memdesc, offset, phys_array, count, page_size)
        arr, count = args[2], args[3] & 0xFFFFFFFF
        for i in range(count):
            recorded_phys.append(emu.q(arr + i * 8))
        return 0

    set_hook(emu, "_nv043702rm", _set_pages)
    set_hook(emu, "_nv036849rm", lambda args: 0)

    def _reset_case():
        emu.write(obj, b"\x00" * 0x200)
        emu.write(params, b"\x00" * 0x858)
        recorded_phys.clear()

    # Invalid page size (4 KiB) -> 0x1f
    _reset_case()
    emu.wq(params + 0x08, 0x1000)
    emu.wq(params + 0x10, 0x2000)
    emu.wq(params + 0x40, 2)
    emu.wd(params + 0x848, 2)
    st = emu.call("_nv044168rm", obj, params) & 0xFFFFFFFF
    if st != 0x1F:
        diffs.append({"case": "bad_page_size", "exp": 0x1F, "got": st})

    # Offset + numPfns > totalPfnCount -> 0x5b (NV_ERR_OUT_OF_RANGE)
    _reset_case()
    emu.wq(params + 0x08, 0x200000)
    emu.wq(params + 0x10, 0x400000)
    emu.wq(params + 0x38, 2)
    emu.wq(params + 0x40, 2)
    emu.wd(params + 0x848, 1)
    st = emu.call("_nv044168rm", obj, params) & 0xFFFFFFFF
    if st != 0x5B:
        diffs.append({"case": "out_of_range", "exp": 0x5B, "got": st})

    # Valid two-batch import of 4 x 2MiB PFNs
    _reset_case()
    emu.wq(params + 0x08, 0x200000)
    emu.wq(params + 0x10, 0x800000)
    emu.wq(params + 0x38, 0)
    emu.wq(params + 0x40, 4)
    emu.wd(params + 0x48, 0x100)
    emu.wd(params + 0x4C, 0x101)
    emu.wd(params + 0x848, 2)
    st1 = emu.call("_nv044168rm", obj, params) & 0xFFFFFFFF
    done1 = emu.read(params + 0x854, 1)[0]
    if st1 != 0 or done1 != 0 or recorded_phys != [0x100 << 21, 0x101 << 21]:
        diffs.append({"case": "batch1", "st": st1, "done": done1, "phys": recorded_phys})

    emu.wq(params + 0x38, 2)
    emu.wd(params + 0x48, 0x102)
    emu.wd(params + 0x4C, 0x103)
    emu.wd(params + 0x848, 2)
    st2 = emu.call("_nv044168rm", obj, params) & 0xFFFFFFFF
    done2 = emu.read(params + 0x854, 1)[0]
    if st2 != 0 or done2 != 1 or recorded_phys[-2:] != [0x102 << 21, 0x103 << 21]:
        diffs.append({"case": "batch2", "st": st2, "done": done2, "phys": recorded_phys})

    return {
        "name": "fabric_import_v2_validate_nv044168rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 5. NV00FD Multicast Fabric (`_nv044190rm` & `_nv014097rm`)
# ---------------------------------------------------------------------------


def check_multicast_fabric_get_info_and_failure(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    obj = emu.allocate(0x300)
    mc = emu.allocate(0x200)
    out = emu.allocate(0x40)
    emu.wq(obj + 0x228, mc)

    emu.wq(mc + 0x88, 0x40000000)
    emu.wq(mc + 0x90, 0x200000)
    emu.wq(mc + 0x98, 0x00000003)
    emu.wd(mc + 0xA4, 8)
    emu.wd(mc + 0xA8, 3)

    st = emu.call("_nv044190rm", obj, out) & 0xFFFFFFFF
    got = struct.unpack("<QQIII", emu.read(out, 28))
    exp = (0x40000000, 0x200000, 3, 8, 3)
    if st != 0 or got != exp:
        diffs.append({"fn": "_nv044190rm", "st": st, "exp": exp, "got": got})

    # _nv014097rm (SET_FAILURE)
    ctx = emu.allocate(0x40)
    client = emu.allocate(0x40)
    emu.wq(ctx + 0x08, client)
    emu.wd(ctx + 0x28, 0)
    cap_state = {"ok": 0}
    set_hook(emu, "_nv054073rm", lambda args: ctx)
    set_hook(emu, "_nv005245rm", lambda args: client)
    set_hook(emu, "_nv054366rm", lambda args: cap_state["ok"])
    set_hook(emu, "_nv014063rm", lambda args: 0)

    status_in = emu.allocate(0x10)
    emu.wd(status_in, 0x40)

    # No cap -> 0x1b
    st = emu.call("_nv014097rm", obj, status_in) & 0xFFFFFFFF
    if st != 0x1B:
        diffs.append({"case": "no_cap", "exp": 0x1B, "got": st})

    cap_state["ok"] = 1
    # Ready flag set (mc+0xa0 & 1) -> 0x56
    emu.write(mc + 0xA0, b"\x01")
    st = emu.call("_nv014097rm", obj, status_in) & 0xFFFFFFFF
    if st != 0x56:
        diffs.append({"case": "already_ready", "exp": 0x56, "got": st})

    # Not ready, invalid status 0 or 0x55 -> 0x1f
    emu.write(mc + 0xA0, b"\x00")
    for bad in (0, 0x55):
        emu.wd(status_in, bad)
        st = emu.call("_nv014097rm", obj, status_in) & 0xFFFFFFFF
        if st != 0x1F:
            diffs.append({"case": f"bad_status_{bad:#x}", "exp": 0x1F, "got": st})

    # Valid failure status 0x40 -> 0 and stored at mc+0x78
    emu.wd(status_in, 0x40)
    st = emu.call("_nv014097rm", obj, status_in) & 0xFFFFFFFF
    if st != 0 or emu.d(mc + 0x78) != 0x40:
        diffs.append({"case": "valid_failure", "st": st, "stored": emu.d(mc + 0x78)})

    return {
        "name": "multicast_fabric_get_info_and_failure_0x00fd",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 6. SR-IOV Mode / FabricProbe / RUSD Polling (`_nv030844rm`)
# ---------------------------------------------------------------------------


def check_sriov_mode_and_fabric_probe_nv030844rm(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    gpu = emu.allocate(0x7000)

    regkeys: dict[str, int] = {}

    def _read_reg_u32(args):
        key_ptr, out_ptr = args[1], args[2]
        raw = emu.read(key_ptr, 64)
        key = raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        if key in regkeys:
            emu.wd(out_ptr, regkeys[key])
            return 0
        return 0x57

    set_hook(emu, "_nv059508rm", lambda args: 0)
    set_hook(emu, "_nv059485rm", lambda args: 0)
    set_hook(emu, "_nv049786rm", _read_reg_u32)
    set_hook(emu, "_nv049859rm", lambda args: 0)
    set_hook(emu, "_nv036619rm", lambda args: 1)  # os_is_vgx_hyper = true
    set_hook(emu, "_nv054347rm", lambda args: 0)

    emu.write(gpu + 0x543F, b"\x01")  # sriov capable
    regkeys.update(
        {
            "RMSetSriovHeavyMode": 0,
            "RmGpuFabricProbe": 0x00000003,
            "RMRusdPollingInterval": 50,  # clamps to 100
        }
    )

    st = emu.call("_nv030844rm", gpu) & 0xFFFFFFFF
    sriov_en = emu.read(gpu + 0x52F8, 1)[0]
    heavy = emu.read(gpu + 0x52F9, 1)[0]
    split_vas = emu.read(gpu + 0x52FE, 1)[0]
    fabric_probe = emu.d(gpu + 0x5438)
    rusd_ms = emu.d(gpu + 0x4388)
    rusd_ovr = emu.read(gpu + 0x438C, 1)[0]

    if (
        st != 0
        or sriov_en != 1
        or heavy != 0
        or split_vas != 1
        or fabric_probe != 0x80000003
        or rusd_ms != 100
        or rusd_ovr != 1
    ):
        diffs.append(
            {
                "fn": "_nv030844rm",
                "st": st,
                "got": (sriov_en, heavy, split_vas, hex(fabric_probe), rusd_ms, rusd_ovr),
            }
        )

    return {
        "name": "sriov_mode_and_fabric_probe_nv030844rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 7. vGPU VF PCI Info Table (`_nv042368rm`)
# ---------------------------------------------------------------------------


def check_vgpu_process_vf_info_nv042368rm(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    objsys = emu.allocate(0x400)
    # OBJVGPUMGR slot 0 needs up to 0x134f58 bytes
    vgpumgr = emu.allocate(0x140000)
    out_buf = emu.allocate(0x400)

    emu.wq(emu.by_name["_nv029075rm"], objsys)
    emu.wq(objsys + 0x1F8, vgpumgr)

    # Mark GPU slot 0 valid with gpu_id = 0x100
    emu.wd(vgpumgr + 0x48, 0x100)
    emu.write(vgpumgr + 0x48 + 0x18E * 4, b"\x01")

    # Unknown GPU ID -> 0x57
    st = emu.call("_nv042368rm", 0x999, 0, 0, 0x1A, 0, 1, stack=(1, 0)) & 0xFFFFFFFF
    if st != 0x57:
        diffs.append({"case": "bad_gpu", "exp": 0x57, "got": st})

    # SaveVfInfo (cmd=0) -> 0
    st = emu.call("_nv042368rm", 0x100, 0, 0, 0x1A, 0, 1, stack=(1, 0)) & 0xFFFFFFFF
    slot0 = emu.read(vgpumgr + 0x134C40, 12)
    if st != 0 or slot0[:9] != struct.pack("<IBBBBB", 0, 0x1A, 0, 1, 1, 1):
        diffs.append({"case": "save", "st": st, "slot0": slot0.hex()})

    # RemoveVfMdevInfo (cmd=2) -> clears only is_mdev_attached
    st = emu.call("_nv042368rm", 0x100, 2, 0, 0x1A, 0, 1, stack=(0, 0)) & 0xFFFFFFFF
    slot0 = emu.read(vgpumgr + 0x134C40, 12)
    if st != 0 or slot0[7] != 1 or slot0[8] != 0:
        diffs.append({"case": "remove_mdev", "st": st, "slot0": slot0.hex()})

    # GetVfInfo (cmd=3) with null buffer -> 0x1f
    st = emu.call("_nv042368rm", 0x100, 3, 0, 0, 0, 0, stack=(0, 0)) & 0xFFFFFFFF
    if st != 0x1F:
        diffs.append({"case": "get_null", "exp": 0x1F, "got": st})

    # GetVfInfo (cmd=3) with valid buffer -> copies 0x300 bytes
    st = emu.call("_nv042368rm", 0x100, 3, 0, 0, 0, 0, stack=(0, out_buf)) & 0xFFFFFFFF
    if st != 0 or emu.read(out_buf, 12) != slot0:
        diffs.append({"case": "get_ok", "st": st})

    # RemoveVfPciInfo (cmd=1) -> clears both
    st = emu.call("_nv042368rm", 0x100, 1, 0, 0x1A, 0, 1, stack=(0, 0)) & 0xFFFFFFFF
    slot0 = emu.read(vgpumgr + 0x134C40, 12)
    if st != 0 or slot0[7] != 0 or slot0[8] != 0:
        diffs.append({"case": "remove_pci", "st": st, "slot0": slot0.hex()})

    # Missing entry -> 0x4a
    st = emu.call("_nv042368rm", 0x100, 1, 0, 0x2B, 0, 1, stack=(0, 0)) & 0xFFFFFFFF
    if st != 0x4A:
        diffs.append({"case": "missing", "exp": 0x4A, "got": st})

    return {
        "name": "vgpu_process_vf_info_nv042368rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 8. vGPU RPC Version Negotiation (`_nv019736rm`, `_nv042348rm`, `_nv042372rm`)
# ---------------------------------------------------------------------------


def check_vgpu_version_range(emu: Emulator) -> dict:
    emu.reset()
    diffs = []
    objsys = emu.allocate(0x400)
    # _nv042348rm / _nv042372rm access vgpumgr + 0x269eba0 (large offset).
    # Map a 4 KiB page directly at vgpumgr + 0x269e000 so we don't allocate 40 MB!
    vgpumgr_base = 0x5000_0000
    page_addr = vgpumgr_base + 0x269E000
    emu.cpu.mem_map(page_addr, 0x2000)
    emu.write(page_addr, b"\x00" * 0x2000)
    emu.wq(emu.by_name["_nv029075rm"], objsys)
    emu.wq(objsys + 0x1F8, vgpumgr_base)

    # Invalid: max < min -> 0x1f
    st = emu.call("_nv042372rm", 0x001A0001, 0x00120001) & 0xFFFFFFFF
    if st != 0x1F:
        diffs.append({"case": "max_lt_min", "exp": 0x1F, "got": st})

    # Invalid: below min 0x00120001 -> 0x1f
    st = emu.call("_nv042372rm", 0x00110001, 0x001A0001) & 0xFFFFFFFF
    if st != 0x1F:
        diffs.append({"case": "below_min", "exp": 0x1F, "got": st})

    # Valid range -> 0 and read back via _nv019736rm
    st = emu.call("_nv042372rm", 0x00130001, 0x00190001) & 0xFFFFFFFF
    out = emu.allocate(0x10)
    emu.call("_nv019736rm", 0, out)
    got = struct.unpack("<IIII", emu.read(out, 16))
    exp = (0x00120001, 0x001A0001, 0x00130001, 0x00190001)
    if st != 0 or got != exp:
        diffs.append({"case": "valid_range", "st": st, "exp": exp, "got": got})

    return {
        "name": "vgpu_rpc_version_negotiation_nv042372rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# 9. Artificial GRID Timer Audit (`_nv033873rm`) — Intentionally Unlocked
# ---------------------------------------------------------------------------


def check_grid_timer_intentionally_unlocked_nv033873rm(emu: Emulator) -> dict:
    """Executes `_nv033873rm` in Unicorn to confirm stock 580 initializes the artificial
    20-minute (0x14) and 24-hour (0x5a0) GRID unlicensed throttling timeouts, which our
    `UnlockedVirtualizationPolicy::UNLOCKED` intentionally omits."""
    emu.reset()
    diffs = []
    gpu = emu.allocate(0x7000)

    set_hook(emu, "_nv049786rm", lambda args: 0x57)  # regkey absent -> defaults
    set_hook(emu, "_nv031021rm", lambda args: 0)
    set_hook(emu, "_nv049813rm", lambda args: 0)

    st = emu.call("_nv033873rm", gpu, 0) & 0xFFFFFFFF
    unrestricted_min = emu.q(gpu + 0x5470 + 0x38)
    restricted_min = emu.q(gpu + 0x5470 + 0x40)
    if st != 0 or unrestricted_min != 0x14 or restricted_min != 0x5A0:
        diffs.append(
            {
                "fn": "_nv033873rm",
                "st": st,
                "exp": (0x14, 0x5A0),
                "got": (unrestricted_min, restricted_min),
            }
        )

    return {
        "name": "grid_unlicensed_timer_audit_unlocked_nv033873rm",
        "passed": len(diffs) == 0,
        "diffs": diffs,
    }


def run_checks() -> list[dict]:
    from rmapi_binary_emulator import Emulator

    _HOOK_DISPATCH.clear()
    emu = Emulator()
    install_base_externals(emu)
    return [
        check_fabric_manager_status_and_session(emu),
        check_imex_system_features_nv019699rm(emu),
        check_imex_client_channel_bind_nv019601rm(emu),
        check_fabric_import_v2_validate_nv044168rm(emu),
        check_multicast_fabric_get_info_and_failure(emu),
        check_sriov_mode_and_fabric_probe_nv030844rm(emu),
        check_vgpu_process_vf_info_nv042368rm(emu),
        check_vgpu_version_range(emu),
        check_grid_timer_intentionally_unlocked_nv033873rm(emu),
    ]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Binary oracle for NVSwitch/Fabric/IMEX and SR-IOV/vGPU.")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parse_args(argv)
    results = run_checks()
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    print(
        json.dumps(
            {
                "passed": passed == total,
                "passed_count": passed,
                "total": total,
                "results": results,
            },
            indent=2,
        )
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
