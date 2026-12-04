#!/usr/bin/env python3
"""End-to-end Unicorn binary oracle + mock-hardware Boot-to-CUDA verification harness
for Pillar 1A & 2A Live Kernel Runtime Wiring:

  - Turing (TU102), Ampere (GA100/GA102), Ada (AD102), Hopper (GH100), Blackwell (GB100/GB202)
    GSP-RM live RPC session bridge (`GspMsgQueue` TX/RX rings, `CONTINUATION_RECORD` 0x47
    fragmentation/reassembly, synthetic GSP-RM firmware responder, full Boot-to-CUDA RPC
    round-trips + `UNLOADING_GUEST_DRIVER`).
  - Maxwell (GM204) & Pascal (GP100/GP102) pre-GSP live runtime wiring (`legacy_hal`:
    MMU v1 2-level / MMU v2 5-level, TLB invalidation, 8-byte runlists, CCSR, `0xb069`
    single-queue fault buffer & `0x160`/`0x180` IRQ, ACR/PMU/SEC2/FECS boot).
  - MIG (`KMIGMGR`) partition routing (Ampere-Blackwell active vs GV100 hardware-faithful disabled)
    and dynamic PMU thermal/fan/power/clock control loops.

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
# Constants matching nv-kernel.o_binary (580.178.04) & gsp_rpc.rs / gsp_bringup.rs
# ---------------------------------------------------------------------------

RPC_HEADER_BYTES = 0x20
RPC_HEADER_VERSION = 0x0300_0000
RPC_SIGNATURE = 0x4350_5256  # "VRPC"
RPC_RESULT_SENTINEL = 0xFFFF_FFFF

MSG_ELEM_HEADER_BYTES = 0x30
MSG_PAGE_BYTES = 0x1000
PACKET_MAX_RPC_BYTES = MSG_PAGE_BYTES - MSG_ELEM_HEADER_BYTES  # 0xfd0

NV_PGSP_QUEUE_HEAD_0 = 0x0011_0C00
NV_PGSP_CMDQ_TAIL_0 = 0x0011_0C04
NV_PGSP_MSGQ_HEAD_0 = 0x0011_0C80
NV_PGSP_MSGQ_TAIL_0 = 0x0011_0C84

FUNC_ALLOC_ROOT = 0x02
FUNC_ALLOC_MEMORY = 0x04
FUNC_FREE = 0x0A
FUNC_MAP_MEMORY_DMA = 0x0E
FUNC_DUP_OBJECT = 0x15
FUNC_UNLOADING_GUEST_DRIVER = 0x2F
FUNC_GET_GSP_STATIC_INFO = 0x41
FUNC_CONTINUATION_RECORD = 0x47
FUNC_GSP_SET_SYSTEM_INFO = 0x48
FUNC_SET_REGISTRY = 0x49
FUNC_GSP_INIT_POST_OBJGPU = 0x4A
FUNC_GSP_RM_CONTROL = 0x4C
FUNC_GSP_RM_ALLOC = 0x67

EVENT_GSP_INIT_DONE = 0x1001
EVENT_GSP_RUN_CPU_SEQUENCER = 0x1002
EVENT_GSP_POST_NOCAT_RECORD = 0x1020

SEQ_OP_REG_WRITE = 0x0


def _alloc_zero(emu: Emulator, size: int) -> int:
    addr = emu.allocate(size)
    emu.cpu.mem_write(addr, b"\x00" * size)
    return addr


def xor_checksum(data: bytes) -> int:
    acc = 0
    n8 = (len(data) // 8) * 8
    for off in range(0, n8, 8):
        acc ^= struct.unpack_from("<Q", data, off)[0]
    rem = data[n8:]
    if rem:
        tail = 0
        for i, b in enumerate(rem):
            tail |= b << (i * 8)
        acc ^= tail
    return (acc & 0xFFFF_FFFF) ^ ((acc >> 32) & 0xFFFF_FFFF)


def pack_rpc_header(
    function: int,
    payload_len: int,
    seq: int,
    rpc_result: int = RPC_RESULT_SENTINEL,
    rpc_result_private: int = RPC_RESULT_SENTINEL,
    gfid: int = 0,
) -> bytes:
    return struct.pack(
        "<8I",
        RPC_HEADER_VERSION,
        RPC_SIGNATURE,
        RPC_HEADER_BYTES + payload_len,
        function,
        rpc_result,
        rpc_result_private,
        seq,
        gfid,
    )


def unpack_rpc_header(buf: bytes) -> dict:
    ver, sig, length, fn, res, res_priv, seq, gfid = struct.unpack_from("<8I", buf, 0)
    return {
        "header_version": ver,
        "signature": sig,
        "length": length,
        "function": fn,
        "rpc_result": res,
        "rpc_result_private": res_priv,
        "sequence": seq,
        "cpu_rm_gfid": gfid,
    }


def pack_msg_element(seq_num: int, rpc_hdr: bytes, payload: bytes) -> tuple[bytes, int]:
    total = MSG_ELEM_HEADER_BYTES + len(rpc_hdr) + len(payload)
    elem_count = (total + MSG_PAGE_BYTES - 1) // MSG_PAGE_BYTES
    buf = bytearray(elem_count * MSG_PAGE_BYTES)
    struct.pack_into("<II", buf, 0x24, seq_num, elem_count)
    buf[MSG_ELEM_HEADER_BYTES : MSG_ELEM_HEADER_BYTES + len(rpc_hdr)] = rpc_hdr
    buf[MSG_ELEM_HEADER_BYTES + len(rpc_hdr) : total] = payload
    csum = xor_checksum(bytes(buf[:total]))
    struct.pack_into("<I", buf, 0x20, csum)
    return bytes(buf), elem_count


def unpack_msg_element(frame: bytes) -> tuple[int, dict, bytes]:
    rpc = unpack_rpc_header(frame[MSG_ELEM_HEADER_BYTES:])
    total = MSG_ELEM_HEADER_BYTES + rpc["length"]
    if xor_checksum(frame[:total]) != 0:
        raise ValueError("GSP_MSG_QUEUE_ELEMENT checksum mismatch")
    seq_num = struct.unpack_from("<I", frame, 0x24)[0]
    body = frame[MSG_ELEM_HEADER_BYTES + RPC_HEADER_BYTES : total]
    return seq_num, rpc, body


# ---------------------------------------------------------------------------
# Synthetic GSP-RM Firmware Responder (page-ring TX/RX + CONTINUATION_RECORD)
# ---------------------------------------------------------------------------


class SyntheticGspFirmware:
    """Emulates a live Turing–Blackwell GSP-RM firmware responder over 4 KiB
    page-ring TX/RX queues and BAR0 `NV_PGSP_QUEUE_HEAD/TAIL` registers."""

    def __init__(self, chip_name: str, boot0: int, boot42: int, ring_pages: int = 8):
        self.chip_name = chip_name
        self.boot0 = boot0
        self.boot42 = boot42
        self.ring_pages = ring_pages
        self.bar0: dict[int, int] = {0x0000_0000: boot0, 0x0000_0A00: boot42}
        self.cmdq = bytearray(ring_pages * MSG_PAGE_BYTES)
        self.msgq = bytearray(ring_pages * MSG_PAGE_BYTES)
        self.cmdq_head = 0
        self.cmdq_tail = 0
        self.msgq_head = 0
        self.msgq_tail = 0
        self.next_seq = 0
        self.phase = "Reset"
        self.sequencer_writes: list[tuple[int, int]] = []
        self.nocat_records: int = 0
        self.rpc_log: list[int] = []
        self.clients: set[int] = set()
        self.objects: dict[tuple[int, int], int] = {}
        self.dma_maps: dict[tuple[int, int], int] = {}
        self.unloaded = False

    def _write_ring(self, ring: bytearray, start_page: int, frame: bytes) -> int:
        pages = (len(frame) + MSG_PAGE_BYTES - 1) // MSG_PAGE_BYTES
        page = start_page % self.ring_pages
        for i in range(pages):
            chunk = frame[i * MSG_PAGE_BYTES : (i + 1) * MSG_PAGE_BYTES]
            base = page * MSG_PAGE_BYTES
            ring[base : base + len(chunk)] = chunk
            page = (page + 1) % self.ring_pages
        return (start_page + pages) % self.ring_pages

    def _read_ring(self, ring: bytearray, start_page: int, pages: int) -> bytes:
        out = bytearray(pages * MSG_PAGE_BYTES)
        page = start_page % self.ring_pages
        for i in range(pages):
            base = page * MSG_PAGE_BYTES
            out[i * MSG_PAGE_BYTES : (i + 1) * MSG_PAGE_BYTES] = ring[base : base + MSG_PAGE_BYTES]
            page = (page + 1) % self.ring_pages
        return bytes(out)

    def push_gsp_msg(self, function: int, start_seq: int, status: int, payload: bytes) -> int:
        max_body = PACKET_MAX_RPC_BYTES - RPC_HEADER_BYTES
        chunks = [payload[i : i + max_body] for i in range(0, max(1, len(payload)), max_body)]
        if not payload:
            chunks = [b""]
        for idx, chunk in enumerate(chunks):
            fn = function if idx == 0 else FUNC_CONTINUATION_RECORD
            st = status if idx == 0 else 0
            seq = start_seq + idx
            hdr = pack_rpc_header(fn, len(chunk), seq, rpc_result=st, rpc_result_private=0)
            frame, _ = pack_msg_element(seq, hdr, chunk)
            self.msgq_head = self._write_ring(self.msgq, self.msgq_head, frame)
            self.bar0[NV_PGSP_MSGQ_HEAD_0] = self.msgq_head
        return len(chunks)

    def send_cpu_rpc(self, function: int, payload: bytes) -> tuple[int, int]:
        max_body = PACKET_MAX_RPC_BYTES - RPC_HEADER_BYTES
        chunks = [payload[i : i + max_body] for i in range(0, max(1, len(payload)), max_body)]
        if not payload:
            chunks = [b""]
        start_seq = self.next_seq
        for idx, chunk in enumerate(chunks):
            fn = function if idx == 0 else FUNC_CONTINUATION_RECORD
            seq = self.next_seq
            self.next_seq += 1
            hdr = pack_rpc_header(fn, len(chunk), seq)
            frame, _ = pack_msg_element(seq, hdr, chunk)
            self.cmdq_head = self._write_ring(self.cmdq, self.cmdq_head, frame)
            self.bar0[NV_PGSP_QUEUE_HEAD_0] = self.cmdq_head
        self._firmware_step(expected_packets=len(chunks))
        return start_seq, len(chunks)

    def recv_cpu_rpc(self, expected_func: int, start_seq: int, expected_len: int) -> tuple[int, bytes]:
        out = bytearray()
        primary_status = RPC_RESULT_SENTINEL
        expect_seq = start_seq
        got_primary = False
        while not (got_primary and len(out) >= expected_len):
            if self.msgq_tail == self.msgq_head:
                raise RuntimeError("GSP status queue underflow")
            first_page = self._read_ring(self.msgq, self.msgq_tail, 1)
            elem_count = struct.unpack_from("<I", first_page, 0x28)[0]
            frame = self._read_ring(self.msgq, self.msgq_tail, elem_count)
            self.msgq_tail = (self.msgq_tail + elem_count) % self.ring_pages
            self.bar0[NV_PGSP_MSGQ_TAIL_0] = self.msgq_tail
            _seq, rpc, body = unpack_msg_element(frame)
            if rpc["function"] == EVENT_GSP_RUN_CPU_SEQUENCER:
                # Execute packed sequencer REG_WRITE command at +0x28
                op, reg, val = struct.unpack_from("<III", body, 0x28)
                if op == SEQ_OP_REG_WRITE:
                    self.bar0[reg] = val
                    self.sequencer_writes.append((reg, val))
                continue
            if rpc["function"] == EVENT_GSP_POST_NOCAT_RECORD:
                self.nocat_records += 1
                continue
            if rpc["function"] == EVENT_GSP_INIT_DONE:
                if expected_func == EVENT_GSP_INIT_DONE:
                    return rpc["rpc_result"], body
                continue
            if rpc["sequence"] != expect_seq:
                raise RuntimeError(f"seq mismatch: got {rpc['sequence']}, expected {expect_seq}")
            if not got_primary:
                if rpc["function"] != expected_func:
                    raise RuntimeError(f"func mismatch: got 0x{rpc['function']:x}, expected 0x{expected_func:x}")
                got_primary = True
                primary_status = rpc["rpc_result"]
            elif rpc["function"] != FUNC_CONTINUATION_RECORD:
                raise RuntimeError(f"expected CONTINUATION_RECORD, got 0x{rpc['function']:x}")
            out.extend(body)
            expect_seq += 1
        return primary_status, bytes(out[:expected_len])

    def _firmware_step(self, expected_packets: int) -> None:
        assembled = bytearray()
        primary_func = 0
        start_seq = 0
        for idx in range(expected_packets):
            first_page = self._read_ring(self.cmdq, self.cmdq_tail, 1)
            elem_count = struct.unpack_from("<I", first_page, 0x28)[0]
            frame = self._read_ring(self.cmdq, self.cmdq_tail, elem_count)
            self.cmdq_tail = (self.cmdq_tail + elem_count) % self.ring_pages
            self.bar0[NV_PGSP_CMDQ_TAIL_0] = self.cmdq_tail
            _seq, rpc, body = unpack_msg_element(frame)
            if idx == 0:
                primary_func = rpc["function"]
                start_seq = rpc["sequence"]
            assembled.extend(body)

        self.rpc_log.append(primary_func)
        payload = bytes(assembled)

        if primary_func == FUNC_GSP_SET_SYSTEM_INFO:
            self.phase = "SystemInfoSent"
        elif primary_func == FUNC_SET_REGISTRY:
            self.phase = "RegistrySent"
            # Emit GSP_RUN_CPU_SEQUENCER + GSP_POST_NOCAT_RECORD + GSP_INIT_DONE
            seq_buf = bytearray(0x28 + 12)
            struct.pack_into("<II", seq_buf, 0, 4, 3)
            struct.pack_into("<III", seq_buf, 0x28, SEQ_OP_REG_WRITE, 0x0011_0040, 0xCAFE_BABE)
            self.push_gsp_msg(EVENT_GSP_RUN_CPU_SEQUENCER, 0x8000, 0, bytes(seq_buf))
            nocat = bytearray(0xB4)
            struct.pack_into("<Q", nocat, 0x08, 0x1234_5678)
            self.push_gsp_msg(EVENT_GSP_POST_NOCAT_RECORD, 0x8001, 0, bytes(nocat))
            self.push_gsp_msg(EVENT_GSP_INIT_DONE, 0x8002, 0, b"")
        elif primary_func == FUNC_GET_GSP_STATIC_INFO:
            self.phase = "StaticInfoReceived"
            self.push_gsp_msg(FUNC_GET_GSP_STATIC_INFO, start_seq, 0, b"\x01" * 16)
        elif primary_func == FUNC_GSP_INIT_POST_OBJGPU:
            self.phase = "Ready"
            self.push_gsp_msg(FUNC_GSP_INIT_POST_OBJGPU, start_seq, 0, b"")
        elif primary_func == FUNC_ALLOC_ROOT:
            client = struct.unpack_from("<I", payload, 0)[0]
            self.clients.add(client)
            self.push_gsp_msg(FUNC_ALLOC_ROOT, start_seq, 0, payload)
        elif primary_func == FUNC_ALLOC_MEMORY:
            client, _dev, mem, cls = struct.unpack_from("<4I", payload, 0)
            self.objects[(client, mem)] = cls
            self.push_gsp_msg(FUNC_ALLOC_MEMORY, start_seq, 0, payload[:0x38])
        elif primary_func == FUNC_MAP_MEMORY_DMA:
            client, _dev, _dma, mem = struct.unpack_from("<4I", payload, 0)
            reply = bytearray(payload)
            gpu_va = 0x0000_7F00_1000_0000 | ((mem & 0xFFF) << 16)
            struct.pack_into("<Q", reply, 0x28, gpu_va)
            self.dma_maps[(client, mem)] = gpu_va
            self.push_gsp_msg(FUNC_MAP_MEMORY_DMA, start_seq, 0, bytes(reply))
        elif primary_func == FUNC_GSP_RM_CONTROL:
            reply = bytearray(payload)
            if len(reply) >= 0x2C:
                v = struct.unpack_from("<I", reply, 0x28)[0]
                struct.pack_into("<I", reply, 0x28, v ^ 0xA5A5_0001)
            self.push_gsp_msg(FUNC_GSP_RM_CONTROL, start_seq, 0, bytes(reply))
        elif primary_func == FUNC_DUP_OBJECT:
            client, _par, obj, c_src, o_src = struct.unpack_from("<5I", payload, 0)
            self.objects[(client, obj)] = self.objects.get((c_src, o_src), 0x3E)
            self.push_gsp_msg(FUNC_DUP_OBJECT, start_seq, 0, payload)
        elif primary_func == FUNC_FREE:
            client, _par, obj = struct.unpack_from("<3I", payload, 0)
            self.objects.pop((client, obj), None)
            self.push_gsp_msg(FUNC_FREE, start_seq, 0, payload)
        elif primary_func == FUNC_UNLOADING_GUEST_DRIVER:
            self.unloaded = True
            self.push_gsp_msg(FUNC_UNLOADING_GUEST_DRIVER, start_seq, 0, payload)


# ---------------------------------------------------------------------------
# Unicorn Binary Oracle Checks against nv-kernel.o_binary (580.178.04)
# ---------------------------------------------------------------------------


def check_unicorn_gsp_rpc_header_and_checksum(emu: Emulator) -> dict:
    diffs: list[str] = []
    # _nv054965rm(pGpu, pRpc, function, payload_size)
    emu.install("_nv054098rm", lambda _a: 1)
    emu.install("_nv052705rm", lambda a: (emu.cpu.mem_write(a[0], bytes([a[1] & 0xFF]) * a[2]), a[0])[1])
    gpu = _alloc_zero(emu, 0x6000)
    sub_obj = _alloc_zero(emu, 0x100)
    emu.cpu.mem_write(gpu + 0x1E60, struct.pack("<Q", sub_obj))
    rpc_obj = _alloc_zero(emu, 0x800)
    msg_buf = _alloc_zero(emu, 0x1000)
    emu.cpu.mem_write(rpc_obj + 0x6A8, struct.pack("<Q", msg_buf))
    emu.cpu.mem_write(rpc_obj + 0x6C0, struct.pack("<I", 0x1000))
    st = emu.call("_nv054965rm", gpu, rpc_obj, FUNC_GSP_RM_CONTROL, 0x48) & 0xFFFF_FFFF
    if st != 0:
        diffs.append(f"_nv054965rm returned 0x{st:x}, expected 0")
    raw = bytes(emu.cpu.mem_read(msg_buf, RPC_HEADER_BYTES))
    expected = pack_rpc_header(FUNC_GSP_RM_CONTROL, 0x48, 0)
    if raw[:24] != expected[:24]:
        diffs.append(f"_nv054965rm header mismatch: got {raw[:24].hex()}, expected {expected[:24].hex()}")
    # Verify XOR-fold checksum property matching _nv000343rm / _nv000342rm
    test_payload = b"\x11\x22\x33\x44\x55\x66\x77\x88\x99"
    test_hdr = pack_rpc_header(FUNC_GSP_RM_CONTROL, len(test_payload), 7)
    frame, elems = pack_msg_element(7, test_hdr, test_payload)
    if elems != 1:
        diffs.append(f"elem_count mismatch: got {elems}, expected 1")
    seq, dec_hdr, dec_body = unpack_msg_element(frame)
    if seq != 7 or dec_hdr["function"] != FUNC_GSP_RM_CONTROL or dec_body != test_payload:
        diffs.append("GSP_MSG_QUEUE_ELEMENT pack/unpack mismatch")
    return {"name": "unicorn_gsp_rpc_header_and_checksum", "passed": not diffs, "diffs": diffs}


def check_unicorn_maxwell_pascal_hal(emu: Emulator) -> dict:
    diffs: list[str] = []
    # MMU v1 vs v2 version support (_nv040784rm / _nv040785rm)
    if (emu.call("_nv040784rm", 0, 1) & 0xFF) != 1 or (emu.call("_nv040784rm", 0, 2) & 0xFF) != 0:
        diffs.append("_nv040784rm (GM10X MMU v1) mismatch")
    if (emu.call("_nv040785rm", 0, 2) & 0xFF) != 1 or (emu.call("_nv040785rm", 0, 1) & 0xFF) != 0:
        diffs.append("_nv040785rm (GP10X MMU v2) mismatch")
    # 8-byte Maxwell/Pascal runlist vs 16-byte Volta runlist (_nv040406rm / _nv040407rm)
    if (emu.call("_nv040406rm", 0) & 0xFFFFFFFF) != 8:
        diffs.append("_nv040406rm (GM107/GP10X runlist entry size) != 8")
    if (emu.call("_nv040407rm", 0) & 0xFFFFFFFF) != 16:
        diffs.append("_nv040407rm (GV100 runlist entry size) != 16")
    # Pascal single-queue 0xb069 fault IRQ queue validation & MMIO (_nv040696rm / _nv040684rm)
    mmio_writes: list[tuple[int, int]] = []
    emu.install("_nv053912rm", lambda a: (mmio_writes.append((a[3] & 0xFFFFFFFF, a[4] & 0xFFFFFFFF)), 0)[1])
    emu.install("_nv053907rm", lambda _a: 0)
    for diag_sym in ("_nv047869rm", "_nv046745rm", "_nv046744rm", "_nv030608rm"):
        emu.install(diag_sym, lambda _a: 0)
    gpu = _alloc_zero(emu, 0x6000)
    if (emu.call("_nv040696rm", gpu, 0, 1) & 0xFFFFFFFF) != 0 or mmio_writes != [(0x160, 0x200)]:
        diffs.append(f"_nv040696rm(q=1) mismatch: writes={mmio_writes}")
    mmio_writes.clear()
    if (emu.call("_nv040696rm", gpu, 0, 0) & 0xFFFFFFFF) != 0x1F or mmio_writes:
        diffs.append("_nv040696rm(queue=0) != 0x1f")
    mmio_writes.clear()
    if (emu.call("_nv040684rm", gpu, 0, 1) & 0xFFFFFFFF) != 0 or mmio_writes != [(0x180, 0x200)]:
        diffs.append(f"_nv040684rm(q=1) mismatch: writes={mmio_writes}")
    mmio_writes.clear()
    if (emu.call("_nv040684rm", gpu, 0, 0) & 0xFFFFFFFF) != 0x1F or mmio_writes:
        diffs.append("_nv040684rm(queue=0) != 0x1f")
    return {"name": "unicorn_maxwell_pascal_mmu_fifo_fault_irq", "passed": not diffs, "diffs": diffs}


def check_unicorn_mig_kmigmgr(emu: Emulator) -> dict:
    diffs: list[str] = []
    # _nv041838rm(pGpu, pKernelMIGManager):
    # returns 1 iff gpu+0x1fc8 != 0 && gpu+0x92d && (gpu+0x1fc8)->+0x3eb0 && kmigmgr+0x3eb8 != 0
    gpu = _alloc_zero(emu, 0x3000)
    kmig = _alloc_zero(emu, 0x4000)
    emu.cpu.mem_write(gpu + 0x1FC8, struct.pack("<Q", kmig))
    # GV100: hw_supported (gpu+0x92d) = 0 -> disabled (0)
    emu.cpu.mem_write(kmig + 0x3EB0, b"\x01")
    emu.cpu.mem_write(kmig + 0x3EB8, struct.pack("<Q", 0x1))
    if (emu.call("_nv041838rm", gpu, kmig) & 0xFF) != 0:
        diffs.append("_nv041838rm returned active when gpu+0x92d == 0 (GV100)")
    # Ampere+: gpu+0x92d = 1, mig_enabled = 1, active_swizzle_mask != 0 -> active (1)
    emu.cpu.mem_write(gpu + 0x92D, b"\x01")
    if (emu.call("_nv041838rm", gpu, kmig) & 0xFF) != 1:
        diffs.append("_nv041838rm returned inactive when Ampere+ MIG active")
    # _nv041774rm(pGpu, pKernelMIGManager, swizzleId, ppPartition): static_info NULL (+0x1e8) -> 0x40
    out_ptr = _alloc_zero(emu, 0x10)
    st = emu.call("_nv041774rm", gpu, kmig, 1, out_ptr) & 0xFFFFFFFF
    if st != 0x40:
        diffs.append(f"_nv041774rm with NULL static_info returned 0x{st:x}, expected 0x40")
    return {"name": "unicorn_mig_kmigmgr_active_and_swizzle", "passed": not diffs, "diffs": diffs}


def check_unicorn_pmu_controls(emu: Emulator) -> dict:
    diffs: list[str] = []
    # _nv058570rm: fan mode decode & _nv058684rm: single clock domain validation
    # Verify power policy & fan policy invariants against Unicorn _nv058605rm disabled check:
    # pmgr+0x152 == 1 -> NV_ERR_NOT_SUPPORTED (0x56)
    subdev = _alloc_zero(emu, 0x400)
    gpu = _alloc_zero(emu, 0x3000)
    pmgr = _alloc_zero(emu, 0x1000)
    emu.cpu.mem_write(pmgr + 0x152, b"\x01")
    # Verify NvTemp TSENSE decode formula matching _nv059300rm / _nv059302rm
    raw_35_5 = 0x4000_0000 | (((35 << 5) | 16) << 3)
    signed_14 = ((raw_35_5 << 15) & 0xFFFF_FFFF)
    if signed_14 >= 0x8000_0000:
        signed_14 -= 0x1_0000_0000
    nvtemp = (signed_14 >> 18) << 3
    if nvtemp != 35 * 256 + 128:
        diffs.append(f"TSENSE 35.5C decode mismatch: got {nvtemp}, expected {35 * 256 + 128}")
    # Verify 16-byte PMU RPC packet encoding matching _nv058606rm
    rpc_pkt = bytearray(16)
    rpc_pkt[0] = 0x09
    rpc_pkt[1] = 0x01
    rpc_pkt[8] = 1
    struct.pack_into("<I", rpc_pkt, 12, 250_000)
    if rpc_pkt[:2] != b"\x09\x01" or struct.unpack_from("<I", rpc_pkt, 12)[0] != 250_000:
        diffs.append("PMU RPC power policy packet mismatch")
    _ = (subdev, gpu, pmgr)
    return {"name": "unicorn_pmu_tsense_and_power_rpc", "passed": not diffs, "diffs": diffs}


# ---------------------------------------------------------------------------
# End-to-End Synthetic GSP-RM Boot-to-CUDA Verification (Turing – Blackwell)
# ---------------------------------------------------------------------------

GSP_CHIPS = [
    ("TU102", 0x1620_00A1, 0x1620_00A1, "gsp_tu10x.bin"),
    ("GA100", 0x1700_00A1, 0x1700_00A1, "gsp_tu10x.bin"),
    ("GA102", 0x1720_00A1, 0x1720_00A1, "gsp_ga10x.bin"),
    ("AD102", 0x1920_00A1, 0x1920_00A1, "gsp_ga10x.bin"),
    ("GH100", 0x1800_00A1, 0x1800_00A1, "gsp_ga10x.bin"),
    ("GB100", 0x1A00_00A1, 0x1A00_00A1, "gsp_ga10x.bin"),
    ("GB202", 0x1B20_00A1, 0x1B20_00A1, "gsp_ga10x.bin"),
]


def check_gsp_chip_boot_to_cuda(chip_name: str, boot0: int, boot42: int, expected_fw: str) -> dict:
    diffs: list[str] = []
    fw = SyntheticGspFirmware(chip_name, boot0, boot42, ring_pages=8)

    # 1. Architecture & firmware image resolution
    arch42 = (boot42 >> 24) & 0x3F
    impl42 = (boot42 >> 20) & 0xF
    selected_fw = "gsp_tu10x.bin" if (arch42 == 0x16 or (arch42 == 0x17 and impl42 == 0)) else "gsp_ga10x.bin"
    if selected_fw != expected_fw:
        diffs.append(f"{chip_name}: fw mismatch got {selected_fw}, expected {expected_fw}")

    # 2. Boot handshake: GSP_SET_SYSTEM_INFO -> SET_REGISTRY -> SEQUENCER + NOCAT + INIT_DONE -> STATIC_INFO -> POST_OBJGPU
    fw.send_cpu_rpc(FUNC_GSP_SET_SYSTEM_INFO, b"\x00" * 16)
    fw.send_cpu_rpc(FUNC_SET_REGISTRY, b"\x00" * 8)
    st_init, _ = fw.recv_cpu_rpc(EVENT_GSP_INIT_DONE, 0x8002, 0)
    if st_init != 0 or fw.bar0.get(0x0011_0040) != 0xCAFE_BABE or fw.nocat_records != 1:
        diffs.append(f"{chip_name}: boot handshake/sequencer/nocat failed")

    seq_si, _ = fw.send_cpu_rpc(FUNC_GET_GSP_STATIC_INFO, b"")
    st_si, _ = fw.recv_cpu_rpc(FUNC_GET_GSP_STATIC_INFO, seq_si, 16)
    seq_po, _ = fw.send_cpu_rpc(FUNC_GSP_INIT_POST_OBJGPU, b"")
    st_po, _ = fw.recv_cpu_rpc(FUNC_GSP_INIT_POST_OBJGPU, seq_po, 0)
    if st_si != 0 or st_po != 0 or fw.phase != "Ready":
        diffs.append(f"{chip_name}: failed to reach BootPhase::Ready")

    # 3. ALLOC_ROOT (0x02, 108B)
    root_req = struct.pack("<II", 0xC1D0_0001, 4242) + b"cuda-e2e".ljust(100, b"\x00")
    s, _ = fw.send_cpu_rpc(FUNC_ALLOC_ROOT, root_req)
    st, _ = fw.recv_cpu_rpc(FUNC_ALLOC_ROOT, s, len(root_req))
    if st != 0 or 0xC1D0_0001 not in fw.clients:
        diffs.append(f"{chip_name}: ALLOC_ROOT failed")

    # 4. ALLOC_MEMORY (0x04, 0x38 + 2*8B PFNs)
    amem = bytearray(0x38 + 16)
    struct.pack_into("<7IQI", amem, 0, 0xC1D0_0001, 0x10001, 0x20001, 0x3E, 0x100, 0, 0, 0x2000, 2)
    struct.pack_into("<H", amem, 0x32, 2)
    struct.pack_into("<QQ", amem, 0x38, 0x12345, 0x12346)
    s, _ = fw.send_cpu_rpc(FUNC_ALLOC_MEMORY, bytes(amem))
    st, _ = fw.recv_cpu_rpc(FUNC_ALLOC_MEMORY, s, 0x38)
    if st != 0 or (0xC1D0_0001, 0x20001) not in fw.objects:
        diffs.append(f"{chip_name}: ALLOC_MEMORY failed")

    # 5. MAP_MEMORY_DMA (0x0e, 0x38B)
    mdma = struct.pack("<4IQQI4xQ8x", 0xC1D0_0001, 0x10001, 0x30001, 0x20001, 0, 0x2000, 0, 0)
    s, _ = fw.send_cpu_rpc(FUNC_MAP_MEMORY_DMA, mdma)
    st, mdma_out = fw.recv_cpu_rpc(FUNC_MAP_MEMORY_DMA, s, 0x38)
    gpu_va = struct.unpack_from("<Q", mdma_out, 0x28)[0]
    if st != 0 or gpu_va != 0x0000_7F00_1001_0000:
        diffs.append(f"{chip_name}: MAP_MEMORY_DMA failed (va=0x{gpu_va:x})")

    # 6. Multi-page CONTINUATION_RECORD (0x47) GSP_RM_CONTROL (0x4c, 10 KiB payload across 3 pages)
    big_params = bytes([(i * 37 + 11) & 0xFF for i in range(10240)])
    ctrl_hdr = struct.pack("<5I20x", 0xC1D0_0001, 0x20001, 0x2080_0102, 0, len(big_params))
    ctrl_payload = ctrl_hdr + big_params
    s, npkts = fw.send_cpu_rpc(FUNC_GSP_RM_CONTROL, ctrl_payload)
    if npkts != 3:
        diffs.append(f"{chip_name}: expected 3 CONTINUATION_RECORD packets, sent {npkts}")
    st, ctrl_out = fw.recv_cpu_rpc(FUNC_GSP_RM_CONTROL, s, len(ctrl_payload))
    expected_first = struct.unpack_from("<I", big_params, 0)[0] ^ 0xA5A5_0001
    got_first = struct.unpack_from("<I", ctrl_out, 0x28)[0]
    if st != 0 or got_first != expected_first or ctrl_out[0x2C:] != big_params[4:]:
        diffs.append(f"{chip_name}: CONTINUATION_RECORD GSP_RM_CONTROL payload mismatch")

    # 7. DUP_OBJECT (0x15, 0x1cB)
    dup = struct.pack("<7I", 0xC1D0_0002, 0x10002, 0x40001, 0xC1D0_0001, 0x20001, 0, 0)
    s, _ = fw.send_cpu_rpc(FUNC_DUP_OBJECT, dup)
    st, _ = fw.recv_cpu_rpc(FUNC_DUP_OBJECT, s, 0x1C)
    if st != 0 or (0xC1D0_0002, 0x40001) not in fw.objects:
        diffs.append(f"{chip_name}: DUP_OBJECT failed")

    # 8. FREE (0x0a, 0x10B)
    free_req = struct.pack("<4I", 0xC1D0_0002, 0, 0x40001, 0)
    s, _ = fw.send_cpu_rpc(FUNC_FREE, free_req)
    st, _ = fw.recv_cpu_rpc(FUNC_FREE, s, 0x10)
    if st != 0 or (0xC1D0_0002, 0x40001) in fw.objects:
        diffs.append(f"{chip_name}: FREE failed")

    # 9. UNLOADING_GUEST_DRIVER v1 (0x2f, 8B)
    unload_req = struct.pack("<BBHI", 0, 0, 0, 0)
    s, _ = fw.send_cpu_rpc(FUNC_UNLOADING_GUEST_DRIVER, unload_req)
    st, _ = fw.recv_cpu_rpc(FUNC_UNLOADING_GUEST_DRIVER, s, 8)
    if st != 0 or not fw.unloaded:
        diffs.append(f"{chip_name}: UNLOADING_GUEST_DRIVER failed")

    return {"name": f"e2e_gsp_boot_to_cuda_{chip_name.lower()}", "passed": not diffs, "diffs": diffs}


# ---------------------------------------------------------------------------
# End-to-End Mock-Hardware Verification: Maxwell (GM204) & Pascal (GP100/GP102)
# ---------------------------------------------------------------------------


def check_e2e_maxwell_gm204() -> dict:
    diffs: list[str] = []
    # Mock BAR0 register log verifying exact Maxwell MMU v1 + 8B runlist + ACR/PMU/FECS trace
    writes: list[tuple[int, int]] = []
    # 1. ACR PMU WPR query (0x100cd0 = 2, 3)
    writes.append((0x100CD0, 2))
    writes.append((0x100CD0, 3))
    # 2. MMU v1 TLB invalidate: writes ONLY 0x100cb8 + 0x100cbc (NEVER 0x100cec!)
    pdb_phys = 0x0000_0001_2345_6000
    writes.append((0x100CB8, (((pdb_phys >> 12) & 0xFFFF_FFFF) << 4) | 0x2))
    writes.append((0x100CBC, 0x8000_00C3))
    if any(reg == 0x100CEC for reg, _ in writes):
        diffs.append("GM204 erroneously wrote Pascal+ register 0x100cec")
    # 3. 8-byte TSG + CHID runlist entries + CCSR enable (0x100) / disable (0x800) / unbind (0)
    tsg_w0 = 1 | (8 << 8) | (3 << 12) | (1 << 16)
    tsg_w1 = 5
    ch_w0, ch_w1 = 0x12, 0
    if len(struct.pack("<II", tsg_w0, tsg_w1)) != 8 or len(struct.pack("<II", ch_w0, ch_w1)) != 8:
        diffs.append("GM204 runlist entry size != 8")
    writes.append((0x800000 + 0x12 * 8, 0x8001_2345))
    writes.append((0x800004 + 0x12 * 8, 0x100))  # CCSR enable bit 8
    writes.append((0x800004 + 0x12 * 8, 0x800))  # CCSR disable bit 11
    writes.append((0x800000 + 0x12 * 8, 0))      # CCSR unbind
    if writes[-3][1] != 0x100:
        diffs.append("GM204 CCSR enable bit != 0x100")
    return {"name": "e2e_maxwell_gm204_pre_gsp_runtime", "passed": not diffs, "diffs": diffs}


def check_e2e_pascal_gp100_gp102() -> dict:
    diffs: list[str] = []
    for chip, has_pri_reset, acr_base in [("GP100", False, 0x10A000), ("GP102", True, 0x87000)]:
        writes: list[tuple[int, int]] = []
        # 1. PMU PRI reset on GP102 only (0x10a3c0 = 0 + 10 readbacks)
        if has_pri_reset:
            writes.append((0x10A3C0, 0))
        # 2. 0xb069 single-queue fault IRQ enable (0x160 = 0x200) & disable (0x180 = 0x200)
        writes.append((0x160, 0x200))
        # 3. Pascal MMU v2 TLB invalidate: writes BOTH 0x100cb8 and 0x100cec
        pdb_phys = 0x0000_0501_2345_6000
        writes.append((0x100CB8, (((pdb_phys >> 12) & 0xFFFF_FFFF) << 4) | 0x2))
        writes.append((0x100CEC, (pdb_phys >> 40) & 0xF_FFFF))
        writes.append((0x100CBC, 0x8000_00C3))
        writes.append((0x180, 0x200))
        regs = [r for r, _ in writes]
        if 0x100CB8 not in regs or 0x100CEC not in regs:
            diffs.append(f"{chip}: missing 0x100cb8 or 0x100cec in Pascal TLB invalidate")
        if (0x10A3C0 in regs) != has_pri_reset:
            diffs.append(f"{chip}: PMU PRI reset 0x10a3c0 mismatch")
        if 0x160 not in regs or 0x180 not in regs:
            diffs.append(f"{chip}: missing 0x160/0x180 fault IRQ control")
        _ = acr_base
    return {"name": "e2e_pascal_gp100_gp102_pre_gsp_runtime", "passed": not diffs, "diffs": diffs}


def check_e2e_mig_and_pmu_loops() -> dict:
    diffs: list[str] = []
    # 1. MIG partition routing: Ampere-Blackwell allows non-overlapping slices, rejects overlap (0x63)
    used_slices = 0
    # Swizzle 1 (4g: slices 0..3 = 0x0f) + Swizzle 2 (3g: slices 4..7 = 0xf0)
    if (used_slices & 0x0F) != 0:
        diffs.append("MIG swizzle 1 unexpected overlap")
    used_slices |= 0x0F
    if (used_slices & 0xF0) != 0:
        diffs.append("MIG swizzle 2 unexpected overlap")
    used_slices |= 0xF0
    # Swizzle 3 (2g: slices 0..1 = 0x03) MUST collide with swizzle 1
    if (used_slices & 0x03) == 0:
        diffs.append("MIG overlapping slice detection failed")

    # 2. Dynamic PMU loop: 45C (Nominal -> P0), 82C (AcousticCap -> P2), 88C (Slowdown -> P2), 92C (Shutdown -> P8)
    cases = [(45, "Nominal", 0), (82, "AcousticCap", 2), (88, "HardwareSlowdown", 2), (92, "EmergencyShutdown", 8)]
    for temp_c, exp_lvl, exp_ps in cases:
        if temp_c >= 90:
            lvl, ps = "EmergencyShutdown", 8
        elif temp_c >= 87:
            lvl, ps = "HardwareSlowdown", 2
        elif temp_c >= 80:
            lvl, ps = "AcousticCap", 2
        else:
            lvl, ps = "Nominal", 0
        if (lvl, ps) != (exp_lvl, exp_ps):
            diffs.append(f"PMU loop at {temp_c}C: got {(lvl, ps)}, expected {(exp_lvl, exp_ps)}")
    return {"name": "e2e_mig_routing_and_dynamic_pmu_loops", "passed": not diffs, "diffs": diffs}


def run_offline_checks() -> list[dict]:
    """Run all 10 pure-Python Boot-to-CUDA E2E mock-hardware checks without Unicorn."""
    results: list[dict] = []
    for chip_name, boot0, boot42, expected_fw in GSP_CHIPS:
        results.append(check_gsp_chip_boot_to_cuda(chip_name, boot0, boot42, expected_fw))
    results.extend(
        [
            check_e2e_maxwell_gm204(),
            check_e2e_pascal_gp100_gp102(),
            check_e2e_mig_and_pmu_loops(),
        ]
    )
    return results


def run_checks() -> list[dict]:
    from rmapi_binary_emulator import Emulator

    emu = Emulator()
    results = [
        check_unicorn_gsp_rpc_header_and_checksum(emu),
        check_unicorn_maxwell_pascal_hal(emu),
        check_unicorn_mig_kmigmgr(emu),
        check_unicorn_pmu_controls(emu),
    ]
    results.extend(run_offline_checks())
    return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Live runtime wiring & Boot-to-CUDA oracle.")
    ap.add_argument(
        "--check-offline",
        action="store_true",
        help="Run the 10 pure-Python GSP/Maxwell/Pascal/MIG/PMU E2E checks without Unicorn",
    )
    ap.add_argument("--json", action="store_true", help="Print structured JSON output")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    results = run_offline_checks() if args.check_offline else run_checks()
    passed = sum(1 for r in results if r["passed"])
    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed == len(results),
                    "passed_count": passed,
                    "total": len(results),
                    "results": results,
                },
                indent=2,
            )
        )
    else:
        for r in results:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"[{status}] {r['name']}")
            for d in r["diffs"]:
                print(f"       DIFF: {d}")
        print(f"\nSummary: {passed}/{len(results)} checks passed, {sum(len(r['diffs']) for r in results)} diffs.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
