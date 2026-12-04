# Audit of the driver's 620 claims against NVIDIA's published 620.73.04 source

Method: every 620-specific constant the Rust tree asserts is either compiled against NVIDIA's own
headers by `tools/oracle_gsp_620.py` (extended for this audit) or read out of the source by hand.
Reference tree: `target/ref/ogkm`, `version.mk` `NVIDIA_VERSION = 620.73.04` — the release installed
on the RTX 5050 under test.

Oracle run: `OPEN_GPU_ROOT=target/ref/ogkm python3 tools/oracle_gsp_620.py` →
`passed: true, checked_fields: 106, diffs: []`.

## 1. Machine-checked claims (oracle, C headers → our constants)

| Claim in our tree | Where | NVIDIA 620.73.04 | Verdict |
|---|---|---|---|
| `MCTP_HEADER_VERSION_1 = 1`, vendor PCI `0x7e`, vendor id `0x10de` | `gsp_rpc.rs` | `mctp_format.h` | match |
| `mctpCreateTransportHeader(1,1,0,0,0) = 0xC0000001` | `gsp_rpc.rs` | `mctp_format.h` | match |
| `mctpCreateNvdmHeader(0x25) = 0x2510DE7E`, `(0x26) = 0x2610DE7E` | `gsp_rpc.rs` | `mctp_format.h` + `nvdm_format.h` | match |
| `NVDM_TYPE_RM_RPC = 0x25`, `NVDM_TYPE_GMCAPI = 0x26` | `gsp_rpc.rs` | `nvdm_format.h:62-63` | match |
| `GMCAPI_HEADER_BYTES = 40` | `gsp_rpc.rs` | `gmcapi_base.h` `sizeof(GMCAPI_HEADER)` | match |
| `GMCAPI_HEADER_COMMAND_ID_MASK = 0x00FFFFFF`, `..._FLAGS_RESPONSE = 0x01000000` | `gsp_rpc.rs` | `gmcapi_base.h:47,59` | match |
| `gmcapi_cmd::{GSP_INIT 0x00010001, EXEC_GENERIC_BOOTLOADER 0x00010002, EXEC_HS_BINARY 0x00010003, GSP_SUSPEND 0x00010004, GSP_RESUME_DONE 0x00010005}` | `gsp_rpc.rs` | `gmcapi_table.h` | match |
| `GspFwWprMeta` = 256 bytes, `pagingConfig` at `0xF2`, `MULTI_GPU_NVLE = 1 << 3` | `gsp_rpc.rs`/`gsp_boot.rs` | `gsp_fw_wpr_meta.h` | match |
| `func::{GSP_SET_SYSTEM_INFO 0x48, SET_REGISTRY 0x49, GSP_INIT_POST_OBJGPU 0x4a, GET_GSP_STATIC_INFO 0x41}` | `gsp_rpc.rs` | `rpc_global_enums.h` | match |
| `func::{INIT_GSP_TRACE_CRASH_BUFFER 228, CTRL_GPU_SET_MIGRATION_BLOCK 229, CTRL_FIFO_VGPU_SWRUNLIST_SUBMIT 230, CTRL_FIFO_VGPU_SWRUNLIST_CHANNEL_UPDATE 231, SEND_GUEST_STUN_COMPLETION 232}` | `gsp_rpc.rs` | `rpc_global_enums.h:237-242` | match |
| `NUM_FUNCTIONS_620 = 233`, `NUM_EVENTS_620 = 0x102e` | `gsp_rpc.rs` | `rpc_global_enums.h:243,302` | match |
| `event::BIND_BAR2 = 0x1024` | `gsp_rpc.rs` | `rpc_global_enums.h` | match |

## 2. Read out of the source by hand

| Claim | Evidence | Verdict |
|---|---|---|
| Element header 24 bytes plain / 40 with CC, encryption at `0x20`, fields magic/+0x04 size/+0x08 MCTP/+0x0c NVDM, `nvdmPayloadSize` at `0x10` (plain) or `0x20` (CC) | `message_queue_priv.h` `GSP_MSG_QUEUE_ELEMENT` + the `SIZE_NO_ENCRYPTION` / `SIZE_WITH_ENCRYPTION` / `ENCRYPTION_OFFSET` macros | match |
| `mctpPayloadSize = hdrSize + size`, no padding unless encrypting, elements = `ceil(size / 4096)` | `GspMsgQueueSendCommand`, `message_queue_cpu.c:483` | match |
| Firmware container names `gsp_tu10x` / `gsp_ga10x` | `nv-firmware.h` `NV_FIRMWARE_FOR_NAME("gsp_ga10x")` | match |
| Firmware directory `nvidia/620.73.04/…` | installed `/lib/firmware/nvidia/620.73.04/gsp_ga10x.bin` on this machine (runbook, `fwversion` 620.73.04) | match |

## 3. Wrong or stale claims — the real finding

**The 620 GSP boot sequence is not the 580 one.** The tree assumes
`GSP_SET_SYSTEM_INFO` → wait for `INIT_DONE` → `GET_GSP_STATIC_INFO` → `GSP_INIT_POST_OBJGPU`
(`execute_gsp_boot_with_abi`, `gsp_transport.rs`). 620 replaces all of that with one GMCAPI command:

- `kernel_gsp.c:6371` `kgspSendInitRpcs_IMPL` → `gmcapiCommand(pGpu, GMCAPI_CMD_GSP_INIT, pEncodedSystemInfo, sizeof(NvU64) * encodedSystemInfoCount, pKVStaticInfoData, &responseSize)`, then `_kgspDecodeGspStaticInfo`.
- The in-code comment states it outright: *"Send GSP_INIT: system info in, static info out. Replaces the old fire-and-forget GSP_SET_SYSTEM_INFO + INIT_DONE + GSP_GET_STATIC_INFO sequence."* (`kernel_gsp_gh100.c:1204-1207`; the same call is in `kernel_gsp_tu102.c:424`.)
- The payload is a key/value array of `NvU64` produced by `_kgspEncodeSystemInfo` (`kernel_gsp.c:6300-6308`), **not** the fixed 0x3a8-byte struct.
- `rpc_global_enums.h` marks `GSP_SET_SYSTEM_INFO` (72), `SET_REGISTRY` (73) and `GSP_INIT_POST_OBJGPU` (74) `// deprecated` in 620.

Consequences for the RTX 5000 track:

1. Both of our boot paths send the deprecated vGPU RPCs over NVDM type `0x25`; the 620 boot needs a
   **GMCAPI** message (type `0x26`) whose payload is the encoded system info, and a decoder for the
   static-info reply.
2. The GMCAPI header encoder exists (`GmcapiHeader` in `gsp_rpc.rs`), but nothing in the tree sends a
   GMCAPI message — there is no NVDM-`0x26` transport function.
3. `GSP_SET_SYSTEM_INFO_BYTES = 0x3a8` is a 580-derived layout; the struct is absent from the 620
   source, which is consistent with it being unused there. It should not be treated as a 620 fact.

## 4. WPR2 metadata (`GspFwWprMeta`) — machine-checked

The oracle probe now emits **106 fields** (was 29), all with 0 diffs against the 620.73.04 headers
including `gsp_fw_wpr_meta.h`:

- `sizeof(GspFwWprMeta) == 256`, and every field offset we serialize — magic `0x00`, revision
  `0x08`, radix3 addr/size `0x10/0x18`, bootloader addr/size `0x20/0x28`, its code/data/manifest
  offsets `0x30/0x38/0x40`, signature addr/size `0x48/0x50`, `gspFwRsvdStart 0x58`,
  non-WPR heap `0x60/0x68`, WPR start `0x70`, heap offset/size `0x78/0x80`, fw offset `0x88`,
  boot bin `0x90`, FRTS offset/size `0x98/0xA0`, WPR end `0xA8`, fb size `0xB0`, VGA workspace
  `0xB8/0xC0`, boot count `0xC8`, crash-report queue addr/size `0xE0/0xE8`, VF partition count
  `0xF0`, flags `0xF1`, pagingConfig `0xF2`, `pmuReservedSize 0xF4`, `verified 0xF8`.
- Handoff constants: `MAGIC 0xdc3aae21371a60b3`, `REVISION 1`, `VERIFIED 0xa0a0a0a0a0a0a0a0`,
  and `GSP_FW_FLAGS_MULTI_GPU_NVLE_ENABLED == 8`.

One wording defect found and fixed: the field at `+0xF2` was named `padding`, while the 620 header
calls it `pagingConfig` (`NV_REG_STR_RM_GSP_PAGING_CONFIG`) and treats the remaining bytes as used
up (`// No more padding available`). Renamed to `paging_config: u16`; the two accessor shims that
packed/unpacked a byte array are gone.

Note on 620's unions (not a defect, but a modelling limit): the signature slot at `0x48` is a union
with `gspFwHeapFreeListWprOffset`, and `0xD0..0xE8` is a union of the partition-RPC view with the
crash-report-queue view. Our struct exposes the signature member and the padding/crash-report member,
so every offset checks out, but the free-list and partition-RPC views are not modelled.

## 5. FWSEC / FRTS — read out of the 620 source

These types live in `kern_vbios_tu102.c`, not a header, so they cannot go into the C probe; compared
by hand against `kvbiosPrepareFwsecCmd_TU102` and `kvbiosPatchFwsecCmd_TU102`.

| Claim in our tree | 620.73.04 | Verdict |
|---|---|---|
| `FWSECLIC_READ_VBIOS_DESC` = 24 bytes: version 1, size 24, offset 0, size 0, flags 2 | same, flags = `FWSECLIC_READ_VBIOS_STRUCT_FLAGS (2)` | match |
| `FWSECLIC_FRTS_REGION_DESC` = 20 bytes: version 1, size 20, offset >> 12, size >> 12, media 2 | same fields, media `FWSECLIC_FRTS_REGION_MEDIA_FB (2)` | match |
| FRTS command buffer = 44 bytes (24 + 20) | `sizeof(FWSECLIC_FRTS_CMD)` = 44 | match |
| SB command buffer = 24 | `sizeof(readVbiosDesc)` | match |
| DMEM-mapper entry id 4 | `FALCON_APPLICATION_INTERFACE_ENTRY_ID_DMEMMAPPER (0x4)` | match |
| `init_cmd` written at mapper `+44` | `FALCON_APPLICATION_INTERFACE_DMEM_MAPPER_V3.init_cmd` is at `+44` | match |
| FRTS command id `0x15` | `FALCON_APPLICATION_INTERFACE_DMEM_MAPPER_V3_CMD_FRTS (0x15)` | match |
| scratch `0x0E`, error code bits 31:16 | `NV_VBIOS_FWSECLIC_SCRATCH_INDEX_0E`, `..._FRTS_ERR_CODE 31:16` | match |
| FRTS region size = `frts_size >> 12` | `NV_PGC6_AON_FRTS_INPUT_WPR_SIZE_..._WPR_SIZE_1MB_IN_4K` (a constant) | same value (1 MiB = `0x100`), **different source** |

### Four places the FWSEC patch was not the same as 620 — all now fixed

1. 620 rejects `entryCount < 2`; we accepted a single entry. **Fixed**: fewer than 2 entries is now
   refused, matching `"too few interface entries found for FWSEC cmd"`.
2. 620 never checks the `"DMAP"` signature (that check is nouveau's), and it walks entries at a fixed
   8-byte stride, using the header's stride field only to find the first entry. **Fixed**: the
   signature read is gone and the walk is 8-byte strided; the old stride `< 8` rejection is gone too.
   The 64-byte `FALCON_APPLICATION_INTERFACE_DMEM_MAPPER_V3` is now the mapper bound (it was 48).
3. 620's bound is `entry->dmemOffset + cmdBufferSize` — using the *last walked* entry's `dmemOffset`,
   not the command buffer's offset. **Fixed**: that (bug-shaped) bound is reproduced, with the real
   write additionally kept inside `dmem` where NVIDIA would `portMemCopy` blind.
4. 620 hardcodes the FRTS region size to the `WPR_SIZE_1MB_IN_4K` register default (`0x100`) instead
   of deriving it from the WPR layout. **Fixed**: `FWSEC_FRTS_REGION_SIZE_4K = 0x100`, and the
   `frts_size` parameter is gone, so the boot path cannot send a size NVIDIA never sends.

The one remaining difference is deliberate: 620 logs and continues when the mapper's
`cmd_in_buffer_size` is smaller than the command; we have no logging inside this function and the
write is bounds-checked instead, so behaviour on a valid VBIOS is identical.

Checks after the change: `cargo test -p nv-rs-core --lib gpu::` 578 passed, fmt clean, clippy
`-D warnings` clean, `make -C src/nvidia` builds, `check_kernel_module.py` passed (largest stack 1000),
oracle 95 fields / 0 diffs.

## 6. Still unverified, stated as such

- Element sizes/offsets are not machine-checked: `message_queue_priv.h` pulls `OBJGPU` and the RM
  object graph, so it cannot go into the small C probe. They are cited by hand above.
- FWSEC/FRTS struct sizes and constants are read out of a `.c` file by hand, not compiled. The
  `0x100` FRTS size and the DMAP/id checks are the weakest points of this section.
- `GSP_SET_SYSTEM_INFO_BYTES = 0x3a8` has no 620 source to check against; it stands on the 580 REA
  (`_nv054780rm`) only.
- None of this is hardware-verified. No `/dev/nvidia*` was opened; the card was not touched.
