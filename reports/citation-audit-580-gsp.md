# 580.178.04 GSP Citation Audit (Completion of Issue #60)

Evidence category: **`[A]` static disassembly** directly against the canonical closed NVIDIA **580.178.04** kernel object:

- **Binary:** `nv-kernel.o_binary` (NVIDIA 580.178.04)
- **SHA-256:** `5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b`
- **Tree-wide symbol existence (`tools/verify_580_citations.py`):** **4,432 / 4,432** distinct `_nv<N>rm` symbols cited across `src/` exist in `nm --defined-only` (`0` missing out of `58,122` defined `_nv*rm` symbols).

## Resolution of the 11 Previously Unconfirmed GSP Symbols (Issue #60)

Issue #60 confirmed 12 of the 23 `_nv<N>rm` citations in `src/nvidia/src/gpu/gsp_boot.rs` and `src/nvidia/src/gpu/gsp_transport.rs`, leaving 11 unconfirmed because `-noanalysis` Ghidra output lacked call/relocation context. Full `objdump -dr` disassembly resolves all 11 symbols:

| Symbol | Address | Insns | Verified 580.178.04 Function & Role `[A]` | Key Register / Offset / Callee Evidence |
|---|---:|---:|---|---|
| `_nv041332rm` | `0x717920` | 203 | `kgspGetFwHeapSize_IMPL` — computes WPR2 GSP firmware heap size | Clamps override at `[pKernelGsp+0xa14]` against HAL min/max (`+0x908`/`+0x910`); default formula `(((fb_size + 0x3fffffff) >> 30) * 0x18000 + 0xfffff) & 0xfff00000` |
| `_nv041222rm` | `0x720430` | 654 | `kgspBootstrapRiscvOSEarly_GH100` — Hopper/Blackwell FMC/BCR/SPDM early RISC-V bootstrap | Reads `OBJCONFCOMPUTE` (`pGpu+0x23b0`) & `OBJSPDM` (`pGpu+0x1f98`), writes `0x110804`, invokes `_nv041409rm` (SPDM/BCR) and `_nv041450rm` (`GSP_INIT_DONE` poll) |
| `_nv041223rm` | `0x71b140` | 260 | `kgspBootstrapRiscvOSEarly_TU102` — Turing/Ampere/Ada early RISC-V bootstrap | Branches on `boot_mode` (`<= 1` vs `2`), invokes HAL `+0x8b8`, writes `NV_PGSP_FALCON_OS` (`0x80`), polls `_nv041450rm` (`GSP_INIT_DONE`) |
| `_nv041407rm` | `0x71afb0` | 32 | `kgspSetupGspBootArgs_TU102` — programs boot-args DMA address into GSP Falcon mailboxes | Resolves DMA address of `pLibosInitArgumentsCached` (`+0xa48`) via `_nv043721rm`, writes low 32 bits to `0x110040` (`NV_PGSP_FALCON_MAILBOX0`) and high 32 bits to `0x110044` (`NV_PGSP_FALCON_MAILBOX1`) via `_nv053912rm` |
| `_nv041396rm` | `0x7202a0` | 109 | `kgspPrepareForBootstrap_GH100` — Hopper/Blackwell pre-bootstrap preparation | Checks `pGpu+0xe01` (`bIsGspClient`), calls `+0x960` HAL, prepares `OBJCONFCOMPUTE` (`+0x23b0`) and `OBJSPDM` (`+0x1f98`) |
| `_nv041397rm` | `0x71b020` | 83 | `kgspPrepareForBootstrap_TU102` — Turing/Ampere/Ada pre-bootstrap preparation | Checks `pGpu+0xe01`, calls `kflcnIsRiscvCpuEnabled` (`+0x4e0`), invokes FRTS/WPR2 HAL (`+0x878`) and booter setup |
| `_nv041253rm` | `0x71dc10` | 200 | `kgspExecuteFwsec_TU102` — executes FWSEC and verifies FRTS / WPR2 completion registers | Checks `pGpu+0xe00`/`0xe01`, calls FWSEC HAL (`+0x8c8`), verifies `0x118128` (`NV_PBUS_SW_SCRATCH`), `0x118234`, and WPR2 range registers `0x1fa824`/`0x1fa828` via `_nv053907rm` |
| `_nv041420rm` | `0x71bd60` | 64 | `kgspResetHw_TU102` — resets GSP Falcon engine | Reads `0x1103c0` (`NV_PGSP_FALCON_ENGINE`), asserts reset bit 0 (`\|= 1`), performs 10 reads (`ebx = 0xa`), deasserts bit 0 (`&= ~1`), performs 10 reads |
| `_nv041260rm` | `0x715d30` | 367 | `kgspExecuteSequencerBuffer_TU102` — executes GSP CPU sequencer command buffer | Walks opcodes at `pSeqBuf+0x28` (`0=REG_WRITE`, `1=REG_MODIFY`, `2=REG_POLL`, `3=DELAY_US`, `4=REG_STORE`) using `_nv053907rm` / `_nv053912rm` |
| `_nv041429rm` | `0x71af50` | 27 | `kgspWriteGspQueueHead_TU102` — writes GSP command/message queue HEAD register | Bounds-checks `queueIdx <= 7` (returns `0x1f` `NV_ERR_INVALID_ARGUMENT` otherwise), writes `0x110c00 + queueIdx * 8` (`NV_PGSP_QUEUE_HEAD(i)`) via `_nv053912rm` |
| `_nv034199rm` | `0x70c2d0` | 38 | `kgspConfigureFalcon_TU102` — populates GSP Falcon & queue BAR0 descriptor | Sets `flcnBase = 0x110000`, `riscvBase = 0x111000`, `fbifBase = 0x110600`, `queueHeadBase = 0x110c00` (stride 8, count 8), `queueTailBase = 0x110c04` (stride 8, count 8), `msgqHead = 0x110c80`, `msgqTail = 0x110c84` |

## Reproducibility

### 1. Automated symbol existence check and `--inspect` summary

```sh
python3 tools/verify_580_citations.py --self-check
python3 tools/verify_580_citations.py \
    --paths src/nvidia/src/gpu/gsp_boot.rs src/nvidia/src/gpu/gsp_transport.rs \
    --inspect _nv041332rm _nv041222rm _nv041223rm _nv041407rm _nv041396rm \
              _nv041397rm _nv041253rm _nv041420rm _nv041260rm _nv041429rm _nv034199rm
```

### 2. Reproducing exact symbol addresses and full disassembly evidence

`--inspect` prints instruction counts, direct `_nv*rm` callees, and BAR0 MMIO immediates. To reproduce the symbol offsets, struct field displacements, and full function roles recorded in the table above directly from the canonical `580.178.04` `nv-kernel.o_binary` (set `NV_BIN` to its path):

```sh
NV_BIN="${NV_RS_580_BINARY:-/usr/src/nvidia-580.178.04/nvidia/nv-kernel.o_binary}"
sha256sum "$NV_BIN"  # must equal 5269a23ffba19a17fe16f076463e7ad4151254659441d1711bee6c6221ff6f4b

# Reproduce the Address column (section-relative offsets in .text):
nm --defined-only "$NV_BIN" | grep -E ' (_nv041332rm|_nv041222rm|_nv041223rm|_nv041407rm|_nv041396rm|_nv041397rm|_nv041253rm|_nv041420rm|_nv041260rm|_nv041429rm|_nv034199rm)$'

# Reproduce the Insns, Key Register / Offset / Callee Evidence, and Function Role columns:
for sym in _nv041332rm _nv041222rm _nv041223rm _nv041407rm _nv041396rm \
           _nv041397rm _nv041253rm _nv041420rm _nv041260rm _nv041429rm _nv034199rm; do
    objdump -dr --no-show-raw-insn --disassemble="$sym" "$NV_BIN"
done
```

Manual verification steps on each disassembled function:
1. Match BAR0 register immediates (`0x110040`/`0x110044`, `0x1103c0`, `0x110804`, `0x110c00`, `0x118128`, `0x1fa824`/`0x1fa828`, etc.) against the open-gpu-kernel-modules `580.178.04` hardware headers (`dev_gsp.h`, `dev_bus.h`, `dev_fb.h`) and calls to `_nv053907rm` (BAR0 read) / `_nv053912rm` (BAR0 write).
2. Match `KernelGsp` / `OBJGPU` struct field offsets (`+0x908`, `+0x910`, `+0xa14`, `+0xa48`, `+0xe00`/`+0xe01`, `+0x1f98`, `+0x23b0`) and HAL vtable slot offsets (`+0x4e0`, `+0x878`, `+0x8b8`, `+0x8c8`, `+0x960`) against the `580.178.04` `g_kernel_gsp_nvoc.h` / `g_gpu_nvoc.h` layouts.
