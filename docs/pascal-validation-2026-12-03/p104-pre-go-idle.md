# P104 graphics activity before GO_IDLE

Physical P104-100, diagnostic commit 6e87a6a, module SHA-256 0130155717bd05b4093803a05fa82bfa73b63516633290b574b1914673ffa5b7.

The diagnostic waits for GR to drain at bundle index 0x11 (address 0x1e100, data 1), before either GO_IDLE write. Both attempts reached the 2001 ms timeout without submitting the command. The last snapshots were valid (mask 0xf): GR was enabled, GR_STATUS stayed 1, GR_ACTIVITY was 0x00204001 and FIFO_ENGINE_STATUS was 0x90071007. GR_BUSY was observed throughout the wait without a sampled BUSY-and-CHSW condition. This places persistent GR activity before GO_IDLE. It does not identify which earlier command or graphics state prevents the drain. cuInit returned 100, and no context or inference was reached. Both cards returned to the NVIDIA driver.

Six MMIO fixture cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Apply the [pre-GO_IDLE patch](p104-pre-go-idle-diagnostic.patch) after the [warm graphics](p104-warm-graphics-diagnostic.patch), [fault/trap](p104-fault-trap-diagnostic.patch) and [FECS/GPCCS](p104-fecs-gpccs-diagnostic.patch) patches to PR #358 commit 38e29d9fef9b89203b972c561431a4137b97424e. The series reproduces tested tree 3b444c32da02e2d6259f6e3e6704c86b780036aa.

## Patch order and exact trees

Use a clean detached checkout of PR #358 commit `38e29d9fef9b89203b972c561431a4137b97424e`
(tree `b6110cd2f2094b9c9f571d94e9991b103bed9469`). Use absolute paths to the patches from the fork checkout.
Apply the rows in order with `git apply --index /absolute/path/to/patch`.
After each row, compare `git write-tree` with the expected tree. Each row starts
from the tree in the preceding row. In particular, deferred PFIFO requires rows
1–6 in this order on the same #358 base.

| Step | Patch | Source commit | Expected tree |
| --- | --- | --- | --- |
| 1 | [warm-graphics-diagnostic](p104-warm-graphics-diagnostic.patch) | `be5641b059b4c4335fc5964be8e6a95c105b6c62` | `dd06854df89122910bbb386c083bd78353ca584d` |
| 2 | [fault-trap-diagnostic](p104-fault-trap-diagnostic.patch) | `0d5f77b925b001f831e14db9587969325a5c403f` | `3bc3932b90bc02b5631052d600accb7788d7102b` |
| 3 | [fecs-gpccs-diagnostic](p104-fecs-gpccs-diagnostic.patch) | `21eb2e4cf6ca1d9b35fdb93a07779ebfa8df7c6c` | `0054305832e0a7d8370501ea8027c03136380cff` |
| 4 | [pre-go-idle-diagnostic](p104-pre-go-idle-diagnostic.patch) | `6e87a6a78763b5a31b8f7ab3abf712f68fadd08d` | `3b444c32da02e2d6259f6e3e6704c86b780036aa` |
| 5 | [first-bundle-diagnostic](p104-first-bundle-diagnostic.patch) | `63b337489930c67dc0efc0d586d79ae1f6cf172d` | `986aa98bcc0e2b2b7570c2d4b525094720ae02cd` |
| 6 | [gr-privileged-pages-diagnostic](p104-gr-privileged-pages-diagnostic.patch) | `cc4173bdd5ac4160bbc3018e932d491e469a2c4b` | `ddfced80bc7e4746bcd3294204f346c893f4ae3d` |
| 7 | [defer-scratch-pfifo-diagnostic](p104-defer-scratch-pfifo-diagnostic.patch) | `9a972c69dfcb53a4b7f09d34847a1f0d40e9ad19` | `cfbd6e8d45ddfa11e94fe2200300006655ba8244` |
| 8 | [direct-teardown-diagnostic](p104-direct-teardown-diagnostic.patch) | `349eec792d311ddc9a64bd22aa7c23b7a2de36a2` | `f2002d70cb00d2ef57479848b517a0386ce5c071` |
| 9 | [golden-header-flush-diagnostic](p104-golden-header-flush-diagnostic.patch) | `bd96bede221fc443b510ae60e88551b6a0f38d91` | `1e94a9815d7709f9a8a81631069d378c1070fdc7` |
| 10 | [full-bundle-group-diagnostic](p104-full-bundle-group-diagnostic.patch) | `ffa1bb2d18fcc7a9c39ab59a622a1626ada8877b` | `4e499077d84aa1d017c15c2a507c8953c963430d` |
| 11 | [gr-unit-status-diagnostic](p104-gr-unit-status-diagnostic.patch) | `fd34204a2b0735b8b4db5ed7b830811da0af9b9f` | `44844c7ba8417ff6441b66cda858439c6eb86c08` |
| 12 | [review-corrections](p104-review-corrections.patch) | `7eb5e1868b8af10e934ab7018ad673d966e2774d` | `04daf9c8e19af4b808945201a91747d2253f6e64` |

## First bundle record

On the same P104-100, commit 63b3374 waits immediately after the bundle port reports readiness for the first record (index 0, address 0x1000, data 2). The probe sends no later record if the wait fails. Both attempts timed out before record 1, at 2001 and 2002 ms. All sampled words were valid, and GR_BUSY was observed without a sampled BUSY-and-CHSW condition. The last snapshots had GR_ACTIVITY 0x00200001, GR_STATUS 1 and FIFO_ENGINE_STATUS 0x90071007.

This locates persistent activity at the first tested boundary. The experiment does not establish that the isolated first record is expected to retire without later records or that its encoding is the cause. cuInit returned 100, and both cards returned to the NVIDIA driver.

Eleven MMIO fixture cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: d2184be5eb3ee5f59c42dcdca9c8a98d4e4fe7ab5d188e0114ac24947e90b71f. The [first-record patch](p104-first-bundle-diagnostic.patch) applies after the four preceding patches and reproduces tested tree 986aa98bcc0e2b2b7570c2d4b525094720ae02cd.

## Privileged GR buffer pages

The test aligned the GP104 scratch GR buffer PTE privilege bit with Nouveau. An intermediate build placed the bit on 1520 PTEs and verified those entries, but its CPU BAR1 probe then failed on the last privileged page. For the controlled build cc4173b, the driver retained the PTEs. It verified the entire 0x5f0000-byte GR area through PRAMIN, and BAR1 still verified the context and the last nonprivileged scratch page.

In both physical P104-100 attempts, all 1520 PTEs and the full PRAMIN area passed readback. The nonprivileged BAR1 marker was 0x719a53ef. GR still timed out after the first bundle record (2000 and 2001 ms), with the same GR and PFIFO state as the earlier first-record test. The next bundle record was not sent, cuInit returned 100, and both cards returned to the NVIDIA driver.

Four offline verification cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: 93418ad0d10391b68ce896b673df55b607b0e6c7eb25dff1ce591840eebbfb51. The [privileged-page patch](p104-gr-privileged-pages-diagnostic.patch) applies after the previous five patches and reproduces tested tree ddfced80bc7e4746bcd3294204f346c893f4ae3d.

## Direct FECS bind with an empty PFIFO runlist

In both physical P104-100 attempts on 9a972c6, the scratch CCSR was empty and the GR runlist status read zero before the direct FECS bind. FECS_CUR_CTX then matched the expected valid scratch instance (0x801f8096). The first bundle still left GR busy for the full 2001 ms in both attempts, before record 1. Early scratch PFIFO publication is therefore unnecessary to reproduce the first-record stall.

The patched test did not emit its internal BAR1/USERD restoration confirmation, and cuInit returned 101. Do not treat this experiment as a driver fix or evidence of complete internal cleanup. The external harness restored both cards to the NVIDIA driver and Nextcloud was active.

Five offline fixture cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: b5dbd7f8bed6fb268df1a4cfed01fbbef671c2f738b50546f8d530cfc22960c0. The [deferred PFIFO diagnostic patch](p104-defer-scratch-pfifo-diagnostic.patch) applies after the previous six patches and reproduces tested tree cfbd6e8d45ddfa11e94fe2200300006655ba8244.

## Verified teardown of the direct FECS probe

Commit 349eec7 stops GR while keeping FIFO enabled and verifies that FIFO is idle before restoring USERD and BAR1. It checks the FB MMU, scratch VRAM, PRAMIN selector and saved PMC state before reporting completion. The previous probe had failed to confirm this sequence.

Both physical P104-100 attempts still timed out after the first bundle record (2001 and 2000 ms). Both recorded BAR1/USERD restoration (4c47006a), scratch VRAM verification (4c47006b) and successful teardown (4c470316). There were no teardown phase errors in those two attempts. cuInit returned 100. The external harness restored both cards to the NVIDIA driver.

Six offline teardown checks and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: 31a01fbd60b564588eb4b3a9db71d8567e525c3eb68b61220cf301cc530d08e7. The [teardown patch](p104-direct-teardown-diagnostic.patch) applies after the previous seven patches and reproduces tested tree f2002d70cb00d2ef57479848b517a0386ce5c071.

## BAR flush after the golden-context header write

Commit bd96bed adds a BAR flush after writing and verifying the golden-context header following direct FECS bind. The placement follows the release of the instance-memory object in the Nouveau GF100 context generation path used for this comparison.

On the same physical P104-100, both attempts confirmed the BAR flush (4c470327=1). Both still waited 2000 ms after the first bundle record (4c4702f0=1), with GR_ACTIVITY 0x00200001. Both confirmed teardown (4c470316=1). The flush alone did not clear the stall. cuInit returned 100. Both cards returned to the NVIDIA driver and Nextcloud was active after the run.

Four offline MMIO fixture cases and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: 58fe0d925f610f2692f3d53bf536c1309dd8277bf1163aaa562b3e42de162760. The [BAR flush patch](p104-golden-header-flush-diagnostic.patch) applies after the previous eight patches and reproduces tested tree 1e94a9815d7709f9a8a81631069d378c1070fdc7.

## Complete first bundle group

The prior probes added GR idle waits between records. Commit ffa1bb2 submits the complete first group and checks the port between ordinary records, then checks GR idle after GO_IDLE. This follows the ordering in [Nouveau's bundle submission](https://github.com/torvalds/linux/blob/v6.8/drivers/gpu/drm/nouveau/nvkm/engine/gr/gf100.c#L1095).

Both P104-100 attempts logged 4c470329=0x1e100 after submitting GO_IDLE. Both then timed out at index 0x11 on GR status register 0x40060c, about two seconds after that write. Thus the GR stall persists with the full first group submitted. Neither attempt reached GOLDEN_SAVE. Both logged successful teardown (4c470316=1). cuInit returned 100, both cards returned to the NVIDIA driver, and Nextcloud was active.

Four bundle-order fixture checks and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. Module SHA-256: 85e6c2c9acb88a3d7a933df52cad4bfc650d7c3dc6862d7c22daed702e3f2c23. The [full-group patch](p104-full-bundle-group-diagnostic.patch) applies after the previous nine patches and reproduces tested tree 4e499077d84aa1d017c15c2a507c8953c963430d.

## GPC and ROP status diagnostics

The [unit-status diagnostic](p104-gr-unit-status-diagnostic.patch) records the validity and values of GPC_STATUS and ROP_STATUS immediately before the first GO_IDLE write and again if the existing idle wait fails. It applies after the previous ten patches and reproduces tree 44844c7ba8417ff6441b66cda858439c6eb86c08. Five fixture checks and 1123 Rust tests passed, with 167 skipped. Module build and the static gate passed. No hardware observation is available for this diagnostic module.

## Review corrections for PR #382

The twelfth patch starts from the archived unit-status tree in row 11. Rows
1–11 and their recorded test artifacts are byte-for-byte unchanged. Use the
corrected tree for new builds. Offline validation replayed all 12 trees, passed 11 focused tests and
1123 core tests (167 ignored), and passed the kernel module build and static
gate. Corrected module SHA-256
`98fc815793eb1186c6d10631883bf3394f467cc6870f8f7fc8249255fb2ebd0e`.
The corrected module has no physical test result.

- On BAR1 or USERD failure, retain the first errno and log later failures.
  Once GR is confirmed stopped and FIFO confirmed idle, attempt MMU restore,
  SEC2 cleanup and WPR readback. A verified MMU restore and SEC2 transition
  are prerequisites for WPR unload. Unverified BAR1/USERD, WPR or MMU state
  keeps the scratch VRAM image and flush DMA backing intact and prevents
  restoring the original PMC word. A fault latches against future initialization.
  The CPU PRAMIN selector is restored independently.
- If the final PMC restore write or its readback fails, issue a GR-disabled
  word derived from the validated saved value without first reading PMC.
  Phase 14 and the existing 4c470325 marker distinguish unverified reset
  from confirmed GR-off. An unverified reset requires external recovery.
- After GO_IDLE on the P104 probe, require valid GR and FIFO status, GR idle
  and no context switch in the TOP-discovered GR engine slot. The port check
  retains the actual timeout sample and rejects invalid MMIO words.
- Check the original MAIN allocation plus the aligned clone against the
  GPFIFO boundary before FECS BIND. The measured 0xd5800-byte MAIN still fits.

[Review on the archived fork commit](https://github.com/nvdriver/nvdriver/pull/382#pullrequestreview-6165173380)
