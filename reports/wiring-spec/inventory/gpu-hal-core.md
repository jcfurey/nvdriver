# Inventory: gpu-hal-core

GPU HAL and core object model (legacy_hal, arch, registers, gv100*, base/bringup, instances)

- uncalled `pub`/`pub(crate)` fns: **51** across 11 files
- `#[allow(dead_code)]` sites: **0**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `initialize_engines` | `src/nvidia/src/gpu/bringup.rs:54` | 1 |
| 2 | `is_gpfifo_class` | `src/nvidia/src/gpu/chip_arch.rs:168` | 1 |
| 3 | `is_copy_engine_class` | `src/nvidia/src/gpu/chip_arch.rs:186` | 1 |
| 4 | `tegra_soc_profile_for_boot0` | `src/nvidia/src/gpu/chip_arch.rs:394` | 1 |
| 5 | `presence` | `src/nvidia/src/gpu/gv100.rs:45` | 1 |
| 6 | `declared_object_bytes` | `src/nvidia/src/gpu/gv100.rs:54` | 1 |
| 7 | `discover_bif_prefix` | `src/nvidia/src/gpu/gv100.rs:123` | 1 |
| 8 | `set_bif_8814c_bit21` | `src/nvidia/src/gpu/gv100.rs:153` | 1 |
| 9 | `clear_bif_8814c_bits24_25` | `src/nvidia/src/gpu/gv100.rs:160` | 1 |
| 10 | `set_bif_8841c_bit28` | `src/nvidia/src/gpu/gv100.rs:166` | 1 |
| 11 | `vbios_pre_init_monolithic_gv100` | `src/nvidia/src/gpu/gv100.rs:272` | 1 |
| 12 | `read_put_get` | `src/nvidia/src/gpu/gv100_irq_service.rs:111` | 1 |
| 13 | `advance_get` | `src/nvidia/src/gpu/gv100_irq_service.rs:117` | 1 |
| 14 | `state_load_core` | `src/nvidia/src/gpu/gv100_load.rs:165` | 1 |
| 15 | `set_enabled` | `src/nvidia/src/gpu/gv100_nonstall.rs:94` | 1 |
| 16 | `read_mode` | `src/nvidia/src/gpu/gv100_stall.rs:96` | 1 |
| 17 | `next_instance` | `src/nvidia/src/gpu/instances.rs:17` | 1 |
| 18 | `setup_labels` | `src/nvidia/src/gpu/legacy_hal.rs:56` | 1 |
| 19 | `interface_labels` | `src/nvidia/src/gpu/legacy_hal.rs:60` | 1 |
| 20 | `bind_boot_multi_arch` | `src/nvidia/src/gpu/legacy_hal.rs:92` | 1 |
| 21 | `is_maxwell_gen1` | `src/nvidia/src/gpu/legacy_hal.rs:140` | 1 |
| 22 | `uses_bar1_userd` | `src/nvidia/src/gpu/legacy_hal.rs:146` | 1 |
| 23 | `has_scg_subcontexts` | `src/nvidia/src/gpu/legacy_hal.rs:151` | 1 |
| 24 | `firmware_pack_name` | `src/nvidia/src/gpu/legacy_hal.rs:156` | 1 |
| 25 | `profile_for_hal_index` | `src/nvidia/src/gpu/legacy_hal.rs:227` | 1 |
| 26 | `vram_bytes_from_cstatus` | `src/nvidia/src/gpu/legacy_hal.rs:319` | 1 |
| 27 | `walk_index_4k` | `src/nvidia/src/gpu/legacy_hal.rs:331` | 1 |
| 28 | `is_version_supported` | `src/nvidia/src/gpu/legacy_hal.rs:346` | 2 |
| 29 | `init_levels_gm10x` | `src/nvidia/src/gpu/legacy_hal.rs:366` | 1 |
| 30 | `encode_sparse_pte` | `src/nvidia/src/gpu/legacy_hal.rs:600` | 2 |
| 31 | `encode_inst_pdb` | `src/nvidia/src/gpu/legacy_hal.rs:649` | 2 |
| 32 | `init_levels_gp10x` | `src/nvidia/src/gpu/legacy_hal.rs:774` | 1 |
| 33 | `encode_pde_single` | `src/nvidia/src/gpu/legacy_hal.rs:859` | 1 |
| 34 | `decode_pde_single` | `src/nvidia/src/gpu/legacy_hal.rs:871` | 1 |
| 35 | `decode_wpr_bounds` | `src/nvidia/src/gpu/legacy_hal.rs:1311` | 1 |
| 36 | `falcon_dmem_write_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1409` | 1 |
| 37 | `falcon_imem_write_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1437` | 1 |
| 38 | `runlist_entry_size` | `src/nvidia/src/gpu/legacy_hal.rs:1547` | 1 |
| 39 | `encode_runlist_submit_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1575` | 1 |
| 40 | `encode_runlist_preempt_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1599` | 1 |
| 41 | `encode_runlist_sched_disable_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1607` | 1 |
| 42 | `ccsr_bind_mmio` | `src/nvidia/src/gpu/legacy_hal.rs:1615` | 1 |
| 43 | `ccsr_status_reg` | `src/nvidia/src/gpu/legacy_hal.rs:1648` | 1 |
| 44 | `pbdma_gp_base_reg` | `src/nvidia/src/gpu/legacy_hal.rs:1653` | 1 |
| 45 | `build_ramfc_init` | `src/nvidia/src/gpu/legacy_hal.rs:1675` | 1 |
| 46 | `start_sublink_safe` | `src/nvidia/src/gpu/nvlink_gv100.rs:202` | 1 |
| 47 | `wait_link_state` | `src/nvidia/src/gpu/nvlink_gv100.rs:268` | 1 |
| 48 | `reset_hshub_defaults` | `src/nvidia/src/gpu/nvlink_gv100.rs:917` | 1 |
| 49 | `configure_gv100_ce_pce2lce` | `src/nvidia/src/gpu/nvlink_gv100.rs:1090` | 1 |
| 50 | `function_read` | `src/nvidia/src/gpu/registers.rs:53` | 1 |
| 51 | `function_write` | `src/nvidia/src/gpu/registers.rs:64` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
