# Inventory: gpu-bus-display

GPU bus / fabric / display (PCIe/PF, MC, IRQ/MSI-X, NVLink, display, SR-IOV, ECC, L2, multi-GPU)

- uncalled `pub`/`pub(crate)` fns: **88** across 26 files
- `#[allow(dead_code)]` sites: **0**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `switch_mux` | `src/nvidia/src/gpu/acpi_nbci.rs:43` | 1 |
| 2 | `set_backlight` | `src/nvidia/src/gpu/acpi_nbci.rs:52` | 1 |
| 3 | `update_tdp_budget_mw` | `src/nvidia/src/gpu/acpi_nbci.rs:61` | 1 |
| 4 | `is_ada_lovelace` | `src/nvidia/src/gpu/ada_tensor_unlock.rs:62` | 1 |
| 5 | `bind_backing_store` | `src/nvidia/src/gpu/cbc_compbit.rs:56` | 1 |
| 6 | `alloc_tags` | `src/nvidia/src/gpu/cbc_compbit.rs:76` | 1 |
| 7 | `free_tags` | `src/nvidia/src/gpu/cbc_compbit.rs:99` | 1 |
| 8 | `decode_crashcat_packet` | `src/nvidia/src/gpu/crashcat.rs:47` | 1 |
| 9 | `DisplayProfile::for_chip`, `MediaEngineProfile::for_chip` | `src/nvidia/src/gpu/display.rs:194`, `src/nvidia/src/gpu/display.rs:325` | 2 |
| 10 | `is_fused_enabled` | `src/nvidia/src/gpu/display.rs:232` | 1 |
| 11 | `is_ptop_display_enabled` | `src/nvidia/src/gpu/display.rs:237` | 1 |
| 12 | `validate_head_index` | `src/nvidia/src/gpu/display.rs:261` | 1 |
| 13 | `parse_edid_preferred_mode` | `src/nvidia/src/gpu/display_kms.rs:40` | 1 |
| 14 | `set_head_vblank_irq` | `src/nvidia/src/gpu/display_kms.rs:92` | 1 |
| 15 | `service_vblank_irqs` | `src/nvidia/src/gpu/display_kms.rs:112` | 1 |
| 16 | `commit_core_flip` | `src/nvidia/src/gpu/display_kms.rs:126` | 1 |
| 17 | `dp_aux_read` | `src/nvidia/src/gpu/dp_aux.rs:47` | 1 |
| 18 | `is_link_trained` | `src/nvidia/src/gpu/dp_aux.rs:84` | 1 |
| 19 | `gem_create` | `src/nvidia/src/gpu/drm_peermem.rs:49` | 1 |
| 20 | `prime_attach_fd` | `src/nvidia/src/gpu/drm_peermem.rs:76` | 1 |
| 21 | `atomic_commit_head` | `src/nvidia/src/gpu/drm_peermem.rs:92` | 1 |
| 22 | `get_pages` | `src/nvidia/src/gpu/drm_peermem.rs:142` | 2 |
| 23 | `put_pages` | `src/nvidia/src/gpu/drm_peermem.rs:167` | 2 |
| 24 | `load_decrypted_keys` | `src/nvidia/src/gpu/hdcp.rs:63` | 1 |
| 25 | `authenticate_head` | `src/nvidia/src/gpu/hdcp.rs:72` | 1 |
| 26 | `disable_head` | `src/nvidia/src/gpu/hdcp.rs:96` | 1 |
| 27 | `build_table` | `src/nvidia/src/gpu/intr_table.rs:406` | 1 |
| 28 | `set_persisting_l2_bytes` | `src/nvidia/src/gpu/l2_cache.rs:49` | 1 |
| 29 | `set_max_sysmem_ways` | `src/nvidia/src/gpu/l2_cache.rs:73` | 1 |
| 30 | `enqueue_scrub` | `src/nvidia/src/gpu/mem_scrub.rs:60` | 1 |
| 31 | `encode_ce_memset_methods` | `src/nvidia/src/gpu/mem_scrub.rs:90` | 1 |
| 32 | `complete_through` | `src/nvidia/src/gpu/mem_scrub.rs:109` | 1 |
| 33 | `is_range_clean` | `src/nvidia/src/gpu/mem_scrub.rs:128` | 1 |
| 34 | `destroy_gpu_instance` | `src/nvidia/src/gpu/mig_fabric.rs:109` | 1 |
| 35 | `export_fabric_memory` | `src/nvidia/src/gpu/mig_fabric.rs:181` | 1 |
| 36 | `lookup_imex_handle` | `src/nvidia/src/gpu/mig_fabric.rs:205` | 1 |
| 37 | `arch_nvlink_uvm_type` | `src/nvidia/src/gpu/multi_gpu.rs:61` | 1 |
| 38 | `nvlink_line_rate_mbps` | `src/nvidia/src/gpu/multi_gpu.rs:73` | 1 |
| 39 | `set_fm_state` | `src/nvidia/src/gpu/multi_gpu.rs:164` | 1 |
| 40 | `clear_fm_state` | `src/nvidia/src/gpu/multi_gpu.rs:172` | 1 |
| 41 | `apply_probe_regkey` | `src/nvidia/src/gpu/multi_gpu.rs:197` | 1 |
| 42 | `fla_contains` | `src/nvidia/src/gpu/multi_gpu.rs:201` | 1 |
| 43 | `query_imex_system_features` | `src/nvidia/src/gpu/multi_gpu.rs:218` | 1 |
| 44 | `export_memory` | `src/nvidia/src/gpu/multi_gpu.rs:363` | 1 |
| 45 | `import_ref` | `src/nvidia/src/gpu/multi_gpu.rs:403` | 1 |
| 46 | `release_ref` | `src/nvidia/src/gpu/multi_gpu.rs:420` | 1 |
| 47 | `encode_info` | `src/nvidia/src/gpu/multi_gpu.rs:583` | 1 |
| 48 | `attach_gpu` | `src/nvidia/src/gpu/multi_gpu.rs:598` | 2 |
| 49 | `set_failure` | `src/nvidia/src/gpu/multi_gpu.rs:613` | 1 |
| 50 | `encode_status_gv100` | `src/nvidia/src/gpu/nvlink.rs:170` | 1 |
| 51 | `unpack_err_info_flags` | `src/nvidia/src/gpu/nvlink.rs:296` | 1 |
| 52 | `for_gpu_family` | `src/nvidia/src/gpu/nvlink.rs:391` | 1 |
| 53 | `total_bidi_bandwidth_mbps` | `src/nvidia/src/gpu/nvlink.rs:406` | 1 |
| 54 | `aggregate_bidi_mbps` | `src/nvidia/src/gpu/nvlink.rs:450` | 1 |
| 55 | `install_fla_route` | `src/nvidia/src/gpu/nvlink.rs:572` | 1 |
| 56 | `lookup_fla_egress_mask` | `src/nvidia/src/gpu/nvlink.rs:588` | 1 |
| 57 | `alloc_sharp_group` | `src/nvidia/src/gpu/nvlink.rs:597` | 1 |
| 58 | `free_sharp_group` | `src/nvidia/src/gpu/nvlink.rs:627` | 1 |
| 59 | `validate_presence` | `src/nvidia/src/gpu/nvlink_c2c.rs:82` | 1 |
| 60 | `update_link_errors` | `src/nvidia/src/gpu/nvlink_c2c.rs:90` | 1 |
| 61 | `evaluate_idle_power` | `src/nvidia/src/gpu/nvlink_c2c.rs:117` | 1 |
| 62 | `read_all_gv100_links` | `src/nvidia/src/gpu/nvlink_telemetry.rs:103` | 1 |
| 63 | `create_group` | `src/nvidia/src/gpu/nvls_multicast.rs:52` | 1 |
| 64 | `destroy_group` | `src/nvidia/src/gpu/nvls_multicast.rs:111` | 1 |
| 65 | `gts` | `src/nvidia/src/gpu/pcie_bif.rs:44` | 1 |
| 66 | `set_target_speed` | `src/nvidia/src/gpu/pcie_bif.rs:112` | 1 |
| 67 | `configure_aspm` | `src/nvidia/src/gpu/pcie_bif.rs:168` | 1 |
| 68 | `rc_watchdog_status` | `src/nvidia/src/gpu/rc_recovery.rs:35` | 1 |
| 69 | `decode_inforom_meta` | `src/nvidia/src/gpu/rc_recovery.rs:262` | 1 |
| 70 | `encode_inforom_meta` | `src/nvidia/src/gpu/rc_recovery.rs:270` | 1 |
| 71 | `mark_row_for_remap` | `src/nvidia/src/gpu/rc_recovery.rs:321` | 1 |
| 72 | `activate_pending_on_reset` | `src/nvidia/src/gpu/rc_recovery.rs:405` | 1 |
| 73 | `bif_counter_id_for_bit` | `src/nvidia/src/gpu/rc_recovery.rs:454` | 1 |
| 74 | `on_error_detected` | `src/nvidia/src/gpu/rc_recovery.rs:517` | 1 |
| 75 | `on_slot_reset` | `src/nvidia/src/gpu/rc_recovery.rs:555` | 1 |
| 76 | `on_resume` | `src/nvidia/src/gpu/rc_recovery.rs:562` | 1 |
| 77 | `dma_map_pages` | `src/nvidia/src/gpu/rc_recovery.rs:895` | 1 |
| 78 | `report_minion_timeout` | `src/nvidia/src/gpu/rc_watchdog.rs:84` | 1 |
| 79 | `set_mode` | `src/nvidia/src/gpu/sriov_vgpu.rs:54` | 1 |
| 80 | `create_vf` | `src/nvidia/src/gpu/sriov_vgpu.rs:60` | 1 |
| 81 | `set_dirty_page_tracking` | `src/nvidia/src/gpu/sriov_vgpu.rs:87` | 1 |
| 82 | `mark_dirty_page` | `src/nvidia/src/gpu/sriov_vgpu.rs:103` | 1 |
| 83 | `destroy_vf` | `src/nvidia/src/gpu/sriov_vgpu.rs:118` | 1 |
| 84 | `register_waiter` | `src/nvidia/src/gpu/sync_timeline.rs:44` | 1 |
| 85 | `service_os_timer` | `src/nvidia/src/gpu/timer/event.rs:49` | 1 |
| 86 | `alarm_enabled_byte` | `src/nvidia/src/gpu/timer/interrupt.rs:33` | 1 |
| 87 | `release_frame` | `src/nvidia/src/gpu/vrr_gsync.rs:61` | 1 |
| 88 | `can_switch_mclk_in_vblank` | `src/nvidia/src/gpu/vrr_gsync.rs:72` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
