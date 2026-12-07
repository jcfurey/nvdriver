# Inventory: gpu-boot

GPU boot / firmware path (GSP, ACR/SEC2, PMU, Falcon, LSF, WPR, ROM/VBIOS, devinit)

- uncalled `pub`/`pub(crate)` fns: **91** across 32 files
- `#[allow(dead_code)]` sites: **0**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `allocate_framebuffer` | `src/nvidia/src/gpu/acr_image.rs:185` | 1 |
| 2 | `upload_bytes` | `src/nvidia/src/gpu/acr_unload.rs:224` | 1 |
| 3 | `with_recovery` | `src/nvidia/src/gpu/falcon_boot.rs:117` | 3 |
| 4 | `source_sha256` | `src/nvidia/src/gpu/firmware_pack.rs:106` | 1 |
| 5 | `read_debug_fuse` | `src/nvidia/src/gpu/firmware_signature.rs:29` | 1 |
| 6 | `fb_layout` | `src/nvidia/src/gpu/ga10x_gsp.rs:576` | 1 |
| 7 | `is_verified` | `src/nvidia/src/gpu/gsp_boot.rs:114` | 1 |
| 8 | `paging_config` | `src/nvidia/src/gpu/gsp_boot.rs:121` | 1 |
| 9 | `set_paging_config` | `src/nvidia/src/gpu/gsp_boot.rs:126` | 1 |
| 10 | `gsp_classes_for_profile` | `src/nvidia/src/gpu/gsp_boot.rs:526` | 1 |
| 11 | `calculate_wpr_carveout_size` | `src/nvidia/src/gpu/gsp_boot.rs:572` | 1 |
| 12 | `pte_page` | `src/nvidia/src/gpu/gsp_boot.rs:732` | 1 |
| 13 | `as_str` | `src/nvidia/src/gpu/gsp_boot.rs:1715` | 1 |
| 14 | `gsp_firmware_name` | `src/nvidia/src/gpu/gsp_boot.rs:1732` | 1 |
| 15 | `tu102_is_debug_mode` | `src/nvidia/src/gpu/gsp_boot.rs:1956` | 1 |
| 16 | `complete_cc_boot_handshake` | `src/nvidia/src/gpu/gsp_boot.rs:1968` | 1 |
| 17 | `verify_frts_wpr2` | `src/nvidia/src/gpu/gsp_boot.rs:2054` | 1 |
| 18 | `format_libos_record` | `src/nvidia/src/gpu/gsp_boot.rs:2312` | 1 |
| 19 | `write_header_le` | `src/nvidia/src/gpu/gsp_boot.rs:2472` | 1 |
| 20 | `fw_version` | `src/nvidia/src/gpu/gsp_image.rs:28` | 1 |
| 21 | `expected_fw_version` | `src/nvidia/src/gpu/gsp_image.rs:65` | 1 |
| 22 | `firmware_filename_for_release` | `src/nvidia/src/gpu/gsp_image.rs:157` | 1 |
| 23 | `firmware_filename` | `src/nvidia/src/gpu/gsp_image.rs:273` | 1 |
| 24 | `firmware_filename_cstr` | `src/nvidia/src/gpu/gsp_image.rs:278` | 1 |
| 25 | `section_count` | `src/nvidia/src/gpu/gsp_image.rs:433` | 1 |
| 26 | `submit_and_ring` | `src/nvidia/src/gpu/gsp_live.rs:51` | 1 |
| 27 | `sync_tail` | `src/nvidia/src/gpu/gsp_live.rs:66` | 1 |
| 28 | `drain_words` | `src/nvidia/src/gpu/gsp_live.rs:97` | 1 |
| 29 | `probe_hw` | `src/nvidia/src/gpu/gsp_live.rs:165` | 2 |
| 30 | `complete_spdm_handshake` | `src/nvidia/src/gpu/gsp_live.rs:172` | 1 |
| 31 | `next_outbound_rpc` | `src/nvidia/src/gpu/gsp_rpc.rs:231` | 1 |
| 32 | `response` | `src/nvidia/src/gpu/gsp_rpc.rs:456` | 1 |
| 33 | `is_response` | `src/nvidia/src/gpu/gsp_rpc.rs:466` | 1 |
| 34 | `command_id` | `src/nvidia/src/gpu/gsp_rpc.rs:470` | 1 |
| 35 | `consume` | `src/nvidia/src/gpu/gsp_rpc.rs:655` | 1 |
| 36 | `decode_v1` | `src/nvidia/src/gpu/gsp_rpc.rs:1097` | 1 |
| 37 | `packet_count` | `src/nvidia/src/gpu/gsp_rpc.rs:1435` | 1 |
| 38 | `execute_stream` | `src/nvidia/src/gpu/gsp_sequencer.rs:180` | 1 |
| 39 | `recv_rpc_reassembled` | `src/nvidia/src/gpu/gsp_transport.rs:472` | 1 |
| 40 | `wait_for_rm_init_done` | `src/nvidia/src/gpu/gsp_transport.rs:512` | 1 |
| 41 | `execute_gsp_boot` | `src/nvidia/src/gpu/gsp_transport.rs:956` | 1 |
| 42 | `push_chunk` | `src/nvidia/src/gpu/gsp_transport.rs:1140` | 1 |
| 43 | `retired_page_count` | `src/nvidia/src/gpu/inforom_spi.rs:75` | 1 |
| 44 | `remapped_row_count` | `src/nvidia/src/gpu/inforom_spi.rs:83` | 1 |
| 45 | `scan_inforom_from_bytes` | `src/nvidia/src/gpu/inforom_spi.rs:127` | 1 |
| 46 | `scan_inforom_from_prom_into` | `src/nvidia/src/gpu/inforom_spi.rs:365` | 1 |
| 47 | `from_acr_fields` | `src/nvidia/src/gpu/lsf_entry.rs:30` | 1 |
| 48 | `write_registered_fields` | `src/nvidia/src/gpu/lsf_entry.rs:433` | 1 |
| 49 | `constructed_lsfm_mode` | `src/nvidia/src/gpu/lsf_image.rs:77` | 1 |
| 50 | `chip_at_least` | `src/nvidia/src/gpu/lsfm_mask.rs:161` | 1 |
| 51 | `largest_free_bytes` | `src/nvidia/src/gpu/pmu_command_memory.rs:49` | 1 |
| 52 | `command_element` | `src/nvidia/src/gpu/pmu_fbq.rs:290` | 1 |
| 53 | `lpwr_043006_acts` | `src/nvidia/src/gpu/pmu_level.rs:375` | 1 |
| 54 | `traced_v100` | `src/nvidia/src/gpu/pmu_ls_start.rs:180` | 1 |
| 55 | `parse_vbios_pwr_devices` | `src/nvidia/src/gpu/pmu_pmgr.rs:98` | 1 |
| 56 | `parse_vbios_pwr_channels` | `src/nvidia/src/gpu/pmu_pmgr.rs:133` | 1 |
| 57 | `build_boardobjgrp_set_rpc` | `src/nvidia/src/gpu/pmu_pmgr.rs:247` | 1 |
| 58 | `set_hold` | `src/nvidia/src/gpu/pmu_reset.rs:26` | 1 |
| 59 | `super_surface` | `src/nvidia/src/gpu/pmu_surface_size.rs:68` | 1 |
| 60 | `for_stage` | `src/nvidia/src/gpu/pmu_task_stack.rs:97` | 1 |
| 61 | `is_full_stack_ready` | `src/nvidia/src/gpu/pmu_task_stack.rs:169` | 1 |
| 62 | `set_power_limit_mw` | `src/nvidia/src/gpu/pmu_task_stack.rs:174` | 2 |
| 63 | `plan_vf_transition` | `src/nvidia/src/gpu/pmu_task_stack.rs:186` | 1 |
| 64 | `commit_vf` | `src/nvidia/src/gpu/pmu_task_stack.rs:222` | 1 |
| 65 | `parse_vbios_volt_devices` | `src/nvidia/src/gpu/pmu_volt.rs:139` | 1 |
| 66 | `parse_bit_p_token` | `src/nvidia/src/gpu/pmu_volt.rs:380` | 1 |
| 67 | `bios_calc_sizes` | `src/nvidia/src/gpu/rom_bit.rs:117` | 1 |
| 68 | `bios_unpack_data` | `src/nvidia/src/gpu/rom_bit.rs:163` | 1 |
| 69 | `find_bit_token` | `src/nvidia/src/gpu/rom_bit.rs:395` | 1 |
| 70 | `parse_bit_bios_data` | `src/nvidia/src/gpu/rom_bit.rs:411` | 1 |
| 71 | `parse_bit_perf_ptrs` | `src/nvidia/src/gpu/rom_bit.rs:434` | 1 |
| 72 | `parse_bit_clock_ptrs` | `src/nvidia/src/gpu/rom_bit.rs:470` | 1 |
| 73 | `parse_bit_memory_ptrs` | `src/nvidia/src/gpu/rom_bit.rs:493` | 1 |
| 74 | `parse_bit_display_ptrs` | `src/nvidia/src/gpu/rom_bit.rs:516` | 1 |
| 75 | `is_eol` | `src/nvidia/src/gpu/rom_dcb.rs:175` | 1 |
| 76 | `is_skip` | `src/nvidia/src/gpu/rom_dcb.rs:209` | 1 |
| 77 | `is_unused` | `src/nvidia/src/gpu/rom_dcb.rs:249` | 1 |
| 78 | `decode_v40` | `src/nvidia/src/gpu/rom_dcb.rs:274` | 1 |
| 79 | `decode_v41` | `src/nvidia/src/gpu/rom_dcb.rs:302` | 1 |
| 80 | `field_12e` | `src/nvidia/src/gpu/rom_dcb_factory.rs:59` | 1 |
| 81 | `linux_registry_load` | `src/nvidia/src/gpu/rom_tail.rs:70` | 1 |
| 82 | `is_gpu_posted` | `src/nvidia/src/gpu/vbios_devinit.rs:75` | 1 |
| 83 | `inforom_calculate_checksum` | `src/nvidia/src/gpu/vbios_devinit.rs:486` | 1 |
| 84 | `inforom_validate_rfr_block` | `src/nvidia/src/gpu/vbios_devinit.rs:499` | 1 |
| 85 | `inforom_packed_object_size` | `src/nvidia/src/gpu/vbios_devinit.rs:544` | 1 |
| 86 | `inforom_unpack_object` | `src/nvidia/src/gpu/vbios_devinit.rs:588` | 1 |
| 87 | `parse_inforom_sen` | `src/nvidia/src/gpu/vbios_devinit.rs:945` | 1 |
| 88 | `parse_inforom_gxi` | `src/nvidia/src/gpu/vbios_devinit.rs:972` | 1 |
| 89 | `for_sku` | `src/nvidia/src/gpu/vbios_devinit.rs:1003` | 1 |
| 90 | `compose_gv100` | `src/nvidia/src/gpu/wpr_blob.rs:446` | 1 |
| 91 | `request_id_one` | `src/nvidia/src/gpu/wpr_shadow.rs:369` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
