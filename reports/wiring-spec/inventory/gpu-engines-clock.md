# Inventory: gpu-engines-clock

GPU engines + clock/power (GR/FECS, CE/copy, FIFO, runlist, NVDEC, clock tree, thermal, voltage, ASPM)

- uncalled `pub`/`pub(crate)` fns: **79** across 31 files
- `#[allow(dead_code)]` sites: **0**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `command_phase` | `src/nvidia/src/fifo/context.rs:137` | 1 |
| 2 | `power_reference_held` | `src/nvidia/src/fifo/context.rs:145` | 1 |
| 3 | `runlist_buffer_bytes` | `src/nvidia/src/fifo/load.rs:183` | 1 |
| 4 | `context_owner` | `src/nvidia/src/fifo/lpwr.rs:86` | 1 |
| 5 | `needs_switch` | `src/nvidia/src/fifo/timeslice.rs:258` | 1 |
| 6 | `set_modes` | `src/nvidia/src/gpu/cilp_preempt.rs:64` | 1 |
| 7 | `bind_preemption_buffer` | `src/nvidia/src/gpu/cilp_preempt.rs:95` | 1 |
| 8 | `initialize_base` | `src/nvidia/src/gpu/clock_cache.rs:21` | 1 |
| 9 | `set_gr_manager_info` | `src/nvidia/src/gpu/clock_gating_providers.rs:306` | 1 |
| 10 | `graphics_pre_init_locked` | `src/nvidia/src/gpu/clock_gating_providers.rs:668` | 1 |
| 11 | `gv100_first_open` | `src/nvidia/src/gpu/clock_gating_providers.rs:743` | 1 |
| 12 | `word_4384` | `src/nvidia/src/gpu/clock_inputs.rs:130` | 1 |
| 13 | `decode_object` | `src/nvidia/src/gpu/clock_objects.rs:432` | 1 |
| 14 | `construct_helpers` | `src/nvidia/src/gpu/clock_owned.rs:210` | 1 |
| 15 | `quarantined_error` | `src/nvidia/src/gpu/clock_owned.rs:324` | 1 |
| 16 | `is_pgraph_busy` | `src/nvidia/src/gpu/ctxsw_dump.rs:52` | 1 |
| 17 | `is_dma` | `src/nvidia/src/gpu/display_channels.rs:120` | 1 |
| 18 | `for_sor` | `src/nvidia/src/gpu/display_channels.rs:262` | 1 |
| 19 | `connect_pb_at_grab` | `src/nvidia/src/gpu/display_channels.rs:323` | 1 |
| 20 | `validate_pb_size` | `src/nvidia/src/gpu/display_channels.rs:329` | 1 |
| 21 | `merge_sli` | `src/nvidia/src/gpu/display_channels.rs:437` | 1 |
| 22 | `is_gpu_suspended` | `src/nvidia/src/gpu/display_channels.rs:714` | 1 |
| 23 | `dp_mst_pbn_and_slots` | `src/nvidia/src/gpu/display_channels.rs:951` | 1 |
| 24 | `sf_dp_stream_ctl_rmw` | `src/nvidia/src/gpu/display_channels.rs:981` | 1 |
| 25 | `rg_effective_vtotal` | `src/nvidia/src/gpu/display_channels.rs:1189` | 1 |
| 26 | `pack_cta861_drm_infoframe` | `src/nvidia/src/gpu/display_channels.rs:1310` | 1 |
| 27 | `sli_framelock_status_unlocked` | `src/nvidia/src/gpu/display_channels.rs:1411` | 1 |
| 28 | `arm_and_lock` | `src/nvidia/src/gpu/display_channels.rs:1447` | 1 |
| 29 | `commit_channel` | `src/nvidia/src/gpu/display_channels.rs:1705` | 1 |
| 30 | `modeset_head` | `src/nvidia/src/gpu/display_channels.rs:1744` | 1 |
| 31 | `export_dmabuf` | `src/nvidia/src/gpu/display_channels.rs:1769` | 1 |
| 32 | `release_dmabuf` | `src/nvidia/src/gpu/display_channels.rs:1785` | 1 |
| 33 | `power_on_rail` | `src/nvidia/src/gpu/edp_power.rs:43` | 1 |
| 34 | `enable_main_link` | `src/nvidia/src/gpu/edp_power.rs:58` | 1 |
| 35 | `enable_backlight` | `src/nvidia/src/gpu/edp_power.rs:71` | 1 |
| 36 | `power_off` | `src/nvidia/src/gpu/edp_power.rs:81` | 1 |
| 37 | `poke` | `src/nvidia/src/gpu/engine_live_support.rs:639` | 1 |
| 38 | `omitted` | `src/nvidia/src/gpu/engine_set.rs:328` | 1 |
| 39 | `delete` | `src/nvidia/src/gpu/engine_set.rs:352` | 1 |
| 40 | `evaluate_curve` | `src/nvidia/src/gpu/fan_cooler.rs:61` | 1 |
| 41 | `apply_pwm_duty` | `src/nvidia/src/gpu/fan_cooler.rs:93` | 1 |
| 42 | `read_tach_rpm` | `src/nvidia/src/gpu/fan_cooler.rs:109` | 1 |
| 43 | `create_golden` | `src/nvidia/src/gpu/gr_golden.rs:639` | 1 |
| 44 | `from_field_650` | `src/nvidia/src/gpu/gr_images.rs:22` | 1 |
| 45 | `try_into_services_after_quiescence` | `src/nvidia/src/gpu/gr_load.rs:90` | 1 |
| 46 | `header_word0` | `src/nvidia/src/gpu/gr_netlist.rs:57` | 1 |
| 47 | `region_count` | `src/nvidia/src/gpu/gr_netlist.rs:60` | 1 |
| 48 | `on_alarm` | `src/nvidia/src/gpu/gv100_aspm.rs:162` | 1 |
| 49 | `read_fuse_policy_physical` | `src/nvidia/src/gpu/gv100_power.rs:179` | 1 |
| 50 | `write_fuse_57c_physical` | `src/nvidia/src/gpu/gv100_power.rs:197` | 1 |
| 51 | `device_id_from_validated_rom` | `src/nvidia/src/gpu/gv100_power.rs:262` | 1 |
| 52 | `dram_counter_lo` | `src/nvidia/src/gpu/hbm_clock.rs:62` | 1 |
| 53 | `dram_counter_hi` | `src/nvidia/src/gpu/hbm_clock.rs:67` | 1 |
| 54 | `parse_bdf_clock_override` | `src/nvidia/src/gpu/hbm_clock.rs:812` | 1 |
| 55 | `reserve_hwpm_legacy` | `src/nvidia/src/gpu/hwpm.rs:76` | 1 |
| 56 | `release_hwpm_legacy` | `src/nvidia/src/gpu/hwpm.rs:88` | 1 |
| 57 | `request_cg_controls` | `src/nvidia/src/gpu/hwpm.rs:97` | 1 |
| 58 | `release_cg_controls` | `src/nvidia/src/gpu/hwpm.rs:106` | 1 |
| 59 | `bind_pma_stream` | `src/nvidia/src/gpu/hwpm.rs:112` | 1 |
| 60 | `unbind_pma_stream` | `src/nvidia/src/gpu/hwpm.rs:133` | 1 |
| 61 | `configure_sm_debugger` | `src/nvidia/src/gpu/hwpm.rs:142` | 1 |
| 62 | `read_sm_esr` | `src/nvidia/src/gpu/hwpm.rs:168` | 1 |
| 63 | `try_enter_pg` | `src/nvidia/src/gpu/lpwr_pg.rs:77` | 1 |
| 64 | `section_depth` | `src/nvidia/src/gpu/nvdec_hs_inputs.rs:153` | 1 |
| 65 | `vpr_range_write` | `src/nvidia/src/gpu/nvdec_hs_run.rs:1089` | 1 |
| 66 | `construct_ofa_context` | `src/nvidia/src/gpu/ofa_nvjpg.rs:62` | 1 |
| 67 | `destruct_ofa_context` | `src/nvidia/src/gpu/ofa_nvjpg.rs:71` | 1 |
| 68 | `construct_nvjpg_context` | `src/nvidia/src/gpu/ofa_nvjpg.rs:76` | 1 |
| 69 | `i2c_read_reg16_be` | `src/nvidia/src/gpu/pmgr_i2c.rs:172` | 1 |
| 70 | `record_saved_extent` | `src/nvidia/src/gpu/rtd3_pm.rs:88` | 1 |
| 71 | `enter_s3` | `src/nvidia/src/gpu/rtd3_pm.rs:111` | 1 |
| 72 | `resume_to_d0` | `src/nvidia/src/gpu/rtd3_pm.rs:122` | 1 |
| 73 | `whole_celsius` | `src/nvidia/src/gpu/thermal_power.rs:26` | 1 |
| 74 | `decode_tsense_turing` | `src/nvidia/src/gpu/thermal_power.rs:39` | 1 |
| 75 | `decode_tsense_ada` | `src/nvidia/src/gpu/thermal_power.rs:49` | 1 |
| 76 | `decode_tsense_0x200f8` | `src/nvidia/src/gpu/thermal_power.rs:61` | 1 |
| 77 | `decode_pwr_policy` | `src/nvidia/src/gpu/thermal_power.rs:293` | 1 |
| 78 | `decode_mode_0x20802608` | `src/nvidia/src/gpu/thermal_power.rs:557` | 1 |
| 79 | `compute_pwm_hi` | `src/nvidia/src/gpu/thermal_power.rs:579` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
