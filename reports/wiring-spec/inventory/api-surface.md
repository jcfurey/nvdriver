# Inventory: api-surface

UVM interface, common ABI crate, RM API/controls/events/transport/system memory, compute, hardware

- uncalled `pub`/`pub(crate)` fns: **90** across 30 files
- `#[allow(dead_code)]` sites: **4**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `expected_output` | `src/nvidia/src/compute/gv100.rs:154` | 1 |
| 2 | `fill_policy_query` | `src/nvidia/src/controls.rs:29` | 1 |
| 3 | `architecture_predicate` | `src/nvidia/src/controls.rs:63` | 1 |
| 4 | `convert_license_result` | `src/nvidia/src/controls.rs:77` | 1 |
| 5 | `matched_device_policy` | `src/nvidia/src/controls.rs:187` | 1 |
| 6 | `validate_linux_tokens` | `src/nvidia/src/device_share.rs:14` | 1 |
| 7 | `ensure` | `src/nvidia/src/device_share.rs:282` | 1 |
| 8 | `posting_count` | `src/nvidia/src/events.rs:335` | 1 |
| 9 | `runlist_command` | `src/nvidia/src/fifo.rs:173` | 1 |
| 10 | `set_context_visibility` | `src/nvidia/src/gpu.rs:398` | 1 |
| 11 | `bounded_register_gate` | `src/nvidia/src/hardware.rs:180` | 1 |
| 12 | `firmware_policy` | `src/nvidia/src/hardware.rs:214` | 1 |
| 13 | `firmware_acquisition` | `src/nvidia/src/hardware.rs:255` | 1 |
| 14 | `allow_pci_device` | `src/nvidia/src/hypervisor.rs:171` | 1 |
| 15 | `unlicensed_throttle_minutes` | `src/nvidia/src/hypervisor.rs:178` | 1 |
| 16 | `enable_vfs` | `src/nvidia/src/hypervisor.rs:337` | 1 |
| 17 | `disable_vfs` | `src/nvidia/src/hypervisor.rs:352` | 1 |
| 18 | `partition_bar1_floor_pow2` | `src/nvidia/src/hypervisor.rs:360` | 1 |
| 19 | `vf_bar_offsets` | `src/nvidia/src/hypervisor.rs:378` | 1 |
| 20 | `set_user_range` | `src/nvidia/src/hypervisor.rs:406` | 1 |
| 21 | `is_valid` | `src/nvidia/src/hypervisor.rs:451` | 1 |
| 22 | `process` | `src/nvidia/src/hypervisor.rs:496` | 2 |
| 23 | `create_vgpu_type` | `src/nvidia/src/hypervisor.rs:643` | 1 |
| 24 | `attach_vgpu` | `src/nvidia/src/hypervisor.rs:665` | 1 |
| 25 | `detach_vgpu` | `src/nvidia/src/hypervisor.rs:743` | 1 |
| 26 | `root_count` | `src/nvidia/src/rm.rs:158` | 1 |
| 27 | `stored_flags` | `src/nvidia/src/rmapi/cache.rs:270` | 1 |
| 28 | `physical_of` | `src/nvidia/src/rmapi/channel.rs:3021` | 1 |
| 29 | `share_of_context` | `src/nvidia/src/rmapi/channel.rs:3029` | 1 |
| 30 | `notified_by` | `src/nvidia/src/rmapi/channel.rs:3045` | 1 |
| 31 | `sharing` | `src/nvidia/src/rmapi/channel.rs:3058` | 1 |
| 32 | `in_space` | `src/nvidia/src/rmapi/channel.rs:3066` | 2 |
| 33 | `os_event_count` | `src/nvidia/src/rmapi/event.rs:181` | 1 |
| 34 | `event_count` | `src/nvidia/src/rmapi/event.rs:184` | 1 |
| 35 | `apply_inforom` | `src/nvidia/src/rmapi/gpu.rs:2633` | 1 |
| 36 | `gpu_info_v2` | `src/nvidia/src/rmapi/gpu.rs:2998` | 1 |
| 37 | `fb_info_v2` | `src/nvidia/src/rmapi/gpu.rs:3080` | 1 |
| 38 | `gr_global_sm_order` | `src/nvidia/src/rmapi/gpu.rs:3355` | 1 |
| 39 | `video_extent` | `src/nvidia/src/rmapi/memory.rs:1704` | 1 |
| 40 | `virtual_extent` | `src/nvidia/src/rmapi/memory.rs:1718` | 1 |
| 41 | `gpu_release` | `src/nvidia/src/rmapi/node.rs:2054` | 1 |
| 42 | `bios_info_v1` | `src/nvidia/src/rmapi/nvml_ctrl.rs:134` | 1 |
| 43 | `gpu_oem_board_info_from_inforom` | `src/nvidia/src/rmapi/nvml_ctrl.rs:141` | 1 |
| 44 | `gpu_inforom_image_version_from_inforom` | `src/nvidia/src/rmapi/nvml_ctrl.rs:208` | 1 |
| 45 | `ecc_aggregate_error_counts` | `src/nvidia/src/rmapi/nvml_ctrl.rs:275` | 1 |
| 46 | `ecc_detailed_error_counts` | `src/nvidia/src/rmapi/nvml_ctrl.rs:315` | 1 |
| 47 | `pmgr_pwr_monitor_status` | `src/nvidia/src/rmapi/nvml_ctrl.rs:875` | 1 |
| 48 | `pmgr_pwr_policy_limit_arb_input_get` | `src/nvidia/src/rmapi/nvml_ctrl.rs:926` | 1 |
| 49 | `pmgr_pwr_policy_limit_get` | `src/nvidia/src/rmapi/nvml_ctrl.rs:948` | 1 |
| 50 | `pmgr_pwr_policy_control` | `src/nvidia/src/rmapi/nvml_ctrl.rs:974` | 1 |
| 51 | `control_size_matches` | `src/nvidia/src/rmapi/server.rs:250` | 1 |
| 52 | `share_list` | `src/nvidia/src/rmapi/server.rs:356` | 1 |
| 53 | `set_attached` | `src/nvidia/src/rmapi/system.rs:112` | 1 |
| 54 | `set_facts` | `src/nvidia/src/rmapi/system.rs:215` | 1 |
| 55 | `cleanup_failed` | `src/nvidia/src/system_memory.rs:307` | 1 |
| 56 | `graphics_ve_id` | `src/nvidia/src/uvm/fault_packet.rs:135` | 1 |
| 57 | `bind_ats_pasid` | `src/nvidia/src/uvm/hmm.rs:52` | 1 |
| 58 | `fault_migrate_to_gpu` | `src/nvidia/src/uvm/hmm.rs:62` | 1 |
| 59 | `arch_uvm_classes_for_boot0` | `src/nvidia/src/uvm/interface_abi.rs:336` | 1 |
| 60 | `tesla_v100_32gb` | `src/nvidia/src/uvm/interface_dispatch.rs:72` | 1 |
| 61 | `uvm_callbacks_registered` | `src/nvidia/src/uvm/interface_dispatch.rs:367` | 1 |
| 62 | `gpu_refcount` | `src/nvidia/src/uvm/interface_dispatch.rs:392` | 1 |
| 63 | `query_copy_engines_caps` | `src/nvidia/src/uvm/interface_dispatch.rs:1031` | 1 |
| 64 | `set_pma_base` | `src/nvidia/src/uvm/interface_dispatch.rs:1242` | 1 |
| 65 | `csl_init_context` | `src/nvidia/src/uvm/interface_dispatch.rs:1888` | 1 |
| 66 | `deinit_csl_context` | `src/nvidia/src/uvm/interface_dispatch.rs:1912` | 1 |
| 67 | `csl_rotate_key` | `src/nvidia/src/uvm/interface_dispatch.rs:1923` | 1 |
| 68 | `csl_rotate_iv` | `src/nvidia/src/uvm/interface_dispatch.rs:1944` | 1 |
| 69 | `csl_increment_iv` | `src/nvidia/src/uvm/interface_dispatch.rs:1958` | 1 |
| 70 | `csl_query_message_pool` | `src/nvidia/src/uvm/interface_dispatch.rs:1972` | 1 |
| 71 | `csl_encrypt` | `src/nvidia/src/uvm/interface_dispatch.rs:1998` | 1 |
| 72 | `csl_decrypt` | `src/nvidia/src/uvm/interface_dispatch.rs:2013` | 1 |
| 73 | `csl_sign` | `src/nvidia/src/uvm/interface_dispatch.rs:2032` | 1 |
| 74 | `index_bits` | `src/nvidia/src/uvm/mmu_v1.rs:46` | 2 |
| 75 | `make_pde` | `src/nvidia/src/uvm/mmu_v1.rs:70` | 1 |
| 76 | `poisoned_pte` | `src/nvidia/src/uvm/mmu_v1.rs:136` | 2 |
| 77 | `make_sparse_pte` | `src/nvidia/src/uvm/mmu_v2.rs:150` | 2 |
| 78 | `page_table_depth` | `src/nvidia/src/uvm/mmu_v3.rs:86` | 1 |
| 79 | `make_dual_pde` | `src/nvidia/src/uvm/mmu_v3.rs:269` | 1 |
| 80 | `record_fault` | `src/nvidia/src/uvm/perf_heuristics.rs:48` | 1 |
| 81 | `compute_prefetch_region` | `src/nvidia/src/uvm/perf_heuristics.rs:85` | 1 |
| 82 | `method_noninc` | `src/nvidia/src/uvm/pushbuffer.rs:29` | 1 |
| 83 | `method_immd` | `src/nvidia/src/uvm/pushbuffer.rs:37` | 1 |
| 84 | `push_ce_memcopy` | `src/nvidia/src/uvm/pushbuffer.rs:104` | 1 |
| 85 | `push_host_semaphore_release64` | `src/nvidia/src/uvm/pushbuffer.rs:121` | 1 |
| 86 | `select_ats_service_mode` | `src/nvidia/src/uvm/replayable_faults.rs:468` | 1 |
| 87 | `issue_mmu_cancel_targeted` | `src/nvidia/src/uvm/replayable_faults.rs:829` | 1 |
| 88 | `drain_non_replayable_fault_queue` | `src/nvidia/src/uvm/replayable_faults.rs:872` | 1 |
| 89 | `registered_channels` | `src/nvidia/src/uvm/va_space.rs:529` | 1 |
| 90 | `is_va_space` | `src/nvidia/src/uvm/va_space.rs:2406` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
| 1 | `src/nvidia/src/rmapi/ctrl_ext3.rs:1` | `` |
| 2 | `src/nvidia/src/rmapi/ctrl_ext4.rs:1` | `` |
| 3 | `src/nvidia/src/rmapi/ctrl_ext5.rs:1` | `` |
| 4 | `src/nvidia/src/rmapi/ctrl_ext6.rs:1` | `` |
