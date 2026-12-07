# Inventory: kernel-runtime

Kernel crate: adapter/devinit, GPU objects, FIFO, IRQ, timers, clock store, modeset, ROM, registry

- uncalled `pub`/`pub(crate)` fns: **171** across 33 files
- `#[allow(dead_code)]` sites: **69**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `nv_rs_gpu_pm_verify_alive` | `src/nvidia/kernel/adapter_start.rs:2210` | 1 |
| 2 | `adopt_typed` | `src/nvidia/kernel/clock_store.rs:250` | 1 |
| 3 | `inspect` | `src/nvidia/kernel/clock_store.rs:470` | 1 |
| 4 | `poll_acceptance` | `src/nvidia/kernel/fifo.rs:64` | 1 |
| 5 | `ring_doorbell` | `src/nvidia/kernel/fifo.rs:101` | 1 |
| 6 | `into_owner_after_quiescence` | `src/nvidia/kernel/fifo.rs:123` | 1 |
| 7 | `into_unpublished` | `src/nvidia/kernel/fifo.rs:126` | 1 |
| 8 | `reserve_native_pair` | `src/nvidia/kernel/fifo_ids.rs:174` | 1 |
| 9 | `rearm_deadlines` | `src/nvidia/kernel/fifo_ids.rs:205` | 1 |
| 10 | `mark_gpu_visible` | `src/nvidia/kernel/fifo_ids.rs:319` | 2 |
| 11 | `release_after_gpu_quiescence` | `src/nvidia/kernel/fifo_ids.rs:336` | 1 |
| 12 | `initialize_bif_fifo` | `src/nvidia/kernel/fifo_init.rs:28` | 2 |
| 13 | `into_namespace` | `src/nvidia/kernel/fifo_init.rs:83` | 1 |
| 14 | `reset_register_children` | `src/nvidia/kernel/fifo_init.rs:165` | 1 |
| 15 | `load_timeout_tail` | `src/nvidia/kernel/fifo_init.rs:182` | 1 |
| 16 | `runlist_address` | `src/nvidia/kernel/fifo_memory.rs:138` | 1 |
| 17 | `read_unpublished_runlist` | `src/nvidia/kernel/fifo_memory.rs:194` | 1 |
| 18 | `read_gp_get` | `src/nvidia/kernel/fifo_memory.rs:205` | 1 |
| 19 | `write_gp_put` | `src/nvidia/kernel/fifo_memory.rs:234` | 1 |
| 20 | `prepare_system` | `src/nvidia/kernel/fifo_methods.rs:104` | 1 |
| 21 | `bytes_per_queue` | `src/nvidia/kernel/fifo_methods.rs:238` | 1 |
| 22 | `mark_quiescent` | `src/nvidia/kernel/fifo_methods.rs:284` | 1 |
| 23 | `close_with_operation` | `src/nvidia/kernel/fifo_methods.rs:308` | 1 |
| 24 | `bind_to_ramfc` | `src/nvidia/kernel/fifo_methods.rs:396` | 1 |
| 25 | `restore_after_quiescence` | `src/nvidia/kernel/fifo_reset.rs:99` | 1 |
| 26 | `apply_signature` | `src/nvidia/kernel/firmware.rs:131` | 1 |
| 27 | `package` | `src/nvidia/kernel/firmware.rs:150` | 1 |
| 28 | `channel_class_for_family` | `src/nvidia/kernel/ga10x_objects.rs:38` | 1 |
| 29 | `domain_bus_device` | `src/nvidia/kernel/gpu.rs:54` | 1 |
| 30 | `is_runtime_suspended` | `src/nvidia/kernel/gpu.rs:186` | 1 |
| 31 | `nv_rs_gpu_set_probe_identity` | `src/nvidia/kernel/gpu.rs:836` | 1 |
| 32 | `nv_rs_gpu_state_size` | `src/nvidia/kernel/gpu.rs:874` | 1 |
| 33 | `nv_rs_gpu_state_align` | `src/nvidia/kernel/gpu.rs:878` | 1 |
| 34 | `nv_rs_gpu_prepare` | `src/nvidia/kernel/gpu.rs:884` | 1 |
| 35 | `nv_rs_gpu_prepare_owned` | `src/nvidia/kernel/gpu.rs:908` | 1 |
| 36 | `nv_rs_gpu_close` | `src/nvidia/kernel/gpu.rs:951` | 1 |
| 37 | `nv_rs_gpu_set_cleanup` | `src/nvidia/kernel/gpu.rs:977` | 1 |
| 38 | `nv_rs_gpu_release_driver` | `src/nvidia/kernel/gpu.rs:1020` | 1 |
| 39 | `nv_rs_gpu_retry_cleanup` | `src/nvidia/kernel/gpu.rs:1029` | 1 |
| 40 | `nv_rs_gpu_pm_suspend_begin` | `src/nvidia/kernel/gpu.rs:1041` | 1 |
| 41 | `nv_rs_gpu_pm_suspend_rollback` | `src/nvidia/kernel/gpu.rs:1074` | 1 |
| 42 | `nv_rs_gpu_pm_resume_begin` | `src/nvidia/kernel/gpu.rs:1088` | 1 |
| 43 | `nv_rs_gpu_pm_resume_finish` | `src/nvidia/kernel/gpu.rs:1136` | 1 |
| 44 | `nv_rs_gpu_pm_runtime_suspend` | `src/nvidia/kernel/gpu.rs:1151` | 1 |
| 45 | `nv_rs_gpu_pm_runtime_resume` | `src/nvidia/kernel/gpu.rs:1180` | 1 |
| 46 | `nv_rs_gpu_pm_is_suspended` | `src/nvidia/kernel/gpu.rs:1218` | 1 |
| 47 | `method_value` | `src/nvidia/kernel/gpu_arch.rs:95` | 2 |
| 48 | `key_for` | `src/nvidia/kernel/gpu_registry.rs:104` | 1 |
| 49 | `nv_rs_gpu_registry_publish` | `src/nvidia/kernel/gpu_registry.rs:145` | 1 |
| 50 | `nv_rs_gpu_registry_retire` | `src/nvidia/kernel/gpu_registry.rs:206` | 1 |
| 51 | `nv_rs_gpu_events_retry` | `src/nvidia/kernel/gsp_route.rs:1042` | 1 |
| 52 | `unlocked_kvm_vgpu_host` | `src/nvidia/kernel/hypervisor.rs:38` | 1 |
| 53 | `roles` | `src/nvidia/kernel/hypervisor.rs:52` | 1 |
| 54 | `unlocked_default` | `src/nvidia/kernel/hypervisor.rs:67` | 1 |
| 55 | `prepare_cold_pci` | `src/nvidia/kernel/irq.rs:278` | 1 |
| 56 | `nv_rs_protocol_version` | `src/nvidia/kernel/lib.rs:161` | 1 |
| 57 | `nv_rs_gpu_capabilities` | `src/nvidia/kernel/lib.rs:165` | 1 |
| 58 | `nv_rs_device_size` | `src/nvidia/kernel/lib.rs:169` | 1 |
| 59 | `nv_rs_file_size` | `src/nvidia/kernel/lib.rs:173` | 1 |
| 60 | `nv_rs_state_align` | `src/nvidia/kernel/lib.rs:177` | 1 |
| 61 | `nv_rs_device_init` | `src/nvidia/kernel/lib.rs:186` | 1 |
| 62 | `nv_rs_file_open` | `src/nvidia/kernel/lib.rs:200` | 1 |
| 63 | `nv_rs_file_close` | `src/nvidia/kernel/lib.rs:222` | 1 |
| 64 | `nv_rs_ioctl` | `src/nvidia/kernel/lib.rs:231` | 1 |
| 65 | `nv_rs_event_selftest` | `src/nvidia/kernel/lib.rs:246` | 1 |
| 66 | `nv_rs_nested_plan` | `src/nvidia/kernel/lib.rs:269` | 1 |
| 67 | `nv_rs_rm_ioctl` | `src/nvidia/kernel/lib.rs:291` | 1 |
| 68 | `nv_rs_rm_preflight` | `src/nvidia/kernel/lib.rs:326` | 1 |
| 69 | `nv_rs_nested_copy_error` | `src/nvidia/kernel/lib.rs:341` | 1 |
| 70 | `nv_rs_pci_admitted` | `src/nvidia/kernel/lib.rs:355` | 1 |
| 71 | `nv_rs_software_manager_init` | `src/nvidia/kernel/lib.rs:369` | 1 |
| 72 | `nv_rs_software_manager_shutdown` | `src/nvidia/kernel/lib.rs:381` | 1 |
| 73 | `nv_rs_modeset_register_gpu` | `src/nvidia/kernel/modeset_ffi.rs:117` | 2 |
| 74 | `nv_rs_modeset_unregister_gpu` | `src/nvidia/kernel/modeset_ffi.rs:157` | 2 |
| 75 | `nv_rs_modeset_notify_suspend` | `src/nvidia/kernel/modeset_ffi.rs:180` | 1 |
| 76 | `nv_rs_modeset_notify_resume` | `src/nvidia/kernel/modeset_ffi.rs:197` | 1 |
| 77 | `nv_rs_modeset_register_irq_callback` | `src/nvidia/kernel/modeset_ffi.rs:213` | 1 |
| 78 | `nv_rs_modeset_unregister_irq_callback` | `src/nvidia/kernel/modeset_ffi.rs:245` | 1 |
| 79 | `nv_rs_modeset_dispatch_irq` | `src/nvidia/kernel/modeset_ffi.rs:256` | 1 |
| 80 | `nv_rs_modeset_get_rm_ops` | `src/nvidia/kernel/modeset_ffi.rs:449` | 1 |
| 81 | `from_probe` | `src/nvidia/kernel/pci.rs:709` | 1 |
| 82 | `try_lease` | `src/nvidia/kernel/pci.rs:735` | 1 |
| 83 | `read_function_config32` | `src/nvidia/kernel/pci.rs:772` | 1 |
| 84 | `negotiate_dma` | `src/nvidia/kernel/pci.rs:807` | 1 |
| 85 | `mark_removed` | `src/nvidia/kernel/pci.rs:819` | 1 |
| 86 | `construct_with_architecture` | `src/nvidia/kernel/pf_software.rs:201` | 1 |
| 87 | `timeout_gpu_state` | `src/nvidia/kernel/pf_software.rs:402` | 1 |
| 88 | `commit_mmu_92c` | `src/nvidia/kernel/pf_software.rs:460` | 1 |
| 89 | `write_string` | `src/nvidia/kernel/registry.rs:167` | 1 |
| 90 | `executed_reads` | `src/nvidia/kernel/registry.rs:224` | 1 |
| 91 | `group_for_object` | `src/nvidia/kernel/rm_devices.rs:141` | 1 |
| 92 | `saved_share` | `src/nvidia/kernel/rm_devices.rs:148` | 2 |
| 93 | `configure_mig_for_arch` | `src/nvidia/kernel/rmapi_engine.rs:2754` | 1 |
| 94 | `mig_set_mode` | `src/nvidia/kernel/rmapi_engine.rs:2768` | 1 |
| 95 | `mig_create_gpu_instance` | `src/nvidia/kernel/rmapi_engine.rs:2776` | 1 |
| 96 | `mig_create_compute_instance` | `src/nvidia/kernel/rmapi_engine.rs:2787` | 1 |
| 97 | `mig_get_partition` | `src/nvidia/kernel/rmapi_engine.rs:2798` | 1 |
| 98 | `pmu_get_perf_counter` | `src/nvidia/kernel/rmapi_engine.rs:2868` | 1 |
| 99 | `pmu_control_tick_all` | `src/nvidia/kernel/rmapi_engine.rs:3899` | 1 |
| 100 | `nv_rs_alloc_reg_can_admit` | `src/nvidia/kernel/rmapi_memory.rs:259` | 1 |
| 101 | `nv_rs_alloc_reg_insert` | `src/nvidia/kernel/rmapi_memory.rs:271` | 1 |
| 102 | `nv_rs_alloc_reg_find` | `src/nvidia/kernel/rmapi_memory.rs:297` | 1 |
| 103 | `nv_rs_alloc_reg_retain` | `src/nvidia/kernel/rmapi_memory.rs:304` | 1 |
| 104 | `nv_rs_alloc_reg_mark_freed_and_put` | `src/nvidia/kernel/rmapi_memory.rs:311` | 1 |
| 105 | `nv_rs_alloc_reg_put_ptr` | `src/nvidia/kernel/rmapi_memory.rs:325` | 1 |
| 106 | `nv_rs_alloc_reg_for_each` | `src/nvidia/kernel/rmapi_memory.rs:332` | 1 |
| 107 | `nv_rs_alloc_reg_total_pages` | `src/nvidia/kernel/rmapi_memory.rs:346` | 1 |
| 108 | `nv_rs_alloc_reg_pop_any` | `src/nvidia/kernel/rmapi_memory.rs:352` | 1 |
| 109 | `nv_rs_alloc_reg_release_storage` | `src/nvidia/kernel/rmapi_memory.rs:359` | 1 |
| 110 | `nv_rs_dma_reg_find` | `src/nvidia/kernel/rmapi_memory.rs:373` | 1 |
| 111 | `nv_rs_dma_reg_insert` | `src/nvidia/kernel/rmapi_memory.rs:384` | 1 |
| 112 | `nv_rs_dma_reg_pop_for_alloc` | `src/nvidia/kernel/rmapi_memory.rs:413` | 1 |
| 113 | `nv_rs_dma_reg_pop_for_dev` | `src/nvidia/kernel/rmapi_memory.rs:419` | 1 |
| 114 | `nv_rs_file_map_insert_alloc` | `src/nvidia/kernel/rmapi_memory.rs:447` | 1 |
| 115 | `nv_rs_file_map_insert_io` | `src/nvidia/kernel/rmapi_memory.rs:469` | 1 |
| 116 | `nv_rs_file_map_get` | `src/nvidia/kernel/rmapi_memory.rs:482` | 1 |
| 117 | `nv_rs_file_map_remove` | `src/nvidia/kernel/rmapi_memory.rs:496` | 1 |
| 118 | `nv_rs_gpu_slot_activate` | `src/nvidia/kernel/rmapi_memory.rs:505` | 1 |
| 119 | `nv_rs_gpu_slot_deactivate` | `src/nvidia/kernel/rmapi_memory.rs:520` | 1 |
| 120 | `nv_rs_gpu_slot_is_live_gen` | `src/nvidia/kernel/rmapi_memory.rs:526` | 1 |
| 121 | `nv_rs_gpu_slot_set_numa` | `src/nvidia/kernel/rmapi_memory.rs:532` | 1 |
| 122 | `nv_rs_gpu_slot_validate_bar0` | `src/nvidia/kernel/rmapi_memory.rs:538` | 1 |
| 123 | `nv_rs_gpu_slot_validate_bar1` | `src/nvidia/kernel/rmapi_memory.rs:558` | 1 |
| 124 | `nv_rs_rmapi_rc_recover_fault` | `src/nvidia/kernel/rmapi_node.rs:1380` | 1 |
| 125 | `nv_rs_rmapi_state_size` | `src/nvidia/kernel/rmapi_node.rs:1494` | 1 |
| 126 | `nv_rs_rmapi_state_align` | `src/nvidia/kernel/rmapi_node.rs:1498` | 1 |
| 127 | `nv_rs_rmapi_init` | `src/nvidia/kernel/rmapi_node.rs:1505` | 1 |
| 128 | `nv_rs_rmapi_gpu_add` | `src/nvidia/kernel/rmapi_node.rs:1529` | 1 |
| 129 | `nv_rs_rmapi_gpu_remove` | `src/nvidia/kernel/rmapi_node.rs:1599` | 1 |
| 130 | `nv_rs_rmapi_gpu_minor` | `src/nvidia/kernel/rmapi_node.rs:1637` | 1 |
| 131 | `nv_rs_rmapi_prepare` | `src/nvidia/kernel/rmapi_node.rs:1673` | 1 |
| 132 | `nv_rs_rmapi_nested_plan` | `src/nvidia/kernel/rmapi_node.rs:1735` | 1 |
| 133 | `nv_rs_rmapi_execute` | `src/nvidia/kernel/rmapi_node.rs:1874` | 1 |
| 134 | `nv_rs_rmapi_copy_fault` | `src/nvidia/kernel/rmapi_node.rs:2055` | 1 |
| 135 | `nv_rs_rmapi_close` | `src/nvidia/kernel/rmapi_node.rs:2074` | 1 |
| 136 | `nv_rs_rmapi_gpu_open` | `src/nvidia/kernel/rmapi_node.rs:2109` | 1 |
| 137 | `nv_rs_rmapi_attach_register_count` | `src/nvidia/kernel/rmapi_node.rs:2127` | 1 |
| 138 | `nv_rs_rmapi_attach_register` | `src/nvidia/kernel/rmapi_node.rs:2132` | 1 |
| 139 | `nv_rs_rmapi_gpu_needs_registers` | `src/nvidia/kernel/rmapi_node.rs:2144` | 1 |
| 140 | `nv_rs_rmapi_gpu_attach_registers` | `src/nvidia/kernel/rmapi_node.rs:2153` | 1 |
| 141 | `nv_rs_rmapi_set_host_bridge` | `src/nvidia/kernel/rmapi_node.rs:2199` | 1 |
| 142 | `nv_rs_rmapi_set_force_p2p` | `src/nvidia/kernel/rmapi_node.rs:2221` | 1 |
| 143 | `nv_rs_rmapi_set_driver_version` | `src/nvidia/kernel/rmapi_node.rs:2240` | 1 |
| 144 | `nv_rs_rmapi_set_gsp_abi` | `src/nvidia/kernel/rmapi_node.rs:2268` | 1 |
| 145 | `nv_rs_rmapi_gpu_release` | `src/nvidia/kernel/rmapi_node.rs:2292` | 1 |
| 146 | `nv_rs_rmapi_register_fd` | `src/nvidia/kernel/rmapi_node.rs:2322` | 1 |
| 147 | `capture_selected_prom` | `src/nvidia/kernel/rom.rs:66` | 1 |
| 148 | `validate_image` | `src/nvidia/kernel/rom.rs:113` | 1 |
| 149 | `locate_bit` | `src/nvidia/kernel/rom.rs:144` | 1 |
| 150 | `check_bit_versions` | `src/nvidia/kernel/rom.rs:148` | 1 |
| 151 | `transform_candidate` | `src/nvidia/kernel/rom.rs:187` | 1 |
| 152 | `verify_selected_dcb` | `src/nvidia/kernel/rom.rs:205` | 1 |
| 153 | `temporary_bytes` | `src/nvidia/kernel/rom_acquire.rs:134` | 1 |
| 154 | `candidate_mut` | `src/nvidia/kernel/rom_fw.rs:252` | 1 |
| 155 | `copy_image` | `src/nvidia/kernel/rom_fw.rs:262` | 1 |
| 156 | `finish_selected_tail` | `src/nvidia/kernel/rom_fw.rs:292` | 1 |
| 157 | `into_candidate` | `src/nvidia/kernel/rom_fw.rs:395` | 1 |
| 158 | `begin_table_initialization` | `src/nvidia/kernel/system_platform.rs:85` | 1 |
| 159 | `with_initial_image` | `src/nvidia/kernel/system_platform.rs:133` | 1 |
| 160 | `on_free` | `src/nvidia/kernel/thread_state.rs:392` | 1 |
| 161 | `cancel_callback` | `src/nvidia/kernel/thread_state.rs:437` | 1 |
| 162 | `partial_defaults` | `src/nvidia/kernel/timeout_runtime.rs:76` | 1 |
| 163 | `apply_overrides` | `src/nvidia/kernel/timeout_runtime.rs:128` | 1 |
| 164 | `apply_setup_override` | `src/nvidia/kernel/timeout_runtime.rs:181` | 1 |
| 165 | `from_timer` | `src/nvidia/kernel/timer.rs:46` | 1 |
| 166 | `time_state` | `src/nvidia/kernel/timer.rs:59` | 1 |
| 167 | `callback_interrupt_pending` | `src/nvidia/kernel/timer.rs:286` | 1 |
| 168 | `enable_callback_interrupt` | `src/nvidia/kernel/timer.rs:294` | 1 |
| 169 | `set_period_ns` | `src/nvidia/kernel/timer_event.rs:199` | 1 |
| 170 | `set_started_ns` | `src/nvidia/kernel/timer_event.rs:205` | 1 |
| 171 | `callback_failure` | `src/nvidia/kernel/timer_event.rs:343` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
| 1 | `src/nvidia/kernel/ga10x_objects.rs:37` | `pub(crate) const fn channel_class_for_family(` |
| 2 | `src/nvidia/kernel/ga10x_objects.rs:52` | `pub(crate) const fn ctx_sizes_for_family(` |
| 3 | `src/nvidia/kernel/kernel_vec.rs:40` | `pub fn is_empty(&self) -> bool {` |
| 4 | `src/nvidia/kernel/lib.rs:6` | `mod bar2_tables;` |
| 5 | `src/nvidia/kernel/lib.rs:8` | `mod clock;` |
| 6 | `src/nvidia/kernel/lib.rs:10` | `mod clock_store;` |
| 7 | `src/nvidia/kernel/lib.rs:14` | `mod device_software;` |
| 8 | `src/nvidia/kernel/lib.rs:18` | `mod dma;` |
| 9 | `src/nvidia/kernel/lib.rs:20` | `mod fault_bar2;` |
| 10 | `src/nvidia/kernel/lib.rs:22` | `mod fault_owner;` |
| 11 | `src/nvidia/kernel/lib.rs:24` | `mod fault_ring;` |
| 12 | `src/nvidia/kernel/lib.rs:26` | `mod fault_thread;` |
| 13 | `src/nvidia/kernel/lib.rs:28` | `mod fifo;` |
| 14 | `src/nvidia/kernel/lib.rs:31` | `mod fifo_ids;` |
| 15 | `src/nvidia/kernel/lib.rs:33` | `mod fifo_init;` |
| 16 | `src/nvidia/kernel/lib.rs:35` | `mod fifo_memory;` |
| 17 | `src/nvidia/kernel/lib.rs:37` | `mod fifo_methods;` |
| 18 | `src/nvidia/kernel/lib.rs:39` | `mod fifo_ramfc;` |
| 19 | `src/nvidia/kernel/lib.rs:41` | `mod fifo_reset;` |
| 20 | `src/nvidia/kernel/lib.rs:43` | `mod firmware;` |
| 21 | `src/nvidia/kernel/lib.rs:56` | `mod gpu;` |
| 22 | `src/nvidia/kernel/lib.rs:58` | `mod gpu_registry;` |
| 23 | `src/nvidia/kernel/lib.rs:64` | `mod hypervisor;` |
| 24 | `src/nvidia/kernel/lib.rs:66` | `mod instance;` |
| 25 | `src/nvidia/kernel/lib.rs:68` | `mod irq;` |
| 26 | `src/nvidia/kernel/lib.rs:71` | `mod lsf_image;` |
| 27 | `src/nvidia/kernel/lib.rs:73` | `mod mmu_init;` |
| 28 | `src/nvidia/kernel/lib.rs:75` | `mod modeset_ffi;` |
| 29 | `src/nvidia/kernel/lib.rs:77` | `mod nano_timer;` |
| 30 | `src/nvidia/kernel/lib.rs:79` | `mod native_channel;` |
| 31 | `src/nvidia/kernel/lib.rs:81` | `mod native_program;` |
| 32 | `src/nvidia/kernel/lib.rs:84` | `mod page_tables;` |
| 33 | `src/nvidia/kernel/lib.rs:86` | `mod pci;` |
| 34 | `src/nvidia/kernel/lib.rs:88` | `mod pf_software;` |
| 35 | `src/nvidia/kernel/lib.rs:92` | `mod registry;` |
| 36 | `src/nvidia/kernel/lib.rs:94` | `mod rm_device_controls;` |
| 37 | `src/nvidia/kernel/lib.rs:96` | `mod rm_devices;` |
| 38 | `src/nvidia/kernel/lib.rs:100` | `mod rom;` |
| 39 | `src/nvidia/kernel/lib.rs:102` | `mod rom_acquire;` |
| 40 | `src/nvidia/kernel/lib.rs:104` | `mod rom_cache;` |
| 41 | `src/nvidia/kernel/lib.rs:106` | `mod rom_fw;` |
| 42 | `src/nvidia/kernel/lib.rs:108` | `mod rom_source;` |
| 43 | `src/nvidia/kernel/lib.rs:110` | `mod runtime_threads;` |
| 44 | `src/nvidia/kernel/lib.rs:112` | `mod scheduling;` |
| 45 | `src/nvidia/kernel/lib.rs:114` | `mod shared_bar2;` |
| 46 | `src/nvidia/kernel/lib.rs:116` | `mod small_vm;` |
| 47 | `src/nvidia/kernel/lib.rs:118` | `mod software_manager;` |
| 48 | `src/nvidia/kernel/lib.rs:120` | `mod system_memory;` |
| 49 | `src/nvidia/kernel/lib.rs:123` | `mod system_os;` |
| 50 | `src/nvidia/kernel/lib.rs:125` | `mod system_platform;` |
| 51 | `src/nvidia/kernel/lib.rs:127` | `mod thread;` |
| 52 | `src/nvidia/kernel/lib.rs:129` | `mod thread_state;` |
| 53 | `src/nvidia/kernel/lib.rs:131` | `mod timeout_runtime;` |
| 54 | `src/nvidia/kernel/lib.rs:133` | `mod timer;` |
| 55 | `src/nvidia/kernel/lib.rs:135` | `mod timer_event;` |
| 56 | `src/nvidia/kernel/lib.rs:137` | `mod uvm_interface_ffi;` |
| 57 | `src/nvidia/kernel/lib.rs:140` | `mod vram;` |
| 58 | `src/nvidia/kernel/lib.rs:142` | `mod wpr_shadow;` |
| 59 | `src/nvidia/kernel/pmu_bringup.rs:3493` | `fn runtime_pmu_pmgr_init(io: &mut PmuIo<'_, '_>) -> bool {` |
| 60 | `src/nvidia/kernel/pmu_bringup.rs:3540` | `fn runtime_pmu_pmgr_poll(io: &mut PmuIo<'_, '_>) -> Option<u32> {` |
| 61 | `src/nvidia/kernel/rmapi_engine.rs:398` | `impl EngineArchMode {` |
| 62 | `src/nvidia/kernel/rmapi_engine.rs:2753` | `pub fn configure_mig_for_arch(&mut self, family: ArchFamily) {` |
| 63 | `src/nvidia/kernel/rmapi_engine.rs:2767` | `pub fn mig_set_mode(&mut self, enable: bool) -> NvStatus {` |
| 64 | `src/nvidia/kernel/rmapi_engine.rs:2775` | `pub fn mig_create_gpu_instance(` |
| 65 | `src/nvidia/kernel/rmapi_engine.rs:2786` | `pub fn mig_create_compute_instance(` |
| 66 | `src/nvidia/kernel/rmapi_engine.rs:2797` | `pub fn mig_get_partition(&self, swizzle_id: u32) -> Result<MigGpuInstance, NvStatus> {` |
| 67 | `src/nvidia/kernel/rmapi_engine.rs:2867` | `pub const fn pmu_get_perf_counter(&self, index: u32) -> Result<u32, NvStatus> {` |
| 68 | `src/nvidia/kernel/rmapi_engine.rs:3897` | `pub fn pmu_control_tick_all(&mut self) {` |
| 69 | `src/nvidia/kernel/rmapi_node.rs:263` | `pub(crate) unsafe fn bar1_p2p_bus_base(gpu_id: u32) -> Option<u64> {` |
