# Inventory: mmu

MMU / page tables / TLB / fault buffers

- uncalled `pub`/`pub(crate)` fns: **54** across 21 files
- `#[allow(dead_code)]` sites: **0**

## Uncalled functions

| # | symbol | file:line | defs |
|---:|---|---|---:|
| 1 | `walk_volta` | `src/nvidia/src/mmu.rs:322` | 1 |
| 2 | `plan_leaf_update` | `src/nvidia/src/mmu.rs:445` | 1 |
| 3 | `apply_plan` | `src/nvidia/src/mmu.rs:514` | 1 |
| 4 | `is_bound` | `src/nvidia/src/mmu/bar1_setup.rs:517` | 1 |
| 5 | `encode_levels` | `src/nvidia/src/mmu/bar2.rs:116` | 1 |
| 6 | `from_actual` | `src/nvidia/src/mmu/bar2.rs:232` | 2 |
| 7 | `from_board` | `src/nvidia/src/mmu/bar2_setup.rs:155` | 1 |
| 8 | `unpublished_diagnostics` | `src/nvidia/src/mmu/engine_cache.rs:234` | 1 |
| 9 | `discard_unpublished` | `src/nvidia/src/mmu/engine_cache.rs:243` | 1 |
| 10 | `from_bytes` | `src/nvidia/src/mmu/engine_discovery.rs:377` | 2 |
| 11 | `observe_runlist_references` | `src/nvidia/src/mmu/engine_discovery.rs:561` | 1 |
| 12 | `from_rc_hal` | `src/nvidia/src/mmu/fault_channels.rs:75` | 1 |
| 13 | `record_gr_context` | `src/nvidia/src/mmu/fault_channels.rs:303` | 1 |
| 14 | `defined_bytes` | `src/nvidia/src/mmu/fault_decode.rs:101` | 1 |
| 15 | `queued_packet` | `src/nvidia/src/mmu/fault_ring.rs:97` | 2 |
| 16 | `into_retained_parts` | `src/nvidia/src/mmu/fault_ring.rs:146` | 1 |
| 17 | `failed_packet` | `src/nvidia/src/mmu/fault_ring.rs:180` | 1 |
| 18 | `copy_nonpolling` | `src/nvidia/src/mmu/fault_ring.rs:197` | 1 |
| 19 | `from_original_flags` | `src/nvidia/src/mmu/fault_setup.rs:16` | 1 |
| 20 | `attempted_writes` | `src/nvidia/src/mmu/fault_setup.rs:81` | 1 |
| 21 | `completed_writes` | `src/nvidia/src/mmu/fault_setup.rs:84` | 1 |
| 22 | `custom_count_mismatch` | `src/nvidia/src/mmu/fault_setup.rs:91` | 1 |
| 23 | `latest_info` | `src/nvidia/src/mmu/gr_fault.rs:84` | 1 |
| 24 | `add_group` | `src/nvidia/src/mmu/group_recovery.rs:270` | 1 |
| 25 | `add_member` | `src/nvidia/src/mmu/group_recovery.rs:296` | 1 |
| 26 | `add_user` | `src/nvidia/src/mmu/group_recovery.rs:333` | 1 |
| 27 | `user_resources` | `src/nvidia/src/mmu/group_recovery.rs:347` | 1 |
| 28 | `member_state` | `src/nvidia/src/mmu/group_recovery.rs:359` | 1 |
| 29 | `encode_tlb_invalidate_all` | `src/nvidia/src/mmu/gv100.rs:40` | 1 |
| 30 | `for_all_channels` | `src/nvidia/src/mmu/gv100.rs:141` | 1 |
| 31 | `is_completed` | `src/nvidia/src/mmu/gv100.rs:203` | 1 |
| 32 | `channel_matches` | `src/nvidia/src/mmu/gv100_channel.rs:46` | 1 |
| 33 | `original_stable_empty` | `src/nvidia/src/mmu/gv100_channel.rs:101` | 1 |
| 34 | `start_after_thread_reset` | `src/nvidia/src/mmu/gv100_channel.rs:208` | 1 |
| 35 | `into_owner` | `src/nvidia/src/mmu/gv100_channel.rs:303` | 1 |
| 36 | `selected_92c` | `src/nvidia/src/mmu/init.rs:91` | 2 |
| 37 | `fault_disabled` | `src/nvidia/src/mmu/init.rs:145` | 1 |
| 38 | `invalidate_disabled` | `src/nvidia/src/mmu/init.rs:151` | 1 |
| 39 | `initialize_page_policy` | `src/nvidia/src/mmu/init.rs:254` | 1 |
| 40 | `engine_lookup_status` | `src/nvidia/src/mmu/mmu_recovery.rs:240` | 1 |
| 41 | `has_access` | `src/nvidia/src/mmu/mmu_recovery.rs:246` | 1 |
| 42 | `has_selected_gr` | `src/nvidia/src/mmu/mmu_recovery.rs:249` | 1 |
| 43 | `restore_after_failure` | `src/nvidia/src/mmu/mmu_recovery.rs:448` | 1 |
| 44 | `from_regions` | `src/nvidia/src/mmu/placement.rs:271` | 1 |
| 45 | `free_ranges` | `src/nvidia/src/mmu/placement.rs:646` | 1 |
| 46 | `bar2_instance_block` | `src/nvidia/src/mmu/placement.rs:807` | 1 |
| 47 | `apply_unpublished` | `src/nvidia/src/mmu/ramin.rs:102` | 2 |
| 48 | `encode_ats` | `src/nvidia/src/mmu/ramin.rs:142` | 1 |
| 49 | `flushes_remaining` | `src/nvidia/src/mmu/rm_tlb.rs:149` | 1 |
| 50 | `copy_range` | `src/nvidia/src/mmu/root_migration.rs:33` | 1 |
| 51 | `invalidate_range` | `src/nvidia/src/mmu/root_migration.rs:36` | 2 |
| 52 | `pdb_route` | `src/nvidia/src/mmu/root_migration.rs:97` | 1 |
| 53 | `update_channel_pdbs` | `src/nvidia/src/mmu/root_migration.rs:138` | 1 |
| 54 | `validate_slice` | `src/nvidia/src/mmu/transaction.rs:191` | 1 |

## `#[allow(dead_code)]` sites

| # | file:line | annotated item |
|---:|---|---|
