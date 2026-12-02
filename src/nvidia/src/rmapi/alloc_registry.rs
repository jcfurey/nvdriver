//! Pure `#![no_std]` allocation lifecycle & budget registry for RMAPI OS memory
//! records (`struct nv_rs_rmapi_alloc` in `kernel-open/nvidia/rmapi_node.c`).
//!
//! Replaces C's manual `struct list_head`, hand-rolled `users` refcount, `freed`
//! tombstone, and page-budget globals so `LIST_POISON` double-unlink bugs (#118,
//! #126) and refcount underflows/overflows are impossible by construction.

/// One tracked OS memory allocation record owned by the registry until its
/// reference count reaches zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocRecord {
    pub token: u64,
    pub ptr: usize,
    pub count: u64,
    pub users: u32,
    pub user_pinned: bool,
    pub freed: bool,
}

/// Result of releasing the RM-object hold on a token (`free_pages` / `unlock_user_pages`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseResult {
    /// Opaque C `struct nv_rs_rmapi_alloc *` pointer (0 if token was unknown or already freed).
    pub ptr: usize,
    /// `true` iff `users` reached 0 and the caller must destroy & free `ptr`.
    pub destroy: bool,
}

/// Slice-backed allocation lifecycle & budget state machine.
///
/// Storage is owned by the caller (e.g. a growable `KernelVec<Option<AllocRecord>>`
/// in kernel mode or a fixed array in host unit tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocLedger {
    next_token: u64,
    total_pages: u64,
    user_pinned_pages: u64,
}

impl AllocLedger {
    pub const fn new() -> Self {
        Self {
            next_token: 0,
            total_pages: 0,
            user_pinned_pages: 0,
        }
    }

    #[inline]
    pub const fn total_pages(&self) -> u64 {
        self.total_pages
    }

    #[inline]
    pub const fn user_pinned_pages(&self) -> u64 {
        self.user_pinned_pages
    }

    /// Checks whether a new allocation of `count` pages fits within the combined
    /// ceiling (`total_max`) and, for driver-allocated pages, the driver RAM budget
    /// (`mem_max`), accounting for pages retained in the sysmem page pool (`pool_pages`).
    pub const fn can_admit(
        &self,
        count: u64,
        user_pinned: bool,
        pool_pages: u64,
        total_max: u64,
        mem_max: u64,
    ) -> bool {
        if count == 0 || count > total_max {
            return false;
        }
        if user_pinned {
            self.total_pages.saturating_add(pool_pages) <= total_max - count
        } else {
            let driver_pages = self.total_pages.saturating_sub(self.user_pinned_pages);
            if count > mem_max.saturating_sub(driver_pages) {
                return false;
            }
            let effective_pool = if pool_pages > count {
                pool_pages
            } else {
                count
            };
            self.total_pages.saturating_add(effective_pool) <= total_max
        }
    }

    /// Inserts a newly allocated record into the first free slot in `slots`.
    /// Returns `None` if `slots` has no free slot (caller should grow storage and retry)
    /// or `ptr == 0` or `count == 0`.
    pub fn insert(
        &mut self,
        slots: &mut [Option<AllocRecord>],
        ptr: usize,
        count: u64,
        user_pinned: bool,
    ) -> Option<u64> {
        if ptr == 0 || count == 0 {
            return None;
        }
        let slot = slots.iter_mut().find(|s| s.is_none())?;
        self.next_token = self.next_token.wrapping_add(1);
        if self.next_token == 0 {
            self.next_token = 1;
        }
        let token = self.next_token;
        *slot = Some(AllocRecord {
            token,
            ptr,
            count,
            users: 1,
            user_pinned,
            freed: false,
        });
        self.total_pages = self.total_pages.saturating_add(count);
        if user_pinned {
            self.user_pinned_pages = self.user_pinned_pages.saturating_add(count);
        }
        Some(token)
    }

    /// Looks up a live (`!freed`) allocation by `token`, returning its C pointer.
    pub fn find_live(&self, slots: &[Option<AllocRecord>], token: u64) -> usize {
        if token == 0 {
            return 0;
        }
        for rec in slots.iter().flatten() {
            if !rec.freed && rec.token == token {
                return rec.ptr;
            }
        }
        0
    }

    /// Retains a file-context reference on a live (`!freed`) allocation by `token`.
    /// Returns its C pointer on success, or `0` if absent, freed, or refcount saturated.
    pub fn retain_live(&self, slots: &mut [Option<AllocRecord>], token: u64) -> usize {
        if token == 0 {
            return 0;
        }
        for rec in slots.iter_mut().flatten() {
            if !rec.freed && rec.token == token {
                let Some(next) = rec.users.checked_add(1) else {
                    return 0;
                };
                rec.users = next;
                return rec.ptr;
            }
        }
        0
    }

    /// Marks the live allocation named by `token` as `freed` and drops the RM-object
    /// reference. A second call for the same `token` is a safe no-op (`ptr = 0, destroy = false`).
    pub fn mark_freed_and_put(
        &mut self,
        slots: &mut [Option<AllocRecord>],
        token: u64,
    ) -> ReleaseResult {
        if token == 0 {
            return ReleaseResult {
                ptr: 0,
                destroy: false,
            };
        }
        for slot in slots.iter_mut() {
            let Some(rec) = slot else {
                continue;
            };
            if rec.freed || rec.token != token {
                continue;
            }
            rec.freed = true;
            let ptr = rec.ptr;
            if rec.users <= 1 {
                let count = rec.count;
                let user_pinned = rec.user_pinned;
                *slot = None;
                self.account_remove(count, user_pinned);
                return ReleaseResult { ptr, destroy: true };
            }
            rec.users -= 1;
            return ReleaseResult {
                ptr,
                destroy: false,
            };
        }
        ReleaseResult {
            ptr: 0,
            destroy: false,
        }
    }

    /// Drops one file-context reference for `ptr`. Returns `true` iff `users` reached 0
    /// and the caller must destroy `ptr`.
    pub fn put_ptr(&mut self, slots: &mut [Option<AllocRecord>], ptr: usize) -> bool {
        if ptr == 0 {
            return false;
        }
        for slot in slots.iter_mut() {
            let Some(rec) = slot else {
                continue;
            };
            if rec.ptr != ptr {
                continue;
            }
            if rec.users <= 1 {
                let count = rec.count;
                let user_pinned = rec.user_pinned;
                *slot = None;
                self.account_remove(count, user_pinned);
                return true;
            }
            rec.users -= 1;
            return false;
        }
        false
    }

    /// Drains one remaining record (for module exit cleanup), returning its C pointer.
    pub fn pop_any(&mut self, slots: &mut [Option<AllocRecord>]) -> usize {
        for slot in slots.iter_mut() {
            if let Some(rec) = slot.take() {
                self.account_remove(rec.count, rec.user_pinned);
                return rec.ptr;
            }
        }
        0
    }

    #[inline]
    fn account_remove(&mut self, count: u64, user_pinned: bool) {
        self.total_pages = self.total_pages.saturating_sub(count);
        if user_pinned {
            self.user_pinned_pages = self.user_pinned_pages.saturating_sub(count);
        }
    }
}

/// One per-GPU DMA mapping record attached to an `AllocRecord` (replaces C's
/// `struct list_head dma_maps` / `struct list_head link` in `rmapi_node.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaMapRecord {
    pub alloc_ptr: usize,
    pub gpu_id: u32,
    pub dev_ptr: usize,
    pub dm_ptr: usize,
}

/// Pure slice-backed DMA-map registry keyed by `(alloc_ptr, gpu_id, dev_ptr)`.
pub struct DmaMapLedger;

impl DmaMapLedger {
    pub fn find(
        slots: &[Option<DmaMapRecord>],
        alloc_ptr: usize,
        gpu_id: u32,
        dev_ptr: usize,
    ) -> usize {
        if alloc_ptr == 0 || dev_ptr == 0 {
            return 0;
        }
        for rec in slots.iter().flatten() {
            if rec.alloc_ptr == alloc_ptr && rec.gpu_id == gpu_id && rec.dev_ptr == dev_ptr {
                return rec.dm_ptr;
            }
        }
        0
    }

    pub fn insert(
        slots: &mut [Option<DmaMapRecord>],
        alloc_ptr: usize,
        gpu_id: u32,
        dev_ptr: usize,
        dm_ptr: usize,
    ) -> bool {
        if alloc_ptr == 0 || dev_ptr == 0 || dm_ptr == 0 {
            return false;
        }
        let Some(slot) = slots.iter_mut().find(|s| s.is_none()) else {
            return false;
        };
        *slot = Some(DmaMapRecord {
            alloc_ptr,
            gpu_id,
            dev_ptr,
            dm_ptr,
        });
        true
    }

    pub fn pop_for_alloc(slots: &mut [Option<DmaMapRecord>], alloc_ptr: usize) -> usize {
        if alloc_ptr == 0 {
            return 0;
        }
        for slot in slots.iter_mut() {
            if slot.is_some_and(|r| r.alloc_ptr == alloc_ptr) {
                return slot.take().map_or(0, |r| r.dm_ptr);
            }
        }
        0
    }

    pub fn pop_for_dev(slots: &mut [Option<DmaMapRecord>], dev_ptr: usize) -> usize {
        if dev_ptr == 0 {
            return 0;
        }
        for slot in slots.iter_mut() {
            if slot.is_some_and(|r| r.dev_ptr == dev_ptr) {
                return slot.take().map_or(0, |r| r.dm_ptr);
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_double_free_and_file_ref_retention() {
        let mut ledger = AllocLedger::new();
        let mut slots = [None; 8];

        // 1. Insert user-pinned allocation (class 0x71): token=1, users=1.
        assert!(ledger.can_admit(16, true, 0, 100, 50));
        let tok = ledger.insert(&mut slots, 0x1000, 16, true).unwrap();
        assert_eq!(tok, 1);
        assert_eq!(ledger.total_pages(), 16);
        assert_eq!(ledger.user_pinned_pages(), 16);
        assert_eq!(ledger.find_live(&slots, tok), 0x1000);

        // 2. File context retains a second reference (users=2).
        assert_eq!(ledger.retain_live(&mut slots, tok), 0x1000);

        // 3. RM object frees the token: hidden from find_live, NOT destroyed yet (users=1).
        assert_eq!(
            ledger.mark_freed_and_put(&mut slots, tok),
            ReleaseResult {
                ptr: 0x1000,
                destroy: false
            }
        );
        assert_eq!(ledger.find_live(&slots, tok), 0);
        assert_eq!(ledger.retain_live(&mut slots, tok), 0);
        assert_eq!(ledger.total_pages(), 16);

        // 4. Double free of same token is a safe no-op (never double-unlinks / LIST_POISON).
        assert_eq!(
            ledger.mark_freed_and_put(&mut slots, tok),
            ReleaseResult {
                ptr: 0,
                destroy: false
            }
        );

        // 5. File context closes: users hits 0 -> destroy=true, accounting returns to 0.
        assert!(ledger.put_ptr(&mut slots, 0x1000));
        assert!(!ledger.put_ptr(&mut slots, 0x1000)); // second put_ptr is a safe no-op
        assert_eq!(ledger.total_pages(), 0);
        assert_eq!(ledger.user_pinned_pages(), 0);
    }

    #[test]
    fn budget_and_drain_enforce_limits() {
        let mut ledger = AllocLedger::new();
        let mut slots = [None; 4];

        // Driver allocation respects both mem_max and total_max.
        assert!(ledger.can_admit(40, false, 10, 100, 50));
        assert!(!ledger.can_admit(51, false, 0, 100, 50));
        let t1 = ledger.insert(&mut slots, 0x2000, 40, false).unwrap();
        assert_eq!(ledger.total_pages(), 40);
        assert_eq!(ledger.user_pinned_pages(), 0);

        // User-pinned allocation bypasses mem_max (50) while staying under total_max (100).
        assert!(ledger.can_admit(55, true, 5, 100, 50));
        assert!(!ledger.can_admit(56, true, 5, 100, 50));
        let t2 = ledger.insert(&mut slots, 0x3000, 55, true).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(ledger.total_pages(), 95);
        assert_eq!(ledger.user_pinned_pages(), 55);

        // Module-exit drain pops every remaining record cleanly.
        assert_eq!(ledger.pop_any(&mut slots), 0x2000);
        assert_eq!(ledger.pop_any(&mut slots), 0x3000);
        assert_eq!(ledger.pop_any(&mut slots), 0);
        assert_eq!(ledger.total_pages(), 0);
        assert_eq!(ledger.user_pinned_pages(), 0);
    }

    #[test]
    fn dma_map_ledger_tracks_per_alloc_and_hot_unplug_dev_teardown() {
        let mut slots = [None; 8];
        assert!(DmaMapLedger::insert(&mut slots, 0x1000, 1, 0xd1, 0xa1));
        assert!(DmaMapLedger::insert(&mut slots, 0x1000, 2, 0xd2, 0xa2));
        assert!(DmaMapLedger::insert(&mut slots, 0x2000, 1, 0xd1, 0xb1));
        assert_eq!(DmaMapLedger::find(&slots, 0x1000, 1, 0xd1), 0xa1);
        assert_eq!(DmaMapLedger::find(&slots, 0x1000, 2, 0xd2), 0xa2);

        // Hot-unplug of device 0xd1 drains both allocations' maps for 0xd1 without touching 0xd2.
        assert_eq!(DmaMapLedger::pop_for_dev(&mut slots, 0xd1), 0xa1);
        assert_eq!(DmaMapLedger::pop_for_dev(&mut slots, 0xd1), 0xb1);
        assert_eq!(DmaMapLedger::pop_for_dev(&mut slots, 0xd1), 0);
        assert_eq!(DmaMapLedger::find(&slots, 0x1000, 1, 0xd1), 0);
        assert_eq!(DmaMapLedger::find(&slots, 0x1000, 2, 0xd2), 0xa2);

        // Allocation destroy drains remaining map for 0x1000 (0xd2).
        assert_eq!(DmaMapLedger::pop_for_alloc(&mut slots, 0x1000), 0xa2);
        assert_eq!(DmaMapLedger::pop_for_alloc(&mut slots, 0x1000), 0);
    }

    #[test]
    fn file_mapping_ledger_enforces_one_shot_publish_and_clean_release() {
        let mut slots = [None; 4];
        assert!(FileMappingLedger::insert_alloc(&mut slots, 0x10, 0xaa00, 3, 1, 0).is_ok());
        // Second publish on same file owner is rejected as already-in-use (Err(true)).
        assert_eq!(
            FileMappingLedger::insert_io(&mut slots, 0x10, 0xf000, 0x1000, 3, 2),
            Err(true)
        );
        let rec = FileMappingLedger::get(&slots, 0x10).unwrap();
        assert!(!rec.is_io);
        assert_eq!(rec.alloc_ptr, 0xaa00);
        assert_eq!(rec.page_index, 3);

        // IO mapping on a different file owner succeeds.
        assert!(FileMappingLedger::insert_io(&mut slots, 0x20, 0xe000_0000, 0x2000, 2, 6).is_ok());
        let io = FileMappingLedger::get(&slots, 0x20).unwrap();
        assert!(io.is_io);
        assert_eq!(io.io_phys, 0xe000_0000);
        assert_eq!(io.io_bytes, 0x2000);

        // Remove returns the record once and clears the slot.
        assert_eq!(FileMappingLedger::remove(&mut slots, 0x10), Some(rec));
        assert_eq!(FileMappingLedger::remove(&mut slots, 0x10), None);
        assert_eq!(FileMappingLedger::get(&slots, 0x10), None);
    }

    #[test]
    fn gpu_slot_ledger_tracks_generation_hot_unplug_bar_bounds_and_numa() {
        let mut ledger = GpuSlotLedger::new();
        let gen0 = ledger
            .activate(
                0,
                0x0000_b300,
                0xc000_0000,
                0x100_0000,
                0x20_0000_0000,
                0x4_0000_0000,
            )
            .unwrap();
        assert!(ledger.is_live_gen(0, gen0));
        assert!(!ledger.is_live_gen(0, gen0 + 1));
        assert_eq!(
            ledger.validate_bar0_map(0, gen0, 0x1000, 0x2000),
            Some(0xc000_1000)
        );
        assert_eq!(ledger.validate_bar0_map(0, gen0, 0x100_0000, 0x1000), None);
        assert_eq!(
            ledger.validate_bar1_map(0, gen0, 0x2000, 0x1000, 0x2200),
            Some((0x20_0000_2000, 0x20_0000_2200))
        );
        assert!(ledger.set_numa_status(0, 2));
        assert_eq!(ledger.numa_status(0), 2);

        // Deactivate bumps generation so stale files with gen0 cannot match after reuse.
        let gen1 = ledger.deactivate(0).unwrap();
        assert_eq!(gen1, gen0 + 1);
        assert!(!ledger.is_live_gen(0, gen0));
        assert_eq!(ledger.validate_bar0_map(0, gen0, 0x1000, 0x1000), None);
        let gen_reused = ledger
            .activate(0, 0x0000_b400, 0xd000_0000, 0x100_0000, 0, 0)
            .unwrap();
        assert_eq!(gen_reused, gen1);
        assert!(!ledger.is_live_gen(0, gen0));
        assert!(ledger.is_live_gen(0, gen_reused));
    }
}

/// One-shot per-file mmap context record owned by [`FileMappingLedger`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileMappingRecord {
    pub owner: u64,
    pub alloc_ptr: usize,
    pub page_index: u64,
    pub io_phys: u64,
    pub io_bytes: u64,
    pub protection: u32,
    pub caching: u32,
    pub is_io: bool,
}

/// Pure `#![no_std]` one-shot per-file mapping context ledger replacing
/// `struct nv_rs_rmapi_mapping` inside `struct nv_rs_rmapi_file` in `rmapi_node.c`.
pub struct FileMappingLedger;

impl FileMappingLedger {
    /// Attaches a system-memory allocation mapping context to `owner`.
    /// Returns `Err(true)` if `owner` already has a mapping context (`STATE_IN_USE`),
    /// or `Err(false)` if `slots` is full and must be grown.
    pub fn insert_alloc(
        slots: &mut [Option<FileMappingRecord>],
        owner: u64,
        alloc_ptr: usize,
        page_index: u64,
        protection: u32,
        caching: u32,
    ) -> Result<(), bool> {
        if owner == 0 || alloc_ptr == 0 {
            return Err(false);
        }
        if slots.iter().flatten().any(|r| r.owner == owner) {
            return Err(true);
        }
        let slot = slots.iter_mut().find(|s| s.is_none()).ok_or(false)?;
        *slot = Some(FileMappingRecord {
            owner,
            alloc_ptr,
            page_index,
            io_phys: 0,
            io_bytes: 0,
            protection,
            caching,
            is_io: false,
        });
        Ok(())
    }

    /// Attaches a BAR0/BAR1 IO mapping context to `owner`.
    /// Returns `Err(true)` if `owner` already has a mapping context (`STATE_IN_USE`),
    /// or `Err(false)` if `slots` is full and must be grown.
    pub fn insert_io(
        slots: &mut [Option<FileMappingRecord>],
        owner: u64,
        io_phys: u64,
        io_bytes: u64,
        protection: u32,
        caching: u32,
    ) -> Result<(), bool> {
        if owner == 0 || io_bytes == 0 {
            return Err(false);
        }
        if slots.iter().flatten().any(|r| r.owner == owner) {
            return Err(true);
        }
        let slot = slots.iter_mut().find(|s| s.is_none()).ok_or(false)?;
        *slot = Some(FileMappingRecord {
            owner,
            alloc_ptr: 0,
            page_index: 0,
            io_phys,
            io_bytes,
            protection,
            caching,
            is_io: true,
        });
        Ok(())
    }

    pub fn get(slots: &[Option<FileMappingRecord>], owner: u64) -> Option<FileMappingRecord> {
        slots.iter().flatten().find(|r| r.owner == owner).copied()
    }

    pub fn remove(
        slots: &mut [Option<FileMappingRecord>],
        owner: u64,
    ) -> Option<FileMappingRecord> {
        for slot in slots.iter_mut() {
            if let Some(rec) = *slot {
                if rec.owner == owner {
                    *slot = None;
                    return Some(rec);
                }
            }
        }
        None
    }
}

/// Maximum RMAPI GPU minor slots (matching `NV_RS_RMAPI_MAX_GPUS`).
pub const MAX_GPU_SLOTS: usize = 32;

/// Pure `#![no_std]` per-minor GPU slot lifecycle, generation, BAR bounds, and NUMA state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuSlotState {
    pub live: bool,
    pub generation: u32,
    pub gpu_id: u32,
    pub bar0: u64,
    pub bar0_size: u64,
    pub bar1: u64,
    pub bar1_size: u64,
    pub numa_status: i32,
}

pub struct GpuSlotLedger {
    slots: [GpuSlotState; MAX_GPU_SLOTS],
}

impl Default for GpuSlotLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuSlotLedger {
    pub const fn new() -> Self {
        const EMPTY: GpuSlotState = GpuSlotState {
            live: false,
            generation: 0,
            gpu_id: 0,
            bar0: 0,
            bar0_size: 0,
            bar1: 0,
            bar1_size: 0,
            numa_status: 0,
        };
        Self {
            slots: [EMPTY; MAX_GPU_SLOTS],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activate(
        &mut self,
        minor: usize,
        gpu_id: u32,
        bar0: u64,
        bar0_size: u64,
        bar1: u64,
        bar1_size: u64,
    ) -> Option<u32> {
        let s = self.slots.get_mut(minor)?;
        s.gpu_id = gpu_id;
        s.bar0 = bar0;
        s.bar0_size = bar0_size;
        s.bar1 = bar1;
        s.bar1_size = bar1_size;
        s.numa_status = 0;
        s.live = true;
        Some(s.generation)
    }

    pub fn deactivate(&mut self, minor: usize) -> Option<u32> {
        let s = self.slots.get_mut(minor)?;
        if !s.live {
            return None;
        }
        s.live = false;
        s.generation = s.generation.wrapping_add(1);
        Some(s.generation)
    }

    #[inline]
    pub fn is_live_gen(&self, minor: usize, generation: u32) -> bool {
        self.slots
            .get(minor)
            .is_some_and(|s| s.live && s.generation == generation)
    }

    #[inline]
    pub fn generation(&self, minor: usize) -> u32 {
        self.slots.get(minor).map_or(0, |s| s.generation)
    }

    pub fn set_numa_status(&mut self, minor: usize, status: i32) -> bool {
        let Some(s) = self.slots.get_mut(minor) else {
            return false;
        };
        if !s.live {
            return false;
        }
        s.numa_status = status;
        true
    }

    pub fn numa_status(&self, minor: usize) -> i32 {
        self.slots
            .get(minor)
            .filter(|s| s.live)
            .map_or(0, |s| s.numa_status)
    }

    pub fn validate_bar0_map(
        &self,
        minor: usize,
        generation: u32,
        offset: u64,
        length: u64,
    ) -> Option<u64> {
        let s = self.slots.get(minor)?;
        if !s.live
            || s.generation != generation
            || s.bar0 == 0
            || offset > s.bar0_size
            || length > s.bar0_size - offset
        {
            return None;
        }
        Some(s.bar0 + offset)
    }

    pub fn validate_bar1_map(
        &self,
        minor: usize,
        generation: u32,
        aligned_off: u64,
        aligned_len: u64,
        raw_off: u64,
    ) -> Option<(u64, u64)> {
        let s = self.slots.get(minor)?;
        if !s.live
            || s.generation != generation
            || s.bar1 == 0
            || aligned_off > s.bar1_size
            || aligned_len > s.bar1_size - aligned_off
        {
            return None;
        }
        Some((s.bar1 + aligned_off, s.bar1 + raw_off))
    }
}
