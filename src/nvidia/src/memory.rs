//! Checked GPU virtual-range reservations. This owns address-space metadata only;
//! PTE creation, physical backing, TLB invalidation and DMA are backend work.
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT_SPACE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaError {
    Alignment,
    InvalidRange,
    Overflow,
    Overlap,
    Exhausted,
    StaleToken,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub start: u64,
    pub bytes: u64,
    slot: usize,
    generation: u64,
    owner: u64,
}
#[derive(Clone, Copy)]
struct Slot {
    current: Option<Reservation>,
    generation: u64,
}
pub struct VaSpace<const N: usize> {
    owner: u64,
    start: u64,
    end: u64,
    page: u64,
    slots: [Slot; N],
}
impl<const N: usize> VaSpace<N> {
    pub fn new(start: u64, end_exclusive: u64, page: u64) -> Result<Self, VaError> {
        if !page.is_power_of_two() {
            return Err(VaError::Alignment);
        }
        if start >= end_exclusive
            || !start.is_multiple_of(page)
            || !end_exclusive.is_multiple_of(page)
        {
            return Err(VaError::InvalidRange);
        }
        let owner = NEXT_SPACE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|source| {
                crate::note::translated("src/nvidia/src/memory.rs:48", VaError::Exhausted, source)
            })?;
        Ok(Self {
            owner,
            start,
            end: end_exclusive,
            page,
            slots: [Slot {
                current: None,
                generation: 0,
            }; N],
        })
    }
    pub fn reserve_at(&mut self, start: u64, bytes: u64) -> Result<Reservation, VaError> {
        if !start.is_multiple_of(self.page) || !bytes.is_multiple_of(self.page) {
            return Err(VaError::Alignment);
        }
        let end = start.checked_add(bytes).ok_or(VaError::Overflow)?;
        if bytes == 0 || start < self.start || end > self.end {
            return Err(VaError::InvalidRange);
        }
        for s in &self.slots {
            if let Some(r) = s.current {
                if start < r.start + r.bytes && r.start < end {
                    return Err(VaError::Overlap);
                }
            }
        }
        let i = self
            .slots
            .iter()
            .position(|s| s.current.is_none() && s.generation < u64::MAX)
            .ok_or(VaError::Exhausted)?;
        self.slots[i].generation += 1;
        let r = Reservation {
            start,
            bytes,
            slot: i,
            generation: self.slots[i].generation,
            owner: self.owner,
        };
        self.slots[i].current = Some(r);
        Ok(r)
    }
    pub fn allocate(&mut self, bytes: u64, alignment: u64) -> Result<Reservation, VaError> {
        if !alignment.is_power_of_two() || alignment < self.page || bytes == 0 {
            return Err(VaError::Alignment);
        }
        let bytes = bytes.checked_add(self.page - 1).ok_or(VaError::Overflow)? & !(self.page - 1);
        let mut start = self.start;
        loop {
            start = start.checked_add(alignment - 1).ok_or(VaError::Overflow)? & !(alignment - 1);
            let end = start.checked_add(bytes).ok_or(VaError::Overflow)?;
            if end > self.end {
                return Err(VaError::Exhausted);
            }
            let overlap_end = self
                .slots
                .iter()
                .filter_map(|s| s.current)
                .filter(|r| start < r.start + r.bytes && r.start < end)
                .map(|r| r.start + r.bytes)
                .max();
            match overlap_end {
                Some(next) => start = next,
                None => return self.reserve_at(start, bytes),
            }
        }
    }
    pub fn release(&mut self, r: Reservation) -> Result<(), VaError> {
        let s = self.slots.get_mut(r.slot).ok_or(VaError::StaleToken)?;
        if s.current != Some(r) {
            return Err(VaError::StaleToken);
        }
        s.current = None;
        Ok(())
    }
    pub fn contains(&self, start: u64, bytes: u64) -> bool {
        let Some(end) = start.checked_add(bytes) else {
            return false;
        };
        bytes > 0
            && self
                .slots
                .iter()
                .filter_map(|s| s.current)
                .any(|r| r.start <= start && end <= r.start + r.bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_space_tokens_cannot_release_another_reservation() {
        let mut a = VaSpace::<1>::new(0, 8192, 4096).unwrap();
        let mut b = VaSpace::<1>::new(0, 8192, 4096).unwrap();
        let ar = a.allocate(4096, 4096).unwrap();
        let br = b.allocate(4096, 4096).unwrap();
        assert_eq!(b.release(ar), Err(VaError::StaleToken));
        assert!(b.contains(br.start, br.bytes));
    }
    #[test]
    fn exhaustive_small_arena_matches_page_bitmap() {
        for mask in 0u32..256 {
            let mut space = VaSpace::<16>::new(0, 8 * 4096, 4096).unwrap();
            for bit in 0..8 {
                if mask & (1 << bit) != 0 {
                    space.reserve_at(bit * 4096, 4096).unwrap();
                }
            }
            for pages in 1..=8 {
                let expected = (0u64..=(8 - pages))
                    .find(|start| (0..pages).all(|p| mask & (1 << (start + p)) == 0));
                let allocation = space.allocate(pages * 4096, 4096);
                match expected {
                    Some(start) => {
                        let r = allocation.unwrap();
                        assert_eq!(r.start, start * 4096);
                        space.release(r).unwrap();
                    }
                    None => assert_eq!(allocation, Err(VaError::Exhausted)),
                }
            }
        }
    }
    #[test]
    fn alignment_holes_and_reuse() {
        let mut v = VaSpace::<4>::new(0x1000, 0x10000, 4096).unwrap();
        let a = v.allocate(1, 8192).unwrap();
        assert_eq!((a.start, a.bytes), (0x2000, 4096));
        let b = v.allocate(4096, 4096).unwrap();
        assert_eq!(b.start, 0x1000);
        assert!(v.contains(0x2001, 4095));
        assert!(!v.contains(0x2001, 4096));
        v.release(a).unwrap();
        let c = v.allocate(4096, 8192).unwrap();
        assert_eq!(c.start, a.start);
        assert_eq!(v.release(a), Err(VaError::StaleToken));
        assert!(v.contains(c.start, c.bytes));
    }
    #[test]
    fn failures_do_not_reserve() {
        let mut v = VaSpace::<2>::new(0, 16384, 4096).unwrap();
        assert_eq!(v.allocate(u64::MAX, 4096), Err(VaError::Overflow));
        assert_eq!(v.reserve_at(1, 4096), Err(VaError::Alignment));
        let a = v.reserve_at(4096, 4096).unwrap();
        assert_eq!(v.reserve_at(0, 8192), Err(VaError::Overlap));
        let b = v.reserve_at(0, 4096).unwrap();
        assert_eq!(v.reserve_at(8192, 4096), Err(VaError::Exhausted));
        v.release(a).unwrap();
        v.release(b).unwrap();
        assert!(v.reserve_at(0, 16384).is_ok());
    }
    #[test]
    fn independent_page_sizes() {
        for page in [4096, 65536, 2097152] {
            let mut v = VaSpace::<1>::new(page, page * 8, page).unwrap();
            assert_eq!(v.allocate(1, page).unwrap().bytes, page);
        }
    }
}
