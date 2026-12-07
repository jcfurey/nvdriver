//! DMA ownership and mapping lifecycle. No OS addresses are dereferenced here.
//! Linux adapters must use the device's negotiated DMA API/IOMMU mapping, never
//! treat CPU virtual/physical addresses as interchangeable with DMA addresses.
use core::sync::atomic::{AtomicU64, Ordering};
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendError(pub i32);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backing {
    /// Backend-owned allocation token; must distinguish every live allocation.
    pub token: u64,
    /// Opaque CPU mapping identifier; zero is allowed for non-CPU-mapped backing.
    pub cpu_token: u64,
    pub bytes: u64,
    pub alignment: u64,
    pub coherent: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceMapping {
    pub token: u64,
    pub address: u64,
    pub bytes: u64,
}
/// Adapter methods bind to one Linux device. On error they must not invalidate
/// previously returned backing/mapping tokens or release resources. `map` errors
/// must leave no new mapping; `allocate` errors must leave no new allocation.
/// Streaming unmap must finish DMA-API synchronization before success. Coherent
/// mappings may unmap logically and keep the DMA-API allocation until release.
/// Callers keep all GPU mapping/in-flight pins until actual GPU completion.
pub trait Backend {
    fn allocate(&mut self, bytes: u64, alignment: u64) -> Result<Backing, BackendError>;
    fn map(&mut self, backing: &Backing) -> Result<DeviceMapping, BackendError>;
    fn sync_for_device(
        &mut self,
        backing: &Backing,
        mapping: &DeviceMapping,
        offset: u64,
        bytes: u64,
    ) -> Result<(), BackendError>;
    fn sync_for_cpu(
        &mut self,
        backing: &Backing,
        mapping: &DeviceMapping,
        offset: u64,
        bytes: u64,
    ) -> Result<(), BackendError>;
    fn unmap(&mut self, backing: &Backing, mapping: &DeviceMapping) -> Result<(), BackendError>;
    fn release(&mut self, backing: &Backing) -> Result<(), BackendError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraints {
    pub dma_bits: u8,
    pub max_segment_bytes: u64,
    /// Mask of low bits inside one segment boundary; e.g.0xffff means64KiB.
    /// Must be 2^n-1 or u64::MAX for no boundary restriction.
    pub segment_boundary_mask: u64,
}
impl Constraints {
    pub fn validate(self) -> Result<Self, Error> {
        if self.dma_bits == 0
            || self.dma_bits > 64
            || self.max_segment_bytes == 0
            || self.segment_boundary_mask != u64::MAX
                && !self
                    .segment_boundary_mask
                    .checked_add(1)
                    .is_some_and(u64::is_power_of_two)
        {
            return Err(Error::InvalidConstraints);
        }
        Ok(self)
    }
    fn mapping(self, m: DeviceMapping, bytes: u64, alignment: u64) -> Result<(), Error> {
        if m.bytes != bytes || m.token == 0 || m.address & (alignment - 1) != 0 {
            return Err(Error::InvalidMapping);
        }
        let end = m
            .address
            .checked_add(bytes - 1)
            .ok_or(Error::AddressWidth)?;
        if self.dma_bits < 64 && end >= 1u64 << self.dma_bits {
            return Err(Error::AddressWidth);
        }
        if bytes > self.max_segment_bytes
            || m.address & !self.segment_boundary_mask != end & !self.segment_boundary_mask
        {
            return Err(Error::SegmentBoundary);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidConstraints,
    InvalidRequest,
    Capacity,
    Stale,
    Busy,
    Overflow,
    InvalidMapping,
    AddressWidth,
    SegmentBoundary,
    NotMapped,
    Backend(BackendError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    owner: u64,
    slot: usize,
    generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationFailure {
    pub error: Error,
    /// Present only if cleanup failed; caller must retain and free this handle.
    pub retained: Option<Handle>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinKind {
    GpuMapping,
    InFlight,
}
#[must_use = "release the pin only after mappings or GPU work no longer reference backing"]
#[derive(Debug)]
pub struct Pin {
    handle: Handle,
    kind: PinKind,
}
#[derive(Debug)]
pub struct PinFailure {
    pub error: Error,
    pub pin: Pin,
}
#[derive(Clone, Copy)]
struct Slot {
    generation: u64,
    backing: Option<Backing>,
    mapping: Option<DeviceMapping>,
    valid: bool,
    mapping_pins: u32,
    inflight_pins: u32,
}
impl Slot {
    const EMPTY: Self = Self {
        generation: 0,
        backing: None,
        mapping: None,
        valid: false,
        mapping_pins: 0,
        inflight_pins: 0,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub backing: Backing,
    pub mapping: Option<DeviceMapping>,
    pub usable: bool,
    pub mapping_pins: u32,
    pub inflight_pins: u32,
}
/// Owns its backend to prevent accidentally freeing through a different device's
/// adapter. Serialize the manager externally; no embedded lock or OS access.
pub struct Manager<B: Backend, const N: usize> {
    owner: u64,
    constraints: Constraints,
    backend: B,
    slots: [Slot; N],
}
impl<B: Backend, const N: usize> Manager<B, N> {
    /// Convenience constructor for backends with ordinary Drop semantics.
    /// Explicit OS owners such as LinuxDma must use new_retaining so errors
    /// cannot discard a context that requires explicit teardown.
    pub fn new(backend: B, constraints: Constraints) -> Result<Self, Error> {
        Self::new_retaining(backend, constraints).map_err(|(error, _)| error)
    }
    /// OS-resource-owning backends need explicit teardown on initialization
    /// failure. Return the unchanged backend rather than drop its context.
    #[inline(always)]
    pub fn new_retaining(backend: B, constraints: Constraints) -> Result<Self, (Error, B)> {
        let constraints = match constraints.validate() {
            Ok(constraints) => constraints,
            Err(error) => return Err((error, backend)),
        };
        let owner = match NEXT_OWNER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        {
            Ok(owner) => owner,
            Err(source) => {
                crate::note::dropped("src/nvidia/src/dma.rs:188", source);
                return Err((Error::Capacity, backend));
            }
        };
        Ok(Self {
            owner,
            constraints,
            backend,
            // Construct each field directly in its destination, rather than
            // copying a complete N-slot constant/temporary through a Result.
            slots: core::array::from_fn(|_| core::hint::black_box(Slot::EMPTY)),
        })
    }

    fn index(&self, h: Handle) -> Result<usize, Error> {
        if h.owner != self.owner {
            return Err(Error::Stale);
        }
        self.slots
            .get(h.slot)
            .filter(|s| s.generation == h.generation && s.backing.is_some())
            .map(|_| h.slot)
            .ok_or(Error::Stale)
    }
    pub fn info(&self, h: Handle) -> Result<Info, Error> {
        let s = self.slots[self.index(h)?];
        Ok(Info {
            backing: s.backing.ok_or(Error::Stale)?,
            mapping: s.mapping,
            usable: s.valid,
            mapping_pins: s.mapping_pins,
            inflight_pins: s.inflight_pins,
        })
    }
    pub fn allocate(&mut self, bytes: u64, alignment: u64) -> Result<Handle, AllocationFailure> {
        let fail = |e| AllocationFailure {
            error: e,
            retained: None,
        };
        if bytes == 0
            || !alignment.is_power_of_two()
            || alignment < 4096
            || bytes > self.constraints.max_segment_bytes
        {
            return Err(fail(Error::InvalidRequest));
        }
        let i = self
            .slots
            .iter()
            .position(|s| s.backing.is_none() && s.generation < u64::MAX)
            .ok_or_else(|| fail(Error::Capacity))?;
        let b = self
            .backend
            .allocate(bytes, alignment)
            .map_err(|e| fail(Error::Backend(e)))?;
        self.slots[i].generation += 1;
        self.slots[i].backing = Some(b);
        let h = Handle {
            owner: self.owner,
            slot: i,
            generation: self.slots[i].generation,
        };
        let operation = if b.token == 0
            || b.bytes != bytes
            || b.alignment < alignment
            || !b.alignment.is_power_of_two()
        {
            Err(Error::InvalidMapping)
        } else {
            match self.backend.map(&b) {
                Ok(m) => {
                    self.slots[i].mapping = Some(m);
                    self.constraints.mapping(m, bytes, alignment)
                }
                Err(e) => Err(Error::Backend(e)),
            }
        };
        match operation {
            Ok(()) => {
                self.slots[i].valid = true;
                Ok(h)
            }
            Err(e) => {
                // An invalid backend result still owns resources, so clean them up
                // through returned tokens. Failure retains a retriable handle.
                let retained = if self.free(h).is_err() { Some(h) } else { None };
                Err(AllocationFailure { error: e, retained })
            }
        }
    }
    pub fn pin(&mut self, h: Handle, kind: PinKind) -> Result<Pin, Error> {
        let i = self.index(h)?;
        let s = &mut self.slots[i];
        if !s.valid {
            return Err(Error::NotMapped);
        }
        let count = match kind {
            PinKind::GpuMapping => &mut s.mapping_pins,
            PinKind::InFlight => &mut s.inflight_pins,
        };
        *count = count.checked_add(1).ok_or(Error::Overflow)?;
        Ok(Pin { handle: h, kind })
    }
    pub fn unpin(&mut self, pin: Pin) -> Result<(), PinFailure> {
        let i = match self.index(pin.handle) {
            Ok(i) => i,
            Err(error) => return Err(PinFailure { error, pin }),
        };
        let s = &mut self.slots[i];
        let count = match pin.kind {
            PinKind::GpuMapping => &mut s.mapping_pins,
            PinKind::InFlight => &mut s.inflight_pins,
        };
        if *count == 0 {
            return Err(PinFailure {
                error: Error::Stale,
                pin,
            });
        }
        *count -= 1;
        Ok(())
    }
    /// GPU mappings must already be unpublished, their TLB invalidates complete,
    /// and work drained before pins are released. An unmap failure preserves both
    /// resources. A release failure retains backing but no DMA mapping.
    pub fn free(&mut self, h: Handle) -> Result<(), Error> {
        let i = self.index(h)?;
        let s = self.slots[i];
        if s.mapping_pins != 0 || s.inflight_pins != 0 {
            return Err(Error::Busy);
        }
        let b = s.backing.ok_or(Error::Stale)?;
        if let Some(m) = s.mapping {
            self.backend.unmap(&b, &m).map_err(Error::Backend)?;
            self.slots[i].mapping = None;
            self.slots[i].valid = false;
        }
        self.backend.release(&b).map_err(Error::Backend)?;
        self.slots[i].backing = None;
        self.slots[i].valid = false;
        Ok(())
    }
    fn slice(&self, h: Handle, offset: u64, bytes: u64) -> Result<(Backing, DeviceMapping), Error> {
        let s = self.slots[self.index(h)?];
        if !s.valid {
            return Err(Error::NotMapped);
        }
        let b = s.backing.ok_or(Error::Stale)?;
        if bytes == 0 || offset.checked_add(bytes).ok_or(Error::Overflow)? > b.bytes {
            return Err(Error::InvalidRequest);
        }
        Ok((b, s.mapping.ok_or(Error::NotMapped)?))
    }
    pub fn sync_for_device(&mut self, h: Handle, offset: u64, bytes: u64) -> Result<(), Error> {
        let (b, m) = self.slice(h, offset, bytes)?;
        self.backend
            .sync_for_device(&b, &m, offset, bytes)
            .map_err(Error::Backend)
    }
    pub fn sync_for_cpu(&mut self, h: Handle, offset: u64, bytes: u64) -> Result<(), Error> {
        let (b, m) = self.slice(h, offset, bytes)?;
        self.backend
            .sync_for_cpu(&b, &m, offset, bytes)
            .map_err(Error::Backend)
    }
}

#[must_use = "a failed shutdown retains its manager and backing for retry"]
pub struct ShutdownFailure<M> {
    pub error: Error,
    pub manager: M,
}
impl<B: Backend, const N: usize> Manager<B, N> {
    /// Explicit teardown returns the backend only after every allocation is gone.
    /// On failure the manager itself is returned with ownership intact for retry.
    /// Dropping a manager without shutdown may leak backing; it never unmaps live
    /// GPU references implicitly or relies on fallible cleanup inside Drop.
    pub fn shutdown(mut self) -> Result<B, ShutdownFailure<Self>> {
        for i in 0..N {
            if self.slots[i].backing.is_some() {
                let h = Handle {
                    owner: self.owner,
                    slot: i,
                    generation: self.slots[i].generation,
                };
                if let Err(error) = self.free(h) {
                    return Err(ShutdownFailure {
                        error,
                        manager: self,
                    });
                }
            }
        }
        Ok(self.backend)
    }
    /// Drain all owned backing while preserving the manager for retry on error.
    pub fn release_all(&mut self) -> Result<(), Error> {
        for i in 0..N {
            if self.slots[i].backing.is_some() {
                let h = Handle {
                    owner: self.owner,
                    slot: i,
                    generation: self.slots[i].generation,
                };
                self.free(h)?;
            }
        }
        Ok(())
    }
    /// Backend reconfiguration/close is possible only with no owned allocations.
    pub fn backend_mut_if_empty(&mut self) -> Result<&mut B, Error> {
        if self.slots.iter().any(|s| s.backing.is_some()) {
            return Err(Error::Busy);
        }
        Ok(&mut self.backend)
    }
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

/// Proof token constructed only while Manager has no published mapping/work
/// pins. It is deliberately not Clone/Copy and cannot be created by callers.
/// A backend may use its backing identity for this CPU operation only.
pub struct CpuAccess<'a> {
    backing: &'a Backing,
}
impl CpuAccess<'_> {
    pub fn backing(&self) -> &Backing {
        self.backing
    }
}
/// Backend CPU copies require a manager-issued ownership permit. The actual
/// adapter must preserve the same bounds and token validation as its DMA API.
pub trait CpuAccessBackend: Backend {
    fn read_cpu(
        &mut self,
        access: CpuAccess<'_>,
        offset: u64,
        destination: &mut [u8],
    ) -> Result<(), BackendError>;
    fn write_cpu(
        &mut self,
        access: CpuAccess<'_>,
        offset: u64,
        source: &[u8],
    ) -> Result<(), BackendError>;
}
/// Coherent system-memory instance flush: a full CPU memory fence, separate
/// from DMA release ordering and from every GPU cache/TLB invalidation.
pub trait SystemMemoryBackend: CpuAccessBackend {
    fn flush_system_memory(&mut self, access: CpuAccess<'_>) -> Result<(), BackendError>;
}
impl<B: SystemMemoryBackend, const N: usize> Manager<B, N> {
    pub fn flush_system_memory(&mut self, h: Handle) -> Result<(), Error> {
        let b = self.cpu_backing(h, 0, 0)?;
        if !b.coherent {
            return Err(Error::InvalidMapping);
        }
        self.backend
            .flush_system_memory(CpuAccess { backing: &b })
            .map_err(Error::Backend)
    }
}
impl<B: CpuAccessBackend, const N: usize> Manager<B, N> {
    fn cpu_backing(&self, h: Handle, offset: u64, bytes: usize) -> Result<Backing, Error> {
        let s = self.slots[self.index(h)?];
        if !s.valid {
            return Err(Error::NotMapped);
        }
        if s.mapping_pins != 0 || s.inflight_pins != 0 {
            return Err(Error::Busy);
        }
        let b = s.backing.ok_or(Error::Stale)?;
        if offset.checked_add(bytes as u64).ok_or(Error::Overflow)? > b.bytes {
            return Err(Error::InvalidRequest);
        }
        Ok(b)
    }
    /// For initialization/readback only while no GPU mapping/work pins exist.
    /// This does not authorize racing a live GPU page-table update protocol.
    pub fn read_cpu(
        &mut self,
        h: Handle,
        offset: u64,
        destination: &mut [u8],
    ) -> Result<(), Error> {
        let b = self.cpu_backing(h, offset, destination.len())?;
        self.backend
            .read_cpu(CpuAccess { backing: &b }, offset, destination)
            .map_err(Error::Backend)
    }
    pub fn write_cpu(&mut self, h: Handle, offset: u64, source: &[u8]) -> Result<(), Error> {
        let b = self.cpu_backing(h, offset, source.len())?;
        self.backend
            .write_cpu(CpuAccess { backing: &b }, offset, source)
            .map_err(Error::Backend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default, Debug)]
    struct TestBackend {
        next: u64,
        unmap_fail: bool,
        release_fail: bool,
        map_fail: bool,
        bad_address: Option<u64>,
        allocs: usize,
        maps: usize,
        unmaps: usize,
        frees: usize,
        syncs: usize,
    }
    impl Backend for TestBackend {
        fn allocate(&mut self, bytes: u64, alignment: u64) -> Result<Backing, BackendError> {
            self.next += 1;
            self.allocs += 1;
            Ok(Backing {
                token: self.next,
                cpu_token: self.next + 100,
                bytes,
                alignment,
                coherent: false,
            })
        }
        fn map(&mut self, b: &Backing) -> Result<DeviceMapping, BackendError> {
            if self.map_fail {
                return Err(BackendError(-5));
            }
            self.maps += 1;
            Ok(DeviceMapping {
                token: b.token + 200,
                address: self.bad_address.unwrap_or(0x10000 * b.token),
                bytes: b.bytes,
            })
        }
        fn sync_for_device(
            &mut self,
            _: &Backing,
            _: &DeviceMapping,
            _: u64,
            _: u64,
        ) -> Result<(), BackendError> {
            self.syncs += 1;
            Ok(())
        }
        fn sync_for_cpu(
            &mut self,
            _: &Backing,
            _: &DeviceMapping,
            _: u64,
            _: u64,
        ) -> Result<(), BackendError> {
            self.syncs += 1;
            Ok(())
        }
        fn unmap(&mut self, _: &Backing, _: &DeviceMapping) -> Result<(), BackendError> {
            self.unmaps += 1;
            if self.unmap_fail {
                Err(BackendError(-16))
            } else {
                Ok(())
            }
        }
        fn release(&mut self, _: &Backing) -> Result<(), BackendError> {
            self.frees += 1;
            if self.release_fail {
                Err(BackendError(-5))
            } else {
                Ok(())
            }
        }
    }
    fn constraints() -> Constraints {
        Constraints {
            dma_bits: 40,
            max_segment_bytes: 65536,
            segment_boundary_mask: 65535,
        }
    }
    fn manager() -> Manager<TestBackend, 2> {
        Manager::new(TestBackend::default(), constraints()).unwrap()
    }
    #[test]
    fn mapping_and_inflight_pins_block_free() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        let mapping = m.pin(h, PinKind::GpuMapping).unwrap();
        let work = m.pin(h, PinKind::InFlight).unwrap();
        assert_eq!(m.free(h), Err(Error::Busy));
        m.unpin(mapping).unwrap();
        assert_eq!(m.free(h), Err(Error::Busy));
        m.unpin(work).unwrap();
        m.free(h).unwrap();
        assert_eq!(m.info(h), Err(Error::Stale));
        assert_eq!((m.backend().unmaps, m.backend().frees), (1, 1));
    }
    #[test]
    fn foreign_handles_and_pins_do_not_cross_device() {
        let (mut a, mut b) = (manager(), manager());
        let ah = a.allocate(4096, 4096).unwrap();
        let bh = b.allocate(4096, 4096).unwrap();
        assert_eq!(b.free(ah), Err(Error::Stale));
        let pin = a.pin(ah, PinKind::InFlight).unwrap();
        let failure = b.unpin(pin).unwrap_err();
        assert_eq!(failure.error, Error::Stale);
        a.unpin(failure.pin).unwrap();
        assert_eq!(b.info(bh).unwrap().inflight_pins, 0);
    }
    #[test]
    fn unmap_failure_retains_mapping_and_backing() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        m.backend.unmap_fail = true;
        assert_eq!(m.free(h), Err(Error::Backend(BackendError(-16))));
        assert!(m.info(h).unwrap().mapping.is_some());
        assert_eq!(m.backend().frees, 0);
        m.backend.unmap_fail = false;
        m.free(h).unwrap();
    }
    #[test]
    fn release_failure_retains_unmapped_backing_and_never_reunmaps() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        m.backend.release_fail = true;
        assert!(m.free(h).is_err());
        assert!(m.info(h).unwrap().mapping.is_none());
        assert_eq!(m.pin(h, PinKind::InFlight).unwrap_err(), Error::NotMapped);
        m.backend.release_fail = false;
        m.free(h).unwrap();
        assert_eq!(m.backend().unmaps, 1);
    }
    #[test]
    fn invalid_dma_mapping_is_cleaned_or_retained_explicitly() {
        for address in [1, 1 << 40, 0x1f000] {
            let mut m = manager();
            m.backend.bad_address = Some(address);
            m.backend.unmap_fail = true;
            let failure = m.allocate(8192, 4096).unwrap_err();
            assert!(matches!(
                failure.error,
                Error::InvalidMapping | Error::AddressWidth | Error::SegmentBoundary
            ));
            let h = failure.retained.unwrap();
            assert!(!m.info(h).unwrap().usable);
            assert_eq!(m.backend().frees, 0);
            m.backend.unmap_fail = false;
            m.free(h).unwrap();
        }
    }
    #[test]
    fn mapping_failure_and_cleanup_failure_keep_allocation_token() {
        let mut m = manager();
        m.backend.map_fail = true;
        m.backend.release_fail = true;
        let e = m.allocate(4096, 4096).unwrap_err();
        assert_eq!(e.error, Error::Backend(BackendError(-5)));
        let h = e.retained.unwrap();
        assert!(m.info(h).unwrap().mapping.is_none());
        m.backend.release_fail = false;
        m.free(h).unwrap();
        assert_eq!(m.backend().unmaps, 0);
    }
    #[test]
    fn synchronization_checks_subranges_and_calls_even_for_adapter_policy() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        m.sync_for_device(h, 0, 4096).unwrap();
        m.sync_for_cpu(h, 4095, 1).unwrap();
        assert_eq!(m.sync_for_cpu(h, 4095, 2), Err(Error::InvalidRequest));
        assert_eq!(m.sync_for_device(h, u64::MAX, 2), Err(Error::Overflow));
        assert_eq!(m.backend().syncs, 2);
    }
    #[test]
    fn generation_and_pin_overflow_fail_without_mutation() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        m.slots[h.slot].inflight_pins = u32::MAX;
        assert_eq!(m.pin(h, PinKind::InFlight).unwrap_err(), Error::Overflow);
        m.slots[h.slot].inflight_pins = 0;
        m.free(h).unwrap();
        let new = m.allocate(4096, 4096).unwrap();
        assert_eq!(m.free(h), Err(Error::Stale));
        assert_ne!(h, new);
    }
    #[test]
    fn shutdown_failure_returns_live_manager() {
        let mut m = manager();
        let h = m.allocate(4096, 4096).unwrap();
        let pin = m.pin(h, PinKind::GpuMapping).unwrap();
        let failure = match m.shutdown() {
            Ok(_) => panic!("shutdown must fail"),
            Err(f) => f,
        };
        assert_eq!(failure.error, Error::Busy);
        let mut m = failure.manager;
        m.unpin(pin).unwrap();
        let backend = match m.shutdown() {
            Ok(b) => b,
            Err(_) => panic!("shutdown should drain"),
        };
        assert_eq!(backend.frees, 1);
    }
    #[test]
    fn invalid_constraints_and_requests_allocate_nothing() {
        assert!(matches!(
            Manager::<_, 2>::new(
                TestBackend::default(),
                Constraints {
                    dma_bits: 0,
                    ..constraints()
                }
            ),
            Err(Error::InvalidConstraints)
        ));
        assert!(matches!(
            Manager::<_, 2>::new(
                TestBackend::default(),
                Constraints {
                    segment_boundary_mask: 17,
                    ..constraints()
                }
            ),
            Err(Error::InvalidConstraints)
        ));
        let mut m = manager();
        for (bytes, alignment) in [(0, 4096), (4096, 3), (65537, 4096)] {
            assert_eq!(
                m.allocate(bytes, alignment).unwrap_err().error,
                Error::InvalidRequest
            );
        }
        assert_eq!(m.backend().allocs, 0);
    }
}
