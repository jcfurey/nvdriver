//! Real heap-owned per-FIFO native channel/TSG namespace. IDs have a separate
//! opaque epoch from GPU identity, RM Device groups and GPU-instance numbers.
use crate::{gpu::GpuLease, pci::LinuxPci, timer};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    mem::{self, ManuallyDrop},
    ptr::{self, NonNull},
    sync::atomic::{AtomicU32, Ordering},
};
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    fifo::{
        deadline::{self, Queue},
        ids::{self, Registry, Reservation},
    },
    gpu::timer::interrupt,
};
unsafe extern "C" {
    fn nv_rs_clock_store_alloc(bytes: usize) -> *mut c_void;
    fn nv_rs_clock_store_free(p: *mut c_void) -> i32;
    fn nv_rs_clock_store_process_context() -> bool;
    fn nv_rs_pci_fifo_irq_lock(pci: *mut c_void) -> usize;
    fn nv_rs_pci_fifo_irq_unlock(pci: *mut c_void, flags: usize);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Gpu(i32),
    Context,
    Allocation,
    Busy,
    Closed,
    Ids(ids::Error),
    Deadline(deadline::Error),
    Published,
    Unpublished,
}
struct Stored {
    gpu: ManuallyDrop<GpuLease>,
    references: AtomicU32,
    ids: UnsafeCell<Registry>,
    deadlines: UnsafeCell<Queue>,
}
struct Lock<'a> {
    gpu: &'a GpuLease,
    flags: usize,
}
impl Drop for Lock<'_> {
    fn drop(&mut self) {
        unsafe { nv_rs_pci_fifo_irq_unlock(self.gpu.pci_token(), self.flags) }
    }
}
fn lock(stored: &Stored) -> Lock<'_> {
    let gpu = &stored.gpu;
    Lock {
        gpu,
        flags: unsafe { nv_rs_pci_fifo_irq_lock(gpu.pci_token()) },
    }
}
pub struct FifoNamespace {
    pointer: Option<NonNull<Stored>>,
}
pub struct CreationFailure {
    pub error: Error,
    pub owner: Option<FifoNamespace>,
    pub gpu: Option<GpuLease>,
}
/// Drop rolls back only an unpublished reservation. After mark_gpu_visible the
/// complete reference is retained until explicit quiescence release; forgotten
/// cleanup deliberately blocks namespace close/module unload rather than reuse.
pub struct ChannelIds {
    pointer: NonNull<Stored>,
    token: Option<Reservation>,
    published: bool,
}
struct DeadlineOwner<'a, T, D> {
    stored: &'a Stored,
    timer: &'a mut T,
    expire: D,
}

impl<T: deadline::Timer, D: FnMut(u16) -> Result<(), NvStatus>> deadline::Owner
    for DeadlineOwner<'_, T, D>
{
    type Timer = T;

    fn with_lock<R>(&mut self, operation: impl FnOnce(&mut Queue, &mut T) -> R) -> R {
        let _lock = lock(self.stored);
        operation(unsafe { &mut *self.stored.deadlines.get() }, self.timer)
    }

    fn expire(&mut self, group: u16) -> Result<(), NvStatus> {
        (self.expire)(group)
    }
}

impl FifoNamespace {
    /// # Safety
    /// This is the unique namespace attached to the actual selected GV100 PF
    /// FIFO owner (005970/971/972, runtime2/chip23). No second namespace for that
    /// FIFO may coexist. It must start before any internal/native channel is
    /// allocated; every such reservation uses this same owner. Never overlay
    /// an empty namespace on live hardware IDs from another allocator/driver.
    /// This lease-owning namespace belongs to the external
    /// initialized group/session graph. A parent storing it inside KernelGpu
    /// must explicitly close it before releasing its own driver base, avoiding
    /// a self-pinning cycle. groups is its actual selected group capacity, not the
    /// RM GPU-instance count, hardware ceiling, or guessed channel capacity.
    pub unsafe fn attach_gv100(gpu: GpuLease, groups: u16) -> Result<Self, CreationFailure> {
        unsafe {
            if !nv_rs_clock_store_process_context() {
                return Err(CreationFailure {
                    error: Error::Context,
                    owner: None,
                    gpu: Some(gpu),
                });
            }
            if gpu.identity() != Ok((0x14, 0)) {
                return Err(CreationFailure {
                    error: Error::Gpu(-19),
                    owner: None,
                    gpu: Some(gpu),
                });
            }
            if groups == 0 || groups > 4096 {
                return Err(CreationFailure {
                    error: Error::Ids(ids::Error::Argument),
                    owner: None,
                    gpu: Some(gpu),
                });
            }
            let pointer = match NonNull::new(
                nv_rs_clock_store_alloc(mem::size_of::<Stored>()).cast::<Stored>(),
            ) {
                Some(pointer) => pointer,
                None => {
                    return Err(CreationFailure {
                        error: Error::Allocation,
                        owner: None,
                        gpu: Some(gpu),
                    })
                }
            };
            let raw = pointer.as_ptr();
            // kvzalloc provides the two inert integer-only owners in place.
            ptr::addr_of_mut!((*raw).gpu).write(ManuallyDrop::new(gpu));
            ptr::addr_of_mut!((*raw).references).write(AtomicU32::new(1));
            let mut owner = Self {
                pointer: Some(pointer),
            };
            let initialized = (&mut *(*raw).ids.get())
                .initialize(groups)
                .map_err(Error::Ids)
                .and_then(|()| {
                    (&mut *(*raw).deadlines.get())
                        .initialize(groups)
                        .map_err(Error::Deadline)
                });
            if let Err(error) = initialized {
                let _ = owner.close();
                return Err(CreationFailure {
                    error,
                    owner: Some(owner),
                    gpu: None,
                });
            }
            Ok(owner)
        }
    }
    pub fn matches_gpu(&self, gpu: &GpuLease) -> bool {
        self.pointer
            .is_some_and(|p| unsafe { p.as_ref().gpu.same_owner(gpu) })
    }
    pub fn reserve_native_pair(&self) -> Result<ChannelIds, Error> {
        if !unsafe { nv_rs_clock_store_process_context() } {
            return Err(Error::Context);
        }
        let pointer = self.pointer.ok_or(Error::Closed)?;
        let stored = unsafe { pointer.as_ref() };
        stored.gpu.identity().map_err(Error::Gpu)?;
        let _operation = unsafe { stored.gpu.lock_register_io() }.map_err(Error::Gpu)?;
        let _lock = lock(stored);
        let refs = stored.references.load(Ordering::Relaxed);
        if refs == u32::MAX {
            return Err(Error::Busy);
        }
        let token = unsafe { &mut *stored.ids.get() }
            .reserve_pair()
            .map_err(Error::Ids)?;
        stored.references.fetch_add(1, Ordering::Relaxed);
        Ok(ChannelIds {
            pointer,
            token: Some(token),
            published: false,
        })
    }
    pub fn live_count(&self) -> Result<usize, Error> {
        let stored = unsafe { self.pointer.ok_or(Error::Closed)?.as_ref() };
        let _lock = lock(stored);
        Ok(unsafe { &*stored.ids.get() }.live_count())
    }
    /// # Safety
    /// Timer is the actual clock and programming provider for this FIFO. It
    /// may access pinned D0 registers and must be safe with local IRQs disabled.
    pub unsafe fn rearm_deadlines(
        &self,
        timer: &mut impl deadline::Timer,
        mode: deadline::Mode,
    ) -> Result<(), NvStatus> {
        unsafe {
            let stored = self.pointer.ok_or(NvStatus(0x40))?.as_ref();
            let _lock = lock(stored);
            deadline::rearm_locked(&*stored.deadlines.get(), timer, mode)
        }
    }

    /// # Safety
    /// Same admitted GV100 PF FIFO and thread context as the original callback.
    /// Retain the D0/BAR and namespace through service. Sample/program must
    /// be IRQ-safe under the FIFO lock and must not reacquire it. Expiry must
    /// pin the actual TSG during dispatch. The caller synchronizes all IRQs
    /// and callbacks with teardown and ID reuse.
    pub unsafe fn service_deadline_irq<T: deadline::Timer>(
        &self,
        pci: &LinuxPci,
        kind: interrupt::Kind,
        timer: &mut T,
        mode: deadline::Mode,
        expire: impl FnMut(u16) -> Result<(), NvStatus>,
    ) -> Result<Option<Result<(), NvStatus>>, NvStatus> {
        unsafe {
            let stored = self.pointer.ok_or(NvStatus(0x40))?.as_ref();
            if !stored.gpu.matches_pci(pci.token()) {
                return Err(NvStatus(0x40));
            }
            let mut owner = DeadlineOwner {
                stored,
                timer,
                expire,
            };
            timer::service_fifo_interrupt(pci, kind, &mut owner, mode)
        }
    }

    pub fn close(&mut self) -> Result<(), Error> {
        let Some(pointer) = self.pointer else {
            return Ok(());
        };
        if !unsafe { nv_rs_clock_store_process_context() } {
            return Err(Error::Context);
        }
        let stored = unsafe { pointer.as_ref() };
        {
            let _lock = lock(stored);
            if stored.references.load(Ordering::Acquire) != 1
                || unsafe { &*stored.ids.get() }.live_count() != 0
                || unsafe { &*stored.deadlines.get() }.head().is_some()
            {
                return Err(Error::Busy);
            }
        }
        // No external reservation remains, and &mut self excludes admission.
        // Preserve GPU pin if the actual CPU allocator cannot free in context.
        let gpu = unsafe { ManuallyDrop::take(&mut (*pointer.as_ptr()).gpu) };
        let error = unsafe { nv_rs_clock_store_free(pointer.as_ptr().cast()) };
        if error != 0 {
            unsafe {
                ptr::addr_of_mut!((*pointer.as_ptr()).gpu).write(ManuallyDrop::new(gpu));
            }
            return Err(Error::Context);
        }
        self.pointer = None;
        drop(gpu);
        Ok(())
    }
}
impl ChannelIds {
    /// Refresh the queued key for this reserved TSG. A caller that updates the
    /// hardware timer must rearm after the insertion interval is unlocked.
    pub fn schedule_deadline(&mut self, now: u64, interval: u32) -> Result<(), Error> {
        let group = self.group()?;
        if !self.published {
            return Err(Error::Unpublished);
        }
        let stored = unsafe { self.pointer.as_ref() };
        self.cancel_deadline()?;
        let _lock = lock(stored);
        unsafe { &mut *stored.deadlines.get() }
            .schedule(group, now, interval)
            .map_err(Error::Deadline)
    }

    pub fn cancel_deadline(&mut self) -> Result<bool, Error> {
        let group = self.group()?;
        let stored = unsafe { self.pointer.as_ref() };
        let _lock = lock(stored);
        unsafe { &mut *stored.deadlines.get() }
            .cancel(group)
            .map_err(Error::Deadline)
    }

    pub fn channel(&self) -> Result<u16, Error> {
        self.token
            .as_ref()
            .map(Reservation::channel)
            .ok_or(Error::Closed)
    }
    pub fn group(&self) -> Result<u16, Error> {
        self.token
            .as_ref()
            .map(Reservation::group)
            .ok_or(Error::Closed)
    }
    pub fn matches_gpu(&self, gpu: &GpuLease) -> bool {
        self.token.is_some() && unsafe { self.pointer.as_ref().gpu.same_owner(gpu) }
    }
    /// Call before the FIRST possibly-visible hardware store, including one
    /// which may return an error after reaching the device. This is monotonic.
    pub fn mark_gpu_visible(&mut self) -> Result<(), Error> {
        if self.token.is_none() {
            return Err(Error::Closed);
        }
        self.published = true;
        Ok(())
    }
    pub fn rollback_unpublished(&mut self) -> Result<(), Error> {
        if self.published {
            return Err(Error::Published);
        }
        self.release()
    }
    /// # Safety
    /// Every GPU/runlist/context/TLB reference and work handed off by the
    /// expiry callback has been drained. An inline expiry still executing
    /// prevents ID release even after its deadline is removed.
    pub unsafe fn release_after_gpu_quiescence(&mut self) -> Result<(), Error> {
        self.release()
    }
    fn release(&mut self) -> Result<(), Error> {
        if !unsafe { nv_rs_clock_store_process_context() } {
            return Err(Error::Context);
        }
        let Some(token) = self.token.as_ref() else {
            return Ok(());
        };
        let stored = unsafe { self.pointer.as_ref() };
        let _lock = lock(stored);
        let deadlines = unsafe { &mut *stored.deadlines.get() };
        if deadlines
            .expiry_in_flight(token.group())
            .map_err(Error::Deadline)?
        {
            return Err(Error::Busy);
        }
        deadlines.cancel(token.group()).map_err(Error::Deadline)?;
        let token = self.token.take().ok_or(Error::Closed)?;
        if let Err((error, token)) = unsafe { &mut *stored.ids.get() }.release_pair(token) {
            self.token = Some(token);
            return Err(Error::Ids(error));
        }
        let old = stored.references.fetch_sub(1, Ordering::Release);
        debug_assert!(old >= 2);
        Ok(())
    }
}
impl Drop for ChannelIds {
    fn drop(&mut self) {
        if !self.published {
            let _ = self.release();
        }
    }
}
// FifoNamespace intentionally has no automatic free: omitted/failed close must
// retain kvzalloc storage and its ManuallyDrop GPU/module lease for recovery.
