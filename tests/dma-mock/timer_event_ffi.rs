//! Actual Rust event/NanoTimer/GPU owners; only OS hrtimer primitives are modeled.
use super::*;
use crate::timer_event::{self, Diagnostics, Dispatch, Fields, Relative, Source};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{bringup::ExecutedStatus, timer::load};
use std::alloc::{alloc_zeroed, dealloc, Layout};
static PAYLOADS: AtomicU32 = AtomicU32::new(0);
static TIMERS: AtomicU32 = AtomicU32::new(0);
static STARTS: AtomicU32 = AtomicU32::new(0);
static LAST_NS: AtomicU64 = AtomicU64::new(0);
static FAIL: AtomicU32 = AtomicU32::new(0);
static FIRE_ON_START: AtomicBool = AtomicBool::new(false);
static LAST: AtomicPtr<MockTimer> = AtomicPtr::new(core::ptr::null_mut());
static CALLS: AtomicU32 = AtomicU32::new(0);
static DROPS: AtomicU32 = AtomicU32::new(0);
static DETACHES: AtomicU32 = AtomicU32::new(0);
static DETACH_FAIL: AtomicBool = AtomicBool::new(false);
static REMOVE_FAIL: AtomicBool = AtomicBool::new(false);
static IN_IRQ: AtomicBool = AtomicBool::new(false);
static IN_WORKER: AtomicBool = AtomicBool::new(false);
static LINKED: AtomicBool = AtomicBool::new(true);
static JIFFY: AtomicU32 = AtomicU32::new(0);
static ENTRIES: AtomicU32 = AtomicU32::new(0);
static EXITS: AtomicU32 = AtomicU32::new(0);
struct MockWork {
    callback: unsafe extern "C" fn(*mut c_void),
    payload: *mut c_void,
    pending: u32,
}
static LAST_WORK: AtomicPtr<MockWork> = AtomicPtr::new(core::ptr::null_mut());
struct MockTimer {
    callback: unsafe extern "C" fn(*mut c_void),
    payload: *mut c_void,
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_payload_alloc(bytes: usize) -> *mut c_void {
    unsafe {
        if FAIL.load(Ordering::Acquire) == 1 {
            return core::ptr::null_mut();
        }
        let raw = alloc_zeroed(Layout::from_size_align(bytes + 16, 16).unwrap());
        if raw.is_null() {
            return raw.cast();
        }
        raw.cast::<usize>().write(bytes);
        PAYLOADS.fetch_add(1, Ordering::AcqRel);
        raw.add(16).cast()
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_payload_free(raw: *mut c_void) {
    unsafe {
        assert!(fixture_module_pins() > 0);
        let base = raw.cast::<u8>().sub(16);
        let n = base.cast::<usize>().read();
        dealloc(base, Layout::from_size_align(n + 16, 16).unwrap());
        PAYLOADS.fetch_sub(1, Ordering::AcqRel);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_create(
    callback: unsafe extern "C" fn(*mut c_void),
    payload: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        if FAIL.load(Ordering::Acquire) == 2 {
            return -12;
        }
        let timer = Box::into_raw(Box::new(MockTimer { callback, payload }));
        out.write(timer.cast());
        LAST.store(timer, Ordering::Release);
        TIMERS.fetch_add(1, Ordering::AcqRel);
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_create_jiffy(
    callback: unsafe extern "C" fn(*mut c_void),
    payload: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        JIFFY.fetch_add(1, Ordering::AcqRel);
        nv_rs_nano_create(callback, payload, out)
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_event_work_create(
    callback: unsafe extern "C" fn(*mut c_void),
    payload: *mut c_void,
    out: *mut *mut c_void,
) -> i32 {
    unsafe {
        if FAIL.load(Ordering::Acquire) == 5 {
            return -12;
        }
        let work = Box::into_raw(Box::new(MockWork {
            callback,
            payload,
            pending: 0,
        }));
        out.write(work.cast());
        LAST_WORK.store(work, Ordering::Release);
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_event_work_enqueue(raw: *mut c_void) -> i32 {
    unsafe {
        assert!(IN_IRQ.load(Ordering::Acquire));
        if FAIL.load(Ordering::Acquire) == 6 {
            return -12;
        }
        (*raw.cast::<MockWork>()).pending += 1;
        0
    }
}
unsafe fn drain() {
    unsafe {
        assert!(!IN_IRQ.load(Ordering::Acquire));
        let work = LAST_WORK.load(Ordering::Acquire);
        assert!(!work.is_null());
        IN_WORKER.store(true, Ordering::Release);
        while (*work).pending != 0 {
            assert!(PAYLOADS.load(Ordering::Acquire) > 0);
            ((*work).callback)((*work).payload);
            (*work).pending -= 1;
        }
        IN_WORKER.store(false, Ordering::Release);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_event_work_close(raw: *mut c_void) -> i32 {
    unsafe {
        assert!(!IN_IRQ.load(Ordering::Acquire));
        if FAIL.load(Ordering::Acquire) == 7 {
            return -11;
        }
        drain();
        drop(Box::from_raw(raw.cast::<MockWork>()));
        LAST_WORK.store(core::ptr::null_mut(), Ordering::Release);
        0
    }
}
unsafe fn fire() {
    unsafe {
        let p = LAST.load(Ordering::Acquire);
        assert!(!p.is_null());
        IN_IRQ.store(true, Ordering::Release);
        ((*p).callback)((*p).payload);
        IN_IRQ.store(false, Ordering::Release);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_start(_timer: *mut c_void, ns: u64) -> i32 {
    unsafe {
        if FAIL.load(Ordering::Acquire) == 3 {
            return -5;
        }
        STARTS.fetch_add(1, Ordering::AcqRel);
        LAST_NS.store(ns, Ordering::Release);
        if FIRE_ON_START.load(Ordering::Acquire) {
            fire();
        }
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_cancel(_timer: *mut c_void, active: *mut u32) -> i32 {
    unsafe {
        active.write(0);
        0
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn nv_rs_nano_destroy(timer: *mut c_void) -> i32 {
    unsafe {
        if FAIL.load(Ordering::Acquire) == 4 {
            return -11;
        }
        drop(Box::from_raw(timer.cast::<MockTimer>()));
        LAST.store(core::ptr::null_mut(), Ordering::Release);
        TIMERS.fetch_sub(1, Ordering::AcqRel);
        0
    }
}
struct Consumer;
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        EXITS.fetch_add(1, Ordering::AcqRel);
    }
}
unsafe impl Dispatch for Consumer {
    type Guard<'a> = Guard;
    fn enter_work(&self) -> Result<timer_event::WorkEnter<Guard>, NvStatus> {
        assert!(IN_WORKER.load(Ordering::Acquire));
        assert!(!IN_IRQ.load(Ordering::Acquire));
        ENTRIES.fetch_add(1, Ordering::AcqRel);
        Ok(timer_event::WorkEnter::Acquired(Guard))
    }
    fn remove_from_active_list(
        &self,
        _guard: &mut Guard,
        _event: &Fields,
    ) -> Result<ExecutedStatus, NvStatus> {
        if REMOVE_FAIL.load(Ordering::Acquire) {
            return Err(NvStatus(0));
        }
        Ok(ExecutedStatus::completed(
            if LINKED.swap(false, Ordering::AcqRel) {
                NvStatus::OK
            } else {
                NvStatus(0x3f)
            },
        ))
    }
    fn invoke(&self, _guard: &mut Guard, event: &Fields) {
        assert!(IN_WORKER.load(Ordering::Acquire));
        event.set_flags(0xa4);
        event.set_period_ns(999);
        CALLS.fetch_add(1, Ordering::AcqRel);
    }
    fn detach(&self) -> Result<(), NvStatus> {
        DETACHES.fetch_add(1, Ordering::AcqRel);
        if DETACH_FAIL.load(Ordering::Acquire) {
            return Err(NvStatus(0x56));
        }
        LINKED.store(false, Ordering::Release);
        Ok(())
    }
    fn diagnostic(&self, _stage: timer_event::Stage, _status: NvStatus) {}
}
impl Drop for Consumer {
    fn drop(&mut self) {
        assert!(unsafe { fixture_module_pins() } > 0);
        DROPS.fetch_add(1, Ordering::AcqRel);
    }
}
#[derive(Default)]
struct Diag {
    calls: Vec<load::Diagnostic>,
}
impl Diagnostics for Diag {
    fn event_diagnostic(&mut self, e: load::Diagnostic) -> Result<(), NvStatus> {
        self.calls.push(e);
        Ok(())
    }
}
unsafe extern "C" {
    fn fixture_event_process(value: bool);
}
fn reset() {
    assert_eq!(PAYLOADS.load(Ordering::Acquire), 0);
    assert_eq!(TIMERS.load(Ordering::Acquire), 0);
    assert!(LAST_WORK.load(Ordering::Acquire).is_null());
    LINKED.store(true, Ordering::Release);
    JIFFY.store(0, Ordering::Release);
    ENTRIES.store(0, Ordering::Release);
    EXITS.store(0, Ordering::Release);
    for a in [&STARTS, &CALLS, &DROPS, &DETACHES] {
        a.store(0, Ordering::Release);
    }
    FAIL.store(0, Ordering::Release);
    FIRE_ON_START.store(false, Ordering::Release);
    DETACH_FAIL.store(false, Ordering::Release);
    REMOVE_FAIL.store(false, Ordering::Release);
    unsafe { fixture_event_process(true) }
}
unsafe fn finish(gpu: *mut kernel_gpu::KernelGpu, pci: *mut c_void) {
    unsafe {
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(fixture_module_pins(), 0);
        assert_eq!(PAYLOADS.load(Ordering::Acquire), 0);
        assert_eq!(TIMERS.load(Ordering::Acquire), 0);
    }
}
#[test]
fn actual_owner_relative_policy_callback_mutations_and_parent_identity() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    reset();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let source = Source::new(kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap())
            .map_err(|x| x.0)
            .unwrap();
        let other = Source::new(kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap())
            .map_err(|x| x.0)
            .unwrap();
        let mut event = source
            .create(0x10, 55, Consumer)
            .map_err(|x| x.error)
            .unwrap();
        let mut diag = Diag::default();
        {
            let mut b = Relative::<Consumer, _>::new(&source, &mut diag);
            assert_eq!(
                load::schedule_os_relative(&mut b, &event.reference(), 0)
                    .unwrap()
                    .status(),
                NvStatus::OK
            );
        }
        assert_eq!(LAST_NS.load(Ordering::Acquire), 1);
        assert_eq!(event.flags().unwrap(), 0x14);
        assert_eq!(event.fields().unwrap().period_ns(), 55);
        {
            let mut b = Relative::<Consumer, _>::new(&other, &mut diag);
            assert!(load::schedule_os_relative(&mut b, &event.reference(), 123).is_err());
        }
        assert_eq!(STARTS.load(Ordering::Acquire), 1);
        assert_eq!(event.flags().unwrap(), 0x14);
        FIRE_ON_START.store(true, Ordering::Release);
        {
            let mut b = Relative::<Consumer, _>::new(&source, &mut diag);
            assert_eq!(
                load::schedule_os_relative(&mut b, &event.reference(), 8)
                    .unwrap()
                    .status(),
                NvStatus::OK
            );
        }
        // IRQ only enqueues. The queued bit remains until the later worker
        // invokes the actual callback and then clears mask4.
        assert_eq!(event.flags().unwrap(), 0x14);
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        assert_eq!(ENTRIES.load(Ordering::Acquire), 0);
        assert_eq!(JIFFY.load(Ordering::Acquire), 1);
        drain();
        assert_eq!(event.flags().unwrap(), 0xa0);
        assert_eq!(event.service_status().unwrap(), Some(NvStatus::OK));
        assert_eq!(ENTRIES.load(Ordering::Acquire), 1);
        assert_eq!(EXITS.load(Ordering::Acquire), 1);
        assert_eq!(event.fields().unwrap().period_ns(), 999);
        assert_eq!(CALLS.load(Ordering::Acquire), 1);
        assert_eq!(event.callback_failure().unwrap(), None);
        event.close().unwrap();
        assert_eq!(DROPS.load(Ordering::Acquire), 1);
        {
            let mut b = Relative::<Consumer, _>::new(&source, &mut diag);
            assert_eq!(
                load::schedule_os_relative(&mut b, &event.reference(), 1)
                    .unwrap()
                    .status(),
                NvStatus(0x3f)
            );
        }
        assert_eq!(diag.calls, vec![load::Diagnostic::MissingOsHandle]);
        drop(other);
        drop(source);
        finish(gpu, pci);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
#[test]
fn every_os_registration_failure_returns_dispatch_and_gpu_and_failed_close_retains_graph() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    reset();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let source = Source::new(kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap())
            .map_err(|x| x.0)
            .unwrap();
        for stage in [1, 2] {
            FAIL.store(stage, Ordering::Release);
            let error = match source.create(0, 3, Consumer) {
                Err(e) => e,
                Ok(_) => panic!("OS failure lost"),
            };
            assert!(error.gpu.is_some());
            assert_eq!(fixture_module_pins(), 2);
            assert_eq!(PAYLOADS.load(Ordering::Acquire), 0);
            drop(error);
            assert_eq!(fixture_module_pins(), 1);
        }
        FAIL.store(0, Ordering::Release);
        let mut event = source
            .create(0x20, 55, Consumer)
            .map_err(|x| x.error)
            .unwrap();
        assert_eq!(fixture_module_pins(), 2);
        FAIL.store(3, Ordering::Release);
        let mut diag = Diag::default();
        {
            let mut b = Relative::<Consumer, _>::new(&source, &mut diag);
            assert!(load::schedule_os_relative(&mut b, &event.reference(), 0).is_err());
        }
        assert_eq!(event.flags().unwrap(), 0x20);
        assert_eq!(STARTS.load(Ordering::Acquire), 0);
        FAIL.store(0, Ordering::Release);
        fixture_event_process(false);
        assert_eq!(event.close(), Err(timer_event::Error::Context));
        fixture_event_process(true);
        assert_eq!(DETACHES.load(Ordering::Acquire), 0);
        DETACH_FAIL.store(true, Ordering::Release);
        assert_eq!(
            event.close(),
            Err(timer_event::Error::Service(NvStatus(0x56)))
        );
        assert_eq!(TIMERS.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 2);
        DETACH_FAIL.store(false, Ordering::Release);
        FAIL.store(7, Ordering::Release);
        assert_eq!(event.close(), Err(timer_event::Error::Os(-11)));
        assert!(!LAST_WORK.load(Ordering::Acquire).is_null());
        FAIL.store(4, Ordering::Release);
        assert_eq!(event.close(), Err(timer_event::Error::Os(-11)));
        assert_eq!(TIMERS.load(Ordering::Acquire), 1);
        assert_eq!(PAYLOADS.load(Ordering::Acquire), 1);
        assert_eq!(DROPS.load(Ordering::Acquire), 2);
        FAIL.store(0, Ordering::Release);
        event.close().unwrap();
        assert_eq!(DROPS.load(Ordering::Acquire), 3);
        drop(source);
        finish(gpu, pci);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
#[test]
fn unavailable_async_dequeue_even_status_zero_quarantines_without_callback_or_flag_clear() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    reset();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let source = Source::new(kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap())
            .map_err(|x| x.0)
            .unwrap();
        let mut event = source
            .create(0x84, 55, Consumer)
            .map_err(|x| x.error)
            .unwrap();
        let mut diag = Diag::default();
        REMOVE_FAIL.store(true, Ordering::Release);
        fire();
        assert_eq!(event.flags().unwrap(), 0x84);
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        drain();
        assert_eq!(event.callback_failure().unwrap(), Some(NvStatus(0)));
        assert_eq!(event.flags().unwrap(), 0x84);
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        {
            let mut b = Relative::<Consumer, _>::new(&source, &mut diag);
            assert!(load::schedule_os_relative(&mut b, &event.reference(), 99).is_err());
        }
        assert_eq!(STARTS.load(Ordering::Acquire), 0);
        event.close().unwrap();
        drop(source);
        finish(gpu, pci);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}

#[test]
fn pending_worker_cancel_and_work_registration_or_enqueue_failures_never_free_payload_early() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    reset();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let source = Source::new(kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap())
            .map_err(|v| v.0)
            .unwrap();
        FAIL.store(5, Ordering::Release);
        let mut error = match source.create(0x84, 55, Consumer) {
            Err(e) => e,
            Ok(_) => panic!("work registration failure lost"),
        };
        assert!(error.dispatch.is_none());
        assert!(error.gpu.is_none());
        let mut retained = error.retained.take().unwrap();
        assert_eq!(fixture_module_pins(), 2);
        assert_eq!(PAYLOADS.load(Ordering::Acquire), 1);
        FAIL.store(0, Ordering::Release);
        retained.close().unwrap();
        LINKED.store(true, Ordering::Release);
        let mut event = source
            .create(0x84, 55, Consumer)
            .map_err(|v| v.error)
            .unwrap();
        fire();
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        assert_eq!(event.flags().unwrap(), 0x84);
        event.dispatch().unwrap().detach().unwrap();
        drain();
        assert_eq!(event.service_status().unwrap(), Some(NvStatus(0x3f)));
        assert_eq!(event.flags().unwrap(), 0x84);
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        event.close().unwrap();
        LINKED.store(true, Ordering::Release);
        let mut event = source
            .create(0x84, 55, Consumer)
            .map_err(|v| v.error)
            .unwrap();
        FAIL.store(6, Ordering::Release);
        fire();
        assert_eq!(event.callback_failure().unwrap(), None);
        assert_eq!(event.queue_status().unwrap(), Some(NvStatus(0x51)));
        assert_eq!(event.flags().unwrap(), 0x84);
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        FAIL.store(0, Ordering::Release);
        event.close().unwrap();
        LINKED.store(true, Ordering::Release);
        let mut event = source
            .create(0x84, 55, Consumer)
            .map_err(|v| v.error)
            .unwrap();
        fire();
        assert_eq!((*LAST_WORK.load(Ordering::Acquire)).pending, 1);
        event.close().unwrap();
        assert!(LAST_WORK.load(Ordering::Acquire).is_null());
        assert_eq!(CALLS.load(Ordering::Acquire), 0);
        assert_eq!(
            ENTRIES.load(Ordering::Acquire),
            EXITS.load(Ordering::Acquire)
        );
        drop(source);
        finish(gpu, pci);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
