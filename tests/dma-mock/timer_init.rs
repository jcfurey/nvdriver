#![allow(dead_code)]
#[path = "../../src/nvidia/kernel/clock.rs"]
mod clock;
#[path = "../../src/nvidia/kernel/dma.rs"]
mod dma;
#[path = "../../src/nvidia/kernel/gpu.rs"]
mod gpu;
#[path = "../../src/nvidia/kernel/timer.rs"]
mod timer;
use core::{
    ffi::c_void,
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering},
};
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{
    timer::init::{self, Diagnostic, InitState, Selection},
    RuntimeVariant,
};
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_module_pins() -> u32;
    fn fixture_timer_reset(fail: u32, control: u32);
    fn fixture_timer_accesses() -> u32;
    fn fixture_timer_offset(index: u32) -> u32;
    fn fixture_timer_value(index: u32) -> u32;
}
static LOCKED: AtomicU32 = AtomicU32::new(0);
static DESTROYED: AtomicU32 = AtomicU32::new(0);
static DIAGNOSTICS_DROPPED: AtomicU32 = AtomicU32::new(0);
struct Owner {
    gpu: *mut MaybeUninit<gpu::KernelGpu>,
    pci: *mut c_void,
}
unsafe extern "C" fn destroy(raw: *mut c_void) {
    unsafe {
        let owner = Box::from_raw(raw.cast::<Owner>());
        assert_eq!(LOCKED.load(Ordering::SeqCst), 0);
        assert_eq!(fixture_pci_close(owner.pci), 0);
        drop(Box::from_raw(owner.gpu));
        DESTROYED.fetch_add(1, Ordering::SeqCst);
    }
}
unsafe extern "C" fn retry(_: *mut c_void) {
    unsafe { panic!("unexpected retry") }
}
unsafe extern "C" fn lock(_: *mut c_void) -> i32 {
    unsafe {
        assert_eq!(LOCKED.swap(1, Ordering::SeqCst), 0);
        0
    }
}
unsafe extern "C" fn unlock(_: *mut c_void) {
    unsafe {
        assert_eq!(LOCKED.swap(0, Ordering::SeqCst), 1);
    }
}
unsafe fn prepare() -> (*mut gpu::KernelGpu, gpu::GpuLease) {
    unsafe {
        let pci = fixture_pci_create();
        let storage = Box::into_raw(Box::new(MaybeUninit::<gpu::KernelGpu>::uninit()));
        let owner = Box::into_raw(Box::new(Owner { gpu: storage, pci }));
        let info = gpu::ProbeInfo {
            vendor: 0x10de,
            device: 0x1db5,
            subvendor: 0x10de,
            subdevice: 0,
            boot0: 0x140000a1,
            boot1: 0,
            boot42: 0x14000000,
        };
        assert_eq!(
            gpu::nv_rs_gpu_prepare_owned(
                pci,
                &info,
                storage.cast(),
                owner.cast(),
                Some(destroy),
                Some(retry),
                Some(lock),
                Some(unlock)
            ),
            0
        );
        (
            storage.cast(),
            gpu::GpuLease::acquire_pinned(storage.cast()).unwrap(),
        )
    }
}
struct Diagnostics {
    acquired: bool,
}
impl timer::Diagnostics for Diagnostics {
    fn timer_control_diagnostic(&mut self, _: Diagnostic) -> Result<(), NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
}
impl Drop for Diagnostics {
    fn drop(&mut self) {
        if self.acquired {
            assert_eq!(LOCKED.load(Ordering::SeqCst), 1);
            assert!(unsafe { fixture_module_pins() } > 0);
            DIAGNOSTICS_DROPPED.fetch_add(1, Ordering::SeqCst);
        }
    }
}
fn selection() -> Selection {
    Selection {
        gpu_90b: true,
        timer_24e: false,
        gpu_998: false,
        gpu_69e4: 0,
        gpu_e01: false,
    }
}
#[test]
fn actual_gpu_owner_lock_time_programming_partial_failure_and_removed_gate() {
    unsafe {
        for failure in [0, 2] {
            let (raw, lease) = prepare();
            assert!(matches!(
                timer::InitBackend::acquire(
                    &lease,
                    RuntimeVariant::Vf,
                    Diagnostics { acquired: false }
                ),
                Err(-95)
            ));
            assert_eq!(fixture_module_pins(), 1);
            fixture_timer_reset(failure, 16);
            let mut io = timer::InitBackend::acquire(
                &lease,
                RuntimeVariant::PfMonolithic,
                Diagnostics { acquired: true },
            )
            .unwrap();
            assert_eq!(fixture_module_pins(), 2);
            drop(lease);
            assert_eq!(fixture_module_pins(), 1);
            let mut state = InitState::from_owner(0);
            let result =
                init::initialize_locked(&mut io, &mut state, &selection()).map(|v| v.status());
            assert_eq!(
                result,
                if failure == 0 {
                    Ok(NvStatus::OK)
                } else {
                    Err(NvStatus(0xffff))
                }
            );
            let ns = 7_000_008_000u64;
            assert_eq!(
                (fixture_timer_offset(0), fixture_timer_value(0)),
                (0x9410, (ns >> 32) as u32)
            );
            assert_eq!(
                (fixture_timer_offset(1), fixture_timer_value(1)),
                (0x9400, ns as u32)
            );
            assert_eq!(state.busy(), if failure == 0 { 0 } else { 1 });
            if failure == 0 {
                use nv_rs_core::gpu::timer::interrupt::{Kind, State};
                fixture_timer_reset(0, 3);
                assert!(io.callback_interrupt_pending(Kind::Alarm).unwrap());
                assert!(io.callback_interrupt_pending(Kind::Countdown).unwrap());
                fixture_timer_reset(0, 0x80);
                let mut interrupts = State::from_owner(0xa5);
                assert_eq!(
                    io.enable_callback_interrupt(&mut interrupts, Kind::Alarm)
                        .unwrap()
                        .status(),
                    NvStatus::OK
                );
                assert_eq!(interrupts.alarm_enabled_byte(), 1);
                io.enable_callback_interrupt(&mut interrupts, Kind::Countdown)
                    .unwrap();
                assert_eq!(fixture_timer_value(0), 0x81);
                assert_eq!(fixture_timer_value(1), 0x83);
                assert_eq!(fixture_timer_offset(0), 0x9140);
                assert_eq!(fixture_timer_offset(1), 0x9140);
                fixture_timer_reset(1, 0x80);
                let mut failed = State::from_owner(0xa5);
                assert!(io
                    .enable_callback_interrupt(&mut failed, Kind::Alarm)
                    .is_err());
                assert_eq!(failed.alarm_enabled_byte(), 0xa5);
            }
            gpu::nv_rs_gpu_mark_removed(raw);
            gpu::nv_rs_gpu_release_driver(raw);
            let calls = fixture_timer_accesses();
            assert!(init::initialize_locked(&mut io, &mut state, &selection()).is_err());
            assert_eq!(fixture_timer_accesses(), calls);
            assert!(io
                .callback_interrupt_pending(nv_rs_core::gpu::timer::interrupt::Kind::Alarm)
                .is_err());
            assert_eq!(fixture_timer_accesses(), calls);
            assert_eq!(state.unavailable(), Some(NvStatus(0xffff)));
            assert!(!(*raw).hardware_ready());
            drop(io);
            assert_eq!(fixture_module_pins(), 0);
            assert_eq!(LOCKED.load(Ordering::SeqCst), 0);
        }
        assert_eq!(DESTROYED.load(Ordering::SeqCst), 2);
        assert_eq!(DIAGNOSTICS_DROPPED.load(Ordering::SeqCst), 2);
    }
}
