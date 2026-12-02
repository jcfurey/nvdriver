// Actual production GpuLease + SystemMemory FFI + actual C DMA adapter.
// KernelGpu currently reports unready; no positive GPU allocation is invented.
#[path = "../../src/nvidia/kernel/dma.rs"]
#[allow(dead_code)]
mod dma;
#[path = "../../src/nvidia/kernel/system_memory_ffi.rs"]
mod ffi;
#[path = "../../src/nvidia/kernel/gpu.rs"]
#[allow(dead_code)]
mod gpu;
#[path = "../../src/nvidia/kernel/system_memory.rs"]
mod system_memory;
use core::{
    ffi::c_void,
    mem::MaybeUninit,
    sync::atomic::{AtomicU32, Ordering},
};
use std::sync::Mutex;
static LOCK: Mutex<()> = Mutex::new(());
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_alloc_calls() -> u32;
    fn fixture_live_dma() -> u32;
    fn fixture_remove_pci(pci: *mut c_void);
    fn fixture_sysmem_exports(pci: *mut c_void, gpu: *mut c_void, ready: u32) -> u32;
}
struct Cleanup {
    gpu: *mut MaybeUninit<gpu::KernelGpu>,
    pci: *mut c_void,
    destroyed: *const AtomicU32,
}
unsafe extern "C" fn destroy(owner: *mut c_void) {
    unsafe {
        let owner = Box::from_raw(owner.cast::<Cleanup>());
        assert_eq!(fixture_pci_close(owner.pci), 0);
        (*owner.destroyed).fetch_add(1, Ordering::AcqRel);
        drop(Box::from_raw(owner.gpu));
    }
}
unsafe extern "C" fn retry(_: *mut c_void) {
    panic!("unexpected root-DMA cleanup failure");
}
unsafe fn prepare(destroyed: &AtomicU32) -> (*mut c_void, *mut gpu::KernelGpu) {
    unsafe {
        let pci = fixture_pci_create();
        let storage = Box::into_raw(Box::new(MaybeUninit::<gpu::KernelGpu>::uninit()));
        let cleanup = Box::into_raw(Box::new(Cleanup {
            gpu: storage,
            pci,
            destroyed,
        }));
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
                cleanup.cast(),
                Some(destroy),
                Some(retry),
                None,
                None
            ),
            0
        );
        (pci, storage.cast())
    }
}
#[repr(C)]
struct Config {
    root: u32,
    parent: u32,
    object: u32,
    bits: u32,
    segment: u64,
    boundary: u64,
    os_page: u64,
    gpu_page: u64,
    privilege: u32,
    cache: u32,
    flags: u32,
    reserved: u32,
}
fn config() -> Config {
    Config {
        root: 1,
        parent: 2,
        object: 3,
        bits: 32,
        segment: 65536,
        boundary: 65535,
        os_page: 4096,
        gpu_page: 4096,
        privilege: 0,
        cache: 1,
        flags: 0,
        reserved: 0,
    }
}
type Memory = system_memory::KernelSystemMemory<Option<gpu::GpuLease>>;
unsafe fn memory(pci: *mut c_void, gpu: *mut gpu::KernelGpu) -> Memory {
    unsafe {
        let mut storage = MaybeUninit::<Memory>::uninit();
        let mut initialized = 0;
        let cfg = config();
        assert_eq!(
            ffi::nv_rs_sysmem_prepare(
                pci,
                gpu,
                (&cfg as *const Config).cast(),
                storage.as_mut_ptr(),
                &mut initialized
            ),
            0
        );
        assert_eq!(initialized, 1);
        storage.assume_init()
    }
}
#[test]
fn actual_lease_runs_c_export_contract_and_prepared_gpu_allocates_nothing() {
    let _lock = LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let (pci, gpu) = unsafe { prepare(&destroyed) };
    let before = unsafe { fixture_alloc_calls() };
    assert_eq!(unsafe { fixture_sysmem_exports(pci, gpu.cast(), 0) }, 16);
    assert_eq!(unsafe { fixture_alloc_calls() }, before);
    assert_eq!(unsafe { fixture_live_dma() }, 0);
    unsafe {
        gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_remove_pci(pci);
        gpu::nv_rs_gpu_release_driver(gpu);
    }
    assert_eq!(destroyed.load(Ordering::Acquire), 1);
}
#[test]
fn mismatched_pci_is_rejected_before_any_context_is_acquired() {
    let _lock = LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let (pci, gpu) = unsafe { prepare(&destroyed) };
    let other = unsafe { fixture_pci_create() };
    let mut storage = MaybeUninit::<Memory>::uninit();
    let mut initialized = 99;
    let cfg = config();
    assert_eq!(
        unsafe {
            ffi::nv_rs_sysmem_prepare(
                other,
                gpu,
                (&cfg as *const Config).cast(),
                storage.as_mut_ptr(),
                &mut initialized,
            )
        },
        -22
    );
    assert_eq!(initialized, 0);
    assert_eq!(unsafe { fixture_pci_close(other) }, 0);
    unsafe {
        gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_remove_pci(pci);
        gpu::nv_rs_gpu_release_driver(gpu);
    }
    assert_eq!(
        destroyed.load(Ordering::Acquire),
        1,
        "mismatch leaked a GPU lease"
    );
}
#[test]
fn owner_blocks_base_close_and_last_owner_close_finishes_removed_gpu() {
    let _lock = LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let (pci, gpu) = unsafe { prepare(&destroyed) };
    let mut memory = unsafe { memory(pci, gpu) };
    assert_eq!(unsafe { gpu::nv_rs_gpu_close(gpu) }, -16);
    unsafe {
        gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_remove_pci(pci);
        gpu::nv_rs_gpu_release_driver(gpu);
    }
    assert_eq!(destroyed.load(Ordering::Acquire), 0);
    let cfg = config();
    let mut later = MaybeUninit::<Memory>::uninit();
    let mut initialized = 99;
    assert_eq!(
        unsafe {
            ffi::nv_rs_sysmem_prepare(
                pci,
                gpu,
                (&cfg as *const Config).cast(),
                later.as_mut_ptr(),
                &mut initialized,
            )
        },
        -19
    );
    assert_eq!(initialized, 0);
    assert_eq!(unsafe { ffi::nv_rs_sysmem_close(&mut memory) }, 0);
    assert_eq!(destroyed.load(Ordering::Acquire), 1);
}
