// C ABI/adapter fixture only. This test lease is not the pending production GPU
// lifetime/removal implementation, and proves no actual GPU readiness/parity.
#[allow(dead_code)]
#[path = "../../src/nvidia/kernel/dma.rs"]
mod dma;
#[path = "../../src/nvidia/kernel/system_memory_ffi.rs"]
mod ffi;
#[path = "../../src/nvidia/kernel/system_memory.rs"]
mod system_memory;
mod gpu {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    pub struct KernelGpu {
        pub pci: *mut core::ffi::c_void,
        pub ready: AtomicBool,
        pub references: AtomicUsize,
    }
    pub struct GpuLease {
        gpu: *mut KernelGpu,
    }
    impl GpuLease {
        pub unsafe fn acquire_pinned(gpu: *mut KernelGpu) -> Result<Self, i32> {
            unsafe {
                if gpu.is_null() {
                    return Err(-22);
                }
                (*gpu).references.fetch_add(1, Ordering::SeqCst);
                Ok(Self { gpu })
            }
        }
        pub fn matches_pci(&self, pci: *mut core::ffi::c_void) -> bool {
            unsafe { (*self.gpu).pci == pci }
        }
        pub fn hardware_ready(&self) -> bool {
            unsafe { (*self.gpu).ready.load(Ordering::SeqCst) }
        }
    }
    impl Drop for GpuLease {
        fn drop(&mut self) {
            unsafe {
                (*self.gpu).references.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}
use core::{
    ffi::c_void,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_live_dma() -> u32;
    fn fixture_sysmem_exports(pci: *mut c_void, gpu: *mut c_void, ready: u32) -> u32;
}
#[test]
fn actual_c_header_calls_rust_owner_and_actual_c_dma_adapter() {
    let pci = unsafe { fixture_pci_create() };
    let mut gpu = gpu::KernelGpu {
        pci,
        ready: AtomicBool::new(false),
        references: AtomicUsize::new(0),
    };
    assert_eq!(
        unsafe { fixture_sysmem_exports(pci, (&mut gpu as *mut gpu::KernelGpu).cast(), 0) },
        16
    );
    assert_eq!(gpu.references.load(Ordering::SeqCst), 0);
    gpu.ready.store(true, Ordering::SeqCst);
    assert_eq!(
        unsafe { fixture_sysmem_exports(pci, (&mut gpu as *mut gpu::KernelGpu).cast(), 1) },
        27
    );
    assert_eq!(gpu.references.load(Ordering::SeqCst), 0);
    assert_eq!(unsafe { fixture_live_dma() }, 0);
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
