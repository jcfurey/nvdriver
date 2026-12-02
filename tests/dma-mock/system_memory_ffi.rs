#[path = "../../src/nvidia/kernel/dma.rs"]
#[allow(dead_code)]
mod dma;
#[path = "../../src/nvidia/kernel/system_memory.rs"]
mod system_memory;
use core::ffi::c_void;
use nv_rs_abi::{NvStatus, RmAlloc};
use nv_rs_core::{
    dma::{Constraints, PinKind},
    system_memory::Policy,
};
use std::{cell::RefCell, rc::Rc};
use system_memory::{GpuLifetime, KernelSystemMemory};
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_live_dma() -> u32;
    fn fixture_alloc_calls() -> u32;
    fn fixture_device_syncs() -> u32;
    fn fixture_cpu_syncs() -> u32;
    fn fixture_fail_allocate(fail: u32);
    fn fixture_remove_pci(pci: *mut c_void);
}
// Only adapter fixtures claim a ready test source. Production requires the
// atomic KernelGpu lifetime lease and cannot use this constructor/type.
#[derive(Default)]
struct State {
    ready: bool,
    leases: u32,
    fail_close: bool,
}
struct TestLease(Rc<RefCell<State>>);
impl GpuLifetime for TestLease {
    fn hardware_ready(&self) -> bool {
        self.0.borrow().ready
    }
    fn close(&mut self) -> Result<(), NvStatus> {
        assert_eq!(
            unsafe { fixture_live_dma() },
            0,
            "GPU lease released before DMA backing"
        );
        let mut s = self.0.borrow_mut();
        if s.fail_close {
            return Err(NvStatus(0x40));
        }
        s.leases -= 1;
        Ok(())
    }
}
fn facts() -> Policy {
    Policy {
        ready: true,
        privilege: 0,
        vgx_hypervisor: false,
        os_page_size: 4096,
        gpu_page_size: 4096,
        virtualized_or_fwclient: false,
        confidential_computing: false,
        cpu_cache_mode: 1,
        physical_contiguous: false,
    }
}
fn constraints() -> Constraints {
    Constraints {
        dma_bits: 40,
        max_segment_bytes: 65536,
        segment_boundary_mask: 65535,
    }
}
fn request() -> RmAlloc {
    RmAlloc {
        h_root: 1,
        h_parent: 2,
        h_new: 3,
        class: 0x3e,
        params: 1,
        rights: 0,
        params_size: 128,
        flags: 0,
        status: 0,
    }
}
fn params() -> [u8; 128] {
    let mut p = [0; 128];
    p[0..4].copy_from_slice(&1u32.to_le_bytes());
    p[24..28].copy_from_slice(&0x22000000u32.to_le_bytes());
    p[64..72].copy_from_slice(&4097u64.to_le_bytes());
    p
}
unsafe fn owner(pci: *mut c_void, state: Rc<RefCell<State>>) -> KernelSystemMemory<TestLease> {
    unsafe {
        state.borrow_mut().leases += 1;
        match KernelSystemMemory::prepare(pci, TestLease(state), 1, 2, 3, facts(), constraints()) {
            Ok(owner) => owner,
            Err(mut failure) => {
                failure.owner.close().unwrap();
                panic!("prepare {}", failure.error);
            }
        }
    }
}
#[test]
fn real_linux_c_adapter_allocate_sync_pin_close_and_namespace() {
    let _lock = LOCK.lock().unwrap();
    let pci = unsafe { fixture_pci_create() };
    let state = Rc::new(RefCell::new(State {
        ready: true,
        ..State::default()
    }));
    let mut owner = unsafe { owner(pci, state.clone()) };
    let mut r = request();
    let mut p = params();
    r.h_root = 99;
    assert_eq!(owner.allocate(&mut r, &mut p), NvStatus(0x23));
    r = request();
    r.h_parent = 99;
    assert_eq!(owner.allocate(&mut r, &mut p), NvStatus(0x36));
    r = request();
    r.h_new = 99;
    assert_eq!(owner.allocate(&mut r, &mut p), NvStatus(0x34));
    r = request();
    assert_eq!(owner.allocate(&mut r, &mut p), NvStatus::OK);
    let d = owner.descriptor().unwrap();
    assert_eq!(d.size, 8192);
    assert_eq!(d.limit, 8191);
    assert_eq!(unsafe { fixture_live_dma() }, 1);
    let device_sync = unsafe { fixture_device_syncs() };
    let cpu_sync = unsafe { fixture_cpu_syncs() };
    owner.sync_for_device(0, 8192).unwrap();
    owner.sync_for_cpu(4096, 4096).unwrap();
    assert!(unsafe { fixture_device_syncs() } > device_sync);
    assert!(unsafe { fixture_cpu_syncs() } > cpu_sync);
    let mapping = owner.pin(PinKind::GpuMapping).unwrap();
    let flight = owner.pin(PinKind::InFlight).unwrap();
    assert_eq!(owner.close(), Err(NvStatus::STATE_IN_USE));
    assert_eq!(state.borrow().leases, 1);
    unsafe {
        owner.unpin_after_gpu_quiescence(mapping).unwrap();
        owner.unpin_after_gpu_quiescence(flight).unwrap();
    }
    owner.close().unwrap();
    assert_eq!(state.borrow().leases, 0);
    assert_eq!(unsafe { fixture_live_dma() }, 0);
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
#[test]
fn prepared_gpu_never_uses_c_allocation_even_when_policy_claims_ready() {
    let _lock = LOCK.lock().unwrap();
    let pci = unsafe { fixture_pci_create() };
    let state = Rc::new(RefCell::new(State::default()));
    let mut owner = unsafe { owner(pci, state.clone()) };
    let calls = unsafe { fixture_alloc_calls() };
    let mut p = params();
    let before = p;
    assert_eq!(owner.allocate(&mut request(), &mut p), NvStatus(0x40));
    assert_eq!(p, before);
    assert_eq!(unsafe { fixture_alloc_calls() }, calls);
    assert!(owner.descriptor().is_none());
    owner.close().unwrap();
    assert_eq!(state.borrow().leases, 0);
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
#[test]
fn allocation_error_and_gpu_lease_close_error_preserve_cleanup_owner() {
    let _lock = LOCK.lock().unwrap();
    let pci = unsafe { fixture_pci_create() };
    let state = Rc::new(RefCell::new(State {
        ready: true,
        fail_close: true,
        ..State::default()
    }));
    let mut owner = unsafe { owner(pci, state.clone()) };
    unsafe {
        fixture_fail_allocate(1);
    }
    assert_eq!(
        owner.allocate(&mut request(), &mut params()),
        NvStatus(0x51)
    );
    unsafe {
        fixture_fail_allocate(0);
    }
    assert_eq!(owner.close(), Err(NvStatus(0x40)));
    assert_eq!(state.borrow().leases, 1);
    state.borrow_mut().fail_close = false;
    owner.close().unwrap();
    assert_eq!(state.borrow().leases, 0);
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
#[test]
fn removed_pci_does_not_publish_descriptor_and_prepare_failure_retains_gpu_lease() {
    let _lock = LOCK.lock().unwrap();
    let pci = unsafe { fixture_pci_create() };
    let state = Rc::new(RefCell::new(State {
        ready: true,
        ..State::default()
    }));
    let mut memory = unsafe { owner(pci, state.clone()) };
    unsafe {
        fixture_remove_pci(pci);
    }
    assert_ne!(memory.allocate(&mut request(), &mut params()), NvStatus::OK);
    assert!(memory.descriptor().is_none());
    memory.close().unwrap();
    state.borrow_mut().leases += 1;
    let mut invalid = constraints();
    invalid.dma_bits = 0;
    let mut failure = match unsafe {
        KernelSystemMemory::prepare(pci, TestLease(state.clone()), 1, 2, 3, facts(), invalid)
    } {
        Ok(_) => panic!("invalid constraints"),
        Err(f) => f,
    };
    assert_eq!(failure.error, -22);
    assert_eq!(state.borrow().leases, 1);
    failure.owner.close().unwrap();
    assert_eq!(state.borrow().leases, 0);
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
#[test]
fn retaining_dma_constructor_returns_actual_context_for_explicit_close() {
    let _lock = LOCK.lock().unwrap();
    let pci = unsafe { fixture_pci_create() };
    let backend = unsafe { dma::LinuxDma::from_owned_pci(pci, 40) }.unwrap();
    let mut invalid = constraints();
    invalid.dma_bits = 0;
    let (_, mut backend) = match nv_rs_core::dma::Manager::<_, 1>::new_retaining(backend, invalid) {
        Ok(_) => panic!("invalid constraints"),
        Err(failure) => failure,
    };
    assert_ne!(unsafe { fixture_pci_close(pci) }, 0);
    backend.close_in_place().unwrap();
    assert_eq!(unsafe { fixture_pci_close(pci) }, 0);
}
