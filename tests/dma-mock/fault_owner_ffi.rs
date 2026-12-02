use super::fault_owner::{Error, FaultOwner};
use super::fault_ring::{FaultRegisters, Gv100Registers};
use super::*;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::RuntimeVariant,
    mmu::fault_ring::{Backing, Phase, Ring},
};
struct Registers;
impl FaultRegisters for Registers {
    fn clear_nonreplayable_interrupt(&mut self) -> Result<(), NvStatus> {
        Ok(())
    }
    fn publish_get(&mut self, _: u32) -> Result<(), NvStatus> {
        Ok(())
    }
}
#[allow(clippy::result_large_err)] // Preserve real partially initialized owner in fixture failure.
unsafe fn prepare_owner(
    gpu: *mut kernel_gpu::KernelGpu,
    pci: *mut c_void,
    entries: u32,
) -> Result<FaultOwner<Registers>, (Error, FaultOwner<Registers>)> {
    unsafe {
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let transferred = lease.try_clone().unwrap();
        drop(lease);
        FaultOwner::prepare(transferred, pci, 32, entries)
    }
}
#[test]
fn actual_factory_retains_same_gpu_and_module_before_any_activation() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let mut owner = match prepare_owner(gpu, pci, 4) {
            Ok(o) => o,
            Err(_) => panic!("factory"),
        };
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(fixture_live_dma(), 1);
        assert_eq!(owner.dma_address().unwrap() & 4095, 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        assert!(owner.dma_address().is_err());
        // GPU soft removal is tested before the PCI removal guard changes.
        assert!(owner.header(0).is_err());
        assert!(owner.clear_nonreplayable_interrupt().is_err());
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        fixture_fail_context_closes(1);
        assert!(owner.close_unpublished().is_err());
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        owner.close_unpublished().unwrap();
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
        assert_eq!(retries.load(Ordering::Acquire), 0);
        assert_eq!(fixture_module_pins(), 0);
    }
}
#[test]
fn foreign_pointer_and_invalid_preparation_return_gpu_pin_without_foreign_access() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let forged = core::ptr::dangling_mut::<u8>().cast::<c_void>();
        let mut rejected = match prepare_owner(gpu, forged, 4) {
            Err((Error::ForeignDevice, o)) => o,
            _ => panic!("foreign accepted"),
        };
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(fixture_live_dma(), 0);
        rejected.close_unpublished().unwrap();
        assert_eq!(fixture_module_pins(), 0);
        let mut invalid = match prepare_owner(gpu, pci, 0) {
            Err((Error::Backing(super::fault_ring::Error::Invalid), o)) => o,
            _ => panic!("invalid count accepted"),
        };
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(fixture_live_dma(), 0);
        invalid.close_unpublished().unwrap();
        assert_eq!(fixture_module_pins(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
    }
}
#[test]
fn active_owner_survives_ring_failure_until_explicit_quiesced_close() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let registers = lease.register_io().unwrap();
        let mut owner = match FaultOwner::prepare(lease, pci, 32, 2) {
            Ok(o) => o,
            Err(_) => panic!("factory"),
        };
        let registers = match Gv100Registers::new(registers, 0, RuntimeVariant::PfMonolithic) {
            Ok(r) => r,
            Err(_) => panic!("registers"),
        };
        assert!(owner.activate(registers).is_ok());
        assert_eq!(fixture_module_pins(), 2);
        let mut ring = match Ring::<_, 2>::new(owner, RuntimeVariant::PfMonolithic, false, 0, 0) {
            Ok(r) => r,
            Err(_) => panic!("ring"),
        };
        // The actual register backend rejects unimplemented fixture offsets:
        // this is an uncertain/failed GET, never a fabricated success callback.
        assert!(ring.copy_nonpolling().is_err());
        assert_eq!(ring.phase(), Phase::Failed);
        let (mut owner, packets) = ring.into_retained_parts();
        assert_eq!(packets.phase, Phase::Failed);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        assert!(owner.close_unpublished().is_err());
        fixture_fault_cpu_fail_free(1);
        assert_eq!(
            owner.close_after_quiescence().err(),
            Some(Error::Memory(-11))
        );
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(fixture_fault_cpu_live(), 1);
        assert_eq!(fixture_module_pins(), 2);
        // A failed CPU-storage free must retain the returned register owner,
        // not drop it or allow unpublished cleanup to discard it.
        assert_eq!(owner.close_unpublished(), Err(Error::State));
        let registers = owner.close_after_quiescence().unwrap().unwrap();
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        drop(registers);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 0);
        assert_eq!(closed.load(Ordering::Acquire), 0);
    }
}
unsafe extern "C" {
    fn fixture_fault_size_config(value: u32, capacity: u32, fail_at: u32);
    fn fixture_fault_size_lock() -> i32;
    fn fixture_fault_size_unlock();
    fn fixture_fault_size_issued() -> u32;
    fn fixture_fault_size_locked() -> bool;
    fn fixture_fault_size_disable();
}
unsafe extern "C" fn size_lock(_: *mut c_void) -> i32 {
    unsafe { fixture_fault_size_lock() }
}
unsafe extern "C" fn size_unlock(_: *mut c_void) {
    unsafe { fixture_fault_size_unlock() }
}
pub(super) unsafe fn prepare_size_gpu(
    destroyed: &AtomicU32,
    retries: &AtomicU32,
    closed: &AtomicI32,
) -> (*mut kernel_gpu::KernelGpu, *mut c_void) {
    unsafe {
        let pci = fixture_pci_create();
        let storage = Box::into_raw(Box::new(
            core::mem::MaybeUninit::<kernel_gpu::KernelGpu>::uninit(),
        ));
        let owner = Box::into_raw(Box::new(GpuTestOwner {
            gpu: storage,
            pci,
            destroyed,
            retries,
            close_result: closed,
        }));
        let info = kernel_gpu::ProbeInfo {
            vendor: 0x10de,
            device: 0x1db5,
            subvendor: 0x10de,
            subdevice: 0,
            boot0: 0x140000a1,
            boot1: 0,
            boot42: 0x14000000,
        };
        assert_eq!(
            kernel_gpu::nv_rs_gpu_prepare_owned(
                pci,
                &info,
                storage.cast(),
                owner.cast(),
                Some(destroy_gpu_owner),
                Some(retry_gpu_owner),
                Some(size_lock),
                Some(size_unlock)
            ),
            0
        );
        (storage.cast(), pci)
    }
}
#[test]
fn actual_default_size_registers_under_gpu_lock_determine_allocation_capacity() {
    use nv_rs_core::mmu::fault_setup::{Phase, SizePolicy};
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for (policy, capacity, expected, writes) in [
        (SizePolicy::HardwareDefault, 4, 4, 1),
        (SizePolicy::HardwareDefault, 128, 128, 1),
        (SizePolicy::Platform10240, 4, 10240, 2),
    ] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = prepare_size_gpu(&destroyed, &retries, &closed);
            fixture_fault_size_config(0x20000000, capacity, 0);
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let mut owner = match FaultOwner::<Registers>::prepare_default(lease, pci, 32, policy) {
                Ok(o) => o,
                Err(_) => panic!("default factory"),
            };
            assert_eq!(owner.entries(), expected);
            assert_eq!(
                owner.default_size_progress().unwrap().entries(),
                Some(expected)
            );
            assert_eq!(
                owner.default_size_progress().unwrap().phase(),
                Phase::Complete
            );
            assert_eq!(fixture_fault_size_issued(), writes);
            assert!(!fixture_fault_size_locked());
            assert_eq!(fixture_module_pins(), 1);
            assert_eq!(fixture_live_dma(), 1);
            owner.close_unpublished().unwrap();
            assert_eq!(fixture_module_pins(), 0);
            fixture_fault_size_disable();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}
#[test]
fn default_setup_uncertain_write_or_live_producer_retains_pin_without_allocation() {
    use nv_rs_core::mmu::fault_setup::{Error as SetupError, Phase, SizePolicy};
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for (initial, fail_at, busy) in [(0, 1, false), (0x80000001, 0, true)] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = prepare_size_gpu(&destroyed, &retries, &closed);
            fixture_fault_size_config(initial, 4, fail_at);
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let (error, mut owner) = match FaultOwner::<Registers>::prepare_default(
                lease,
                pci,
                32,
                SizePolicy::HardwareDefault,
            ) {
                Err(e) => e,
                Ok(_) => panic!("setup failure accepted"),
            };
            if busy {
                assert_eq!(error, Error::Setup(SetupError::Busy));
            } else {
                assert!(matches!(error, Error::Setup(SetupError::Backend(_))));
            }
            let progress = owner.default_size_progress().unwrap();
            assert_eq!(progress.phase(), Phase::Failed);
            assert_eq!(progress.attempted_writes(), if busy { 0 } else { 1 });
            assert_eq!(progress.completed_writes(), 0);
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(fixture_module_pins(), 1);
            assert!(!fixture_fault_size_locked());
            owner.close_unpublished().unwrap();
            fixture_fault_size_disable();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}

unsafe extern "C" {
    fn fixture_fault_cpu_fail_alloc(fail: bool);
    fn fixture_fault_cpu_fail_free(count: u32);
    fn fixture_fault_cpu_live() -> u32;
}
#[test]
fn stable_fault_storage_allocation_and_failed_free_preserve_actual_gpu_lease() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        assert_eq!(fixture_fault_cpu_live(), 0);
        #[repr(align(16))]
        struct AlignedRegisters;
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let mut aligned = match FaultOwner::<AlignedRegisters>::prepare(lease, pci, 32, 4) {
            Err((Error::Memory(-22), retained)) => retained,
            _ => panic!("over-aligned register storage accepted"),
        };
        assert_eq!(fixture_fault_cpu_live(), 0);
        assert_eq!(fixture_live_dma(), 0);
        aligned.close_unpublished().unwrap();
        fixture_fault_cpu_fail_alloc(true);
        let mut failure = match prepare_owner(gpu, pci, 4) {
            Err((Error::Memory(-12), retained)) => retained,
            _ => panic!("fault storage allocation failure lost"),
        };
        fixture_fault_cpu_fail_alloc(false);
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(fixture_module_pins(), 1);
        failure.close_unpublished().unwrap();
        assert_eq!(fixture_module_pins(), 0);
        let mut owner = match prepare_owner(gpu, pci, 4) {
            Ok(owner) => owner,
            Err(_) => panic!("factory"),
        };
        assert_eq!(fixture_fault_cpu_live(), 1);
        fixture_fault_cpu_fail_free(1);
        assert_eq!(owner.close_unpublished(), Err(Error::Memory(-11)));
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(fixture_fault_cpu_live(), 1);
        assert_eq!(fixture_module_pins(), 1);
        owner.close_unpublished().unwrap();
        assert_eq!(fixture_fault_cpu_live(), 0);
        assert_eq!(fixture_module_pins(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
