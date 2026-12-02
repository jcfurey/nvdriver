use super::*;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use nv_rs_core::gpu::acr_image::{Image, Request, VramIo};
use vram::{Error, VramOwner};
unsafe extern "C" {
    fn fixture_vram_enable(scrub: bool);
    fn fixture_vram_disable();
    fn fixture_vram_fail(n: u32);
    fn fixture_vram_word(address: u64) -> u32;
    fn fixture_vram_window_value() -> u32;
}
#[test]
fn actual_gpu_guarded_vram_heap_hs_copy_and_pin_retention() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        assert_eq!(
            kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        fixture_vram_enable(false);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let same = lease.try_clone().unwrap();
        let mut owner = match VramOwner::prepare_after_memory_init(lease) {
            Ok(o) => o,
            Err(f) => panic!("prepare {:?}", f.error),
        };
        assert!(owner.matches_gpu(&same));
        drop(same);
        let source = [0x6a; 18176];
        let mut image = match Image::prepare(&mut owner, 18176, &source) {
            Ok(o) => o,
            Err(f) => panic!("copy {:?}", f.error),
        };
        assert_eq!(fixture_vram_word(0x40000), 0x6a6a6a6a);
        assert_eq!(fixture_vram_word(0x40000 + 18176 - 4), 0x6a6a6a6a);
        assert_eq!(fixture_vram_window_value(), 0xa0000070);
        assert_eq!(owner.close(), Err(Error::State));
        image.close(&mut owner).unwrap();
        let mut descriptor = owner
            .create(Request {
                bytes: 0x100000,
                alignment: 0x40000,
                contiguous: true,
                cache_type: 1,
                flags: 4,
                usage: 0x16,
            })
            .unwrap();
        owner.allocate(&mut descriptor).unwrap();
        let range = owner.physical_range(&descriptor).unwrap();
        assert!(range.start >= 0x140000); // Actual hardware WPR1 excluded, not inferredempty.
        let mut pin = owner.pin_for_gpu(&descriptor).unwrap();
        assert!(owner.map_cpu(&mut descriptor).is_err());
        assert!(owner.release(&mut descriptor).is_err());
        owner
            .unpin_after_gpu_quiescence(&descriptor, &mut pin)
            .unwrap();
        let mut mapping = owner.map_cpu(&mut descriptor).unwrap();
        assert!(owner.pin_for_gpu(&descriptor).is_err());
        fixture_vram_fail(4); // Window RMW can have reached hardware beforeerror.
        assert!(owner.copy(&mut mapping, &[0x55; 256]).is_err());
        assert!(owner
            .unmap_cpu(&mut descriptor, &mut mapping, 0x10)
            .is_err());
        fixture_vram_fail(0);
        owner.recover().unwrap();
        owner.copy(&mut mapping, &[0x55; 256]).unwrap();
        let mut buffer = [0; 256];
        owner.read(&mut mapping, &mut buffer).unwrap();
        assert_eq!(buffer, [0x55; 256]);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let mut operation = lease.lock_register_io().unwrap();
        operation.write(0x1700, 0xa0000060).unwrap(); // Another serialized window user.
        owner
            .copy_with_operation(&mut mapping, &[0x39; 256], &mut operation)
            .unwrap();
        owner
            .read_with_operation(&mut mapping, &mut buffer, &mut operation)
            .unwrap();
        assert_eq!(buffer, [0x39; 256]);
        assert_eq!(operation.read(0x1700), Ok(0xa0000060));
        operation.write(0x1700, 0xa2000060).unwrap();
        assert!(owner
            .copy_with_operation(&mut mapping, &[0xff; 256], &mut operation)
            .is_err());
        operation.write(0x1700, 0xa0000060).unwrap();
        drop(operation);
        drop(lease);
        owner.copy(&mut mapping, &[0x55; 256]).unwrap();
        owner
            .unmap_cpu(&mut descriptor, &mut mapping, 0x10)
            .unwrap();
        assert_eq!(fixture_vram_word(range.start), 0x55555555);
        owner.release(&mut descriptor).unwrap();
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        owner.close().unwrap();
        fixture_vram_disable();
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
#[test]
fn active_vpr_requires_actual_scrub_and_retains_preparation_owner() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        assert_eq!(
            kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        fixture_vram_enable(true);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let mut failure = match VramOwner::prepare_after_memory_init(lease) {
            Err(f) => f,
            Ok(_) => panic!("VPR falselyready"),
        };
        assert_eq!(
            failure.error,
            Error::Memory(nv_rs_core::mmu::vram::Error::VprScrubRequired)
        );
        assert!(failure.gpu.is_none());
        failure.owner.as_mut().unwrap().close().unwrap();
        assert_eq!(fixture_module_pins(), 0);
        fixture_vram_disable();
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
    }
}

#[test]
fn removed_uncertain_window_requires_explicit_quiesced_retirement_and_all_pins() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        assert_eq!(
            kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        fixture_vram_enable(false);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let mut owner = match VramOwner::prepare_after_memory_init(lease) {
            Ok(o) => o,
            Err(f) => panic!("{:?}", f.error),
        };
        let request = Request {
            bytes: 256,
            alignment: 256,
            contiguous: true,
            cache_type: 1,
            flags: 0,
            usage: 0x82,
        };
        let mut descriptor = owner.create(request).unwrap();
        owner.allocate(&mut descriptor).unwrap();
        let logical = owner.physical_range(&descriptor).unwrap();
        let backing = owner.physical_backing_range(&descriptor).unwrap();
        assert_eq!(logical.end - logical.start, 256);
        assert_eq!(backing.end - backing.start, 4096);
        assert_eq!(backing.start & 4095, 0);
        let mut mapping = owner.map_cpu(&mut descriptor).unwrap();
        fixture_vram_fail(4);
        assert!(owner.copy(&mut mapping, &[0x55; 256]).is_err());
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(owner.close(), Err(Error::Kernel(-19)));
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        // Model had no GPU/firmware consumers, IRQ or PCI hardware publication.
        // Software removal alone above did not grant this retirement.
        owner.retire_after_gpu_quiescence().unwrap();
        assert!(owner.create(request).is_err());
        assert!(owner.release(&mut descriptor).is_err());
        owner
            .unmap_cpu(&mut descriptor, &mut mapping, 0x10)
            .unwrap();
        owner.release(&mut descriptor).unwrap();
        owner.close().unwrap();
        fixture_vram_disable();
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
