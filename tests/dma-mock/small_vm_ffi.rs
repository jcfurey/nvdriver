use super::*;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use small_vm::{Error, Layout, Phase, Program, Role, SmallVm};
unsafe extern "C" {
    fn fixture_fail_nth_dma(n: u32);
    fn fixture_small_vm_produce(address: u64, index: u32, value: u32) -> i32;
    fn fixture_small_vm_pte(address: u64, readonly: u32) -> u64;
    fn fixture_small_vm_instance(root: u64, limit: u64, bytes: *mut u8);
}
#[test]
fn actual_coherent_small_vm_retains_all_backing_until_quiescence() {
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
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let same = lease.try_clone().unwrap();
        let mut owner = match SmallVm::prepare(
            lease,
            pci,
            Layout::from_base(0x100000).unwrap(),
            Program {
                code: &[0x77; 256],
                constants: &[0x55; 368],
                output_initial: &[0xaa; 256],
                qmd: &[0x99; 256],
            },
        ) {
            Ok(o) => o,
            Err(f) => panic!("prepare {:?}", f.error),
        };
        assert!(owner.matches_gpu(&same));
        assert!(owner.matches_gpu(&owner.gpu_reference().unwrap()));
        drop(same);
        assert_eq!(owner.phase(), Ok(Phase::Writable));
        assert_eq!(fixture_live_dma(), 13);
        let mut bytes = [0; 256];
        owner.read_buffer(Role::Code, 0, &mut bytes).unwrap();
        assert_eq!(bytes, [0x77; 256]);
        // Exercise production payload composition through the actual C DMA
        // adapter, rather than testing disconnected descriptor arrays only.
        let payload = core::num::NonZeroU32::new(0x123456).unwrap();
        assert!(matches!(
            native_program::populate(&mut owner, 0x5678, payload, 8),
            Err(native_program::Error::Packet(_))
        ));
        owner.read_buffer(Role::Code, 0, &mut bytes).unwrap();
        assert_eq!(bytes, [0x77; 256]);
        let info = native_program::populate(&mut owner, 0x5678, payload, 0).unwrap();
        assert_eq!(info.pushbuffer_bytes, 48);
        assert_eq!(info.initial_gp_put, 1);
        owner.read_buffer(Role::Code, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, nv_rs_core::compute::gv100::CODE);
        let mut args = [0; 16];
        owner
            .read_buffer(Role::Constants, 0x160, &mut args)
            .unwrap();
        assert_eq!(u64::from_le_bytes(args[..8].try_into().unwrap()), 0x102000);
        assert_eq!(u32::from_le_bytes(args[8..12].try_into().unwrap()), 0x5678);
        assert_eq!(u32::from_le_bytes(args[12..].try_into().unwrap()), 64);
        let mut entry = [0; 8];
        owner.read_buffer(Role::Gpfifo, 0, &mut entry).unwrap();
        // Fixed-address oracle independent of the Rust GPFIFO encoder.
        assert_eq!(u64::from_le_bytes(entry), 0x3100_0010_5000);
        owner.read_buffer(Role::Output, 0, &mut bytes).unwrap();
        assert_eq!(bytes, [0xaa; 256]);
        for role in [
            Role::Code,
            Role::Constants,
            Role::Output,
            Role::Qmd,
            Role::Completion,
            Role::Pushbuffer,
            Role::Gpfifo,
        ] {
            let path = owner.inspect_mapping(role).unwrap();
            assert_eq!(
                path[4],
                fixture_small_vm_pte(
                    owner.buffer_dma_address(role).unwrap(),
                    u32::from(matches!(
                        role,
                        Role::Code | Role::Constants | Role::Pushbuffer | Role::Gpfifo
                    ))
                )
            );
        }
        let mut actual_instance = [0; 4096];
        let mut expected_instance = [0; 4096];
        fixture_small_vm_instance(
            owner.root_address().unwrap(),
            Layout::from_base(0x100000).unwrap().limit(),
            expected_instance.as_mut_ptr(),
        );
        owner.read_instance(0, &mut actual_instance).unwrap();
        assert_eq!(actual_instance, expected_instance);
        assert_eq!(owner.gpu_va(Role::Gpfifo), Ok(0x106000));
        assert_eq!(owner.instance_address().unwrap() & 4095, 0);
        for offset in [0x200, 0x204, 0x208, 0x20c, 0x21c, 0x298, 0x2a0] {
            assert_eq!(
                owner.commit_ramfc(&[nv_rs_core::mmu::ramin::Word { offset, value: 42 }]),
                Err(Error::Input)
            );
        }
        owner
            .commit_ramfc(&[nv_rs_core::mmu::ramin::Word {
                offset: 0x218,
                value: 0x120,
            }])
            .unwrap();
        owner.freeze().unwrap();
        assert_eq!(
            native_program::populate(&mut owner, 0x5678, payload, 0),
            Err(native_program::Error::Memory(Error::State))
        );
        assert_eq!(owner.close(), Err(Error::State));
        assert_eq!(owner.write_buffer(Role::Output, 0, &[0]), Err(Error::State));
        assert_eq!(owner.completion_word(1), Ok(0));
        assert_eq!(owner.output_word_after_release(1, 0), Err(Error::State));
        for i in 0..64 {
            assert_eq!(
                fixture_small_vm_produce(
                    owner.buffer_dma_address(Role::Output).unwrap(),
                    i,
                    0x12340000 + i
                ),
                0
            );
        }
        assert_eq!(
            fixture_small_vm_produce(
                owner.buffer_dma_address(Role::Completion).unwrap(),
                0,
                0x654321
            ),
            0
        );
        assert_eq!(owner.completion_word(0x654321), Ok(0x654321));
        for i in 0..64 {
            assert_eq!(
                owner.output_word_after_release(0x654321, i),
                Ok(0x12340000 + i)
            );
        }
        assert_eq!(owner.close(), Err(Error::State)); // Completion never proves quiescence.
        owner.thaw_after_gpu_quiescence().unwrap(); // Never installed in any GPU.
        assert_eq!(
            native_program::populate(&mut owner, 0x5678, payload, 0),
            Err(native_program::Error::Memory(Error::State))
        ); // A stale completion must not satisfy a new program.
        fixture_fail_context_closes(1);
        assert!(owner.close().is_err());
        assert_eq!(fixture_module_pins(), 1);
        owner.close().unwrap();
        assert_eq!(fixture_live_dma(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}
#[test]
fn preparation_rejects_foreign_owner_and_returns_retained_cleanup() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    assert!(Layout::from_base(0).is_err());
    assert!(Layout::from_base(0x1ff000).is_err());
    assert!(Layout::from_base(1u64 << 40).is_err());
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        assert_eq!(
            kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        for foreign in [true, false] {
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let mut failure = match SmallVm::prepare(
                lease,
                if foreign {
                    core::ptr::dangling_mut::<u8>().cast()
                } else {
                    pci
                },
                Layout::from_base(0x100000).unwrap(),
                Program {
                    code: if foreign { &[1] } else { &[] },
                    constants: &[],
                    output_initial: &[],
                    qmd: &[],
                },
            ) {
                Ok(_) => panic!("invalid accepted"),
                Err(f) => f,
            };
            assert_eq!(
                failure.error,
                if foreign {
                    Error::Gpu(-22)
                } else {
                    Error::Input
                }
            );
            assert!(failure.gpu.is_none());
            assert_eq!(fixture_live_dma(), 0);
            failure.owner.as_mut().unwrap().close().unwrap();
            assert_eq!(fixture_module_pins(), 0);
        }
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
    }
}

#[test]
fn every_partial_backing_allocation_is_owned_and_recoverably_closed() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for nth in 1..=13 {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            assert_eq!(
                kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
                0
            );
            fixture_fail_nth_dma(nth);
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let mut failure = match SmallVm::prepare(
                lease,
                pci,
                Layout::from_base(0x100000).unwrap(),
                Program {
                    code: &[1],
                    constants: &[],
                    output_initial: &[],
                    qmd: &[],
                },
            ) {
                Ok(_) => panic!("failure {nth} did not execute"),
                Err(f) => f,
            };
            assert!(failure.gpu.is_none());
            assert_eq!(fixture_module_pins(), 1);
            fixture_fail_nth_dma(0);
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 0);
            failure.owner.as_mut().unwrap().close().unwrap();
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
        }
    }
}
