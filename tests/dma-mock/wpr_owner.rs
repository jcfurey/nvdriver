#![allow(dead_code)]
include!("ffi.rs");
#[path = "../../src/nvidia/kernel/wpr_shadow.rs"]
mod native_shadow;
#[test]
fn actual_native_registry_policy_and_same_guard_pramin_shadow_copy() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    use nv_rs_core::gpu::{
        acr_image::{Request, VramIo},
        wpr_shadow::{self, CpuCopyIo, Region},
    };
    unsafe extern "C" {
        fn fixture_native_registry_options(value: *const core::ffi::c_char);
        fn fixture_native_registry_process(value: bool);
        fn fixture_vram_enable(scrub: bool);
        fn fixture_vram_disable();
        fn fixture_vram_word(address: u64) -> u32;
    }
    struct MissingRequests;
    impl native_shadow::RequestProvider for MissingRequests {
        fn lookup(
            &mut self,
            _: &vram::VramOwner,
            _: &[Option<Region<vram::Descriptor>>; 2],
        ) -> Result<
            wpr_shadow::RequestInfo,
            nv_rs_core::gpu::acr_image::ServiceError<native_shadow::Error>,
        > {
            Err(nv_rs_core::gpu::acr_image::ServiceError::Unavailable(
                native_shadow::Error::State,
            ))
        }
    }
    unsafe {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        assert_eq!(
            kernel_gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        fixture_vram_enable(false);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        for (options, kind) in [
            (c"", 0),
            (c"RMAcrUseCeForShadowCopy=1", 1),
            (c"RMAcrUseCeForShadowCopy=0", 2),
        ] {
            fixture_native_registry_options(options.as_ptr());
            let result = native_shadow::NativeCpuPolicy::read(lease.try_clone().unwrap());
            match kind {
                0 => {
                    let mut failure = result.err().unwrap();
                    assert!(matches!(
                        failure.error,
                        native_shadow::Error::RegistryFallbackRequired(_)
                    ));
                    failure.retained.close().unwrap();
                }
                1 => {
                    let mut failure = result.err().unwrap();
                    assert_eq!(failure.error, native_shadow::Error::CopyEngineRequired(1));
                    failure.retained.close().unwrap();
                }
                _ => {
                    let mut policy = result.unwrap_or_else(|_| panic!("policy0"));
                    assert_eq!(policy.value(), Ok(0));
                    fixture_native_registry_process(false);
                    assert_eq!(policy.close(), Err(native_shadow::Error::Kernel(-11)));
                    fixture_native_registry_process(true);
                    policy.close().unwrap();
                }
            }
        }
        fixture_native_registry_options(c"RMAcrUseCeForShadowCopy=0".as_ptr());
        let mut policy = native_shadow::NativeCpuPolicy::read(lease.try_clone().unwrap())
            .unwrap_or_else(|_| panic!("real config"));
        let mut owner = vram::VramOwner::prepare_after_memory_init(lease.try_clone().unwrap())
            .unwrap_or_else(|f| panic!("real memory model {:?}", f.error));
        let mut primary = owner
            .create(Request {
                bytes: 512,
                alignment: 256,
                contiguous: true,
                cache_type: 1,
                flags: 4,
                usage: 0x16,
            })
            .unwrap();
        owner.allocate(&mut primary).unwrap();
        let mut shadow = owner
            .create(Request {
                bytes: 512,
                alignment: 256,
                contiguous: true,
                cache_type: 1,
                flags: 4,
                usage: 0x17,
            })
            .unwrap();
        owner.allocate(&mut shadow).unwrap();
        let primary_range = owner.physical_range(&primary).unwrap();
        let shadow_range = owner.physical_range(&shadow).unwrap();
        let mut mapping = owner.map_cpu(&mut primary).unwrap();
        owner.copy(&mut mapping, &[0x65; 512]).unwrap();
        owner.unmap_cpu(&mut primary, &mut mapping, 16).unwrap();
        assert_eq!(fixture_vram_word(primary_range.start), 0x65656565);
        assert_ne!(fixture_vram_word(shadow_range.start), 0x65656565);
        let mut guard = lease.lock_register_io().unwrap();
        let mut missing = MissingRequests;
        let io = native_shadow::SingleDeviceIo::new_single_device(
            &policy,
            &mut owner,
            &mut guard,
            &mut missing,
        )
        .unwrap();
        assert_eq!(io.parent_identity(), None);
        let mut session = wpr_shadow::Gather::new(
            io,
            [
                Some(Region {
                    primary,
                    shadow: Some(shadow),
                    attributes: [15, 12, 4],
                }),
                None,
            ],
        );
        let mut output = [0xa5; 0x78];
        let result = session.run_cpu_shadow(
            &mut output,
            wpr_shadow::Limits {
                max_copy_bytes: 4096,
                max_group_gpus: 1,
            },
        );
        assert!(matches!(result, Err(wpr_shadow::Error::Service(_))));
        assert_eq!(session.phase(), wpr_shadow::Phase::Failed);
        assert_eq!(fixture_vram_word(shadow_range.start), 0x65656565);
        assert_eq!(fixture_vram_word(shadow_range.start + 508), 0x65656565);
        assert_eq!(
            u32::from_le_bytes(output[0x20..0x24].try_into().unwrap()),
            (primary_range.start >> 8) as u32
        );
        assert!(session.owners().mapping.is_none());
        assert!(session.owners().buffer.is_none());
        assert!(session.owners().group.is_none());
        session.with_recovery(|io, _, regions| {
            let region = regions[0].as_mut().unwrap();
            io.release_descriptor(&mut region.primary).unwrap();
            io.release_descriptor(region.shadow.as_mut().unwrap())
                .unwrap();
        });
        drop(session);
        drop(guard);
        owner.close().unwrap();
        policy.close().unwrap();
        fixture_vram_disable();
        drop(lease);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Relaxed), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
        fixture_native_registry_options(core::ptr::null());
    }
}
