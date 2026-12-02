#![allow(dead_code)]
#[path = "../../src/nvidia/kernel/mmu_init.rs"]
mod mmu_init;
#[path = "../../src/nvidia/kernel/pf_software.rs"]
mod pf_software;
#[path = "../../src/nvidia/kernel/registry.rs"]
mod registry;
#[path = "../../src/nvidia/kernel/system_os.rs"]
mod system_os;
#[path = "../../src/nvidia/kernel/wpr_policy.rs"]
mod wpr_policy;
static FIXTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
use core::num::NonZeroU64;
use nv_rs_core::gpu::pf_construct::{Identity, PciSelection, Profile};
unsafe extern "C" {
    fn fixture_process(value: bool);
    fn fixture_failure(value: u32);
    fn fixture_live() -> u32;
}
fn profile() -> Profile {
    Profile::from_normal_pci(&PciSelection {
        boot42: 0x14000000,
        boot4: 0,
        virtualization_8f020: None,
        linux_is_virtfn: false,
    })
    .unwrap()
}
fn key() -> nv_rs_core::gpu::gpu_arch::Key {
    nv_rs_core::gpu::gpu_arch::Key {
        architecture: 0x14,
        implementation: 0,
        hidrev: 0,
        tegra_type: 0,
    }
}
fn identity() -> Identity {
    Identity {
        word_c9c: 2,
        word_ca8: 34,
        owner_9d0: 0x24030000,
        uuid: Some([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]),
    }
}
#[test]
fn actual_owned_cpu_constructor_retains_cleanup_and_immutable_canonical_state() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let cached = architectures.get_or_create(key()).unwrap();
        assert_eq!(cached.logical_base().unwrap().get(), identity().owner_9d0);
        let same = architectures.get_or_create(key()).unwrap();
        assert_eq!(same.logical_base().unwrap(), cached.logical_base().unwrap());
        drop(same);
        drop(cached);
        let mut owner = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("constructor"));
        assert_eq!(fixture_live(), 4);
        assert_eq!(owner.profile(), Ok(profile()));
        owner
            .with_image(|image| {
                let q = |offset| u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap());
                assert_eq!(image.len(), 0x6e70);
                assert_eq!(q(0x80), 0x24000038);
                assert_eq!(q(0x88), 0x24000050);
                assert_eq!(
                    u16::from_le_bytes(image[0x48..0x4a].try_into().unwrap()),
                    0x23
                );
                assert_eq!(u16::from_le_bytes(image[0x60..0x62].try_into().unwrap()), 2);
                assert_eq!(q(0xa0), 0x06773c30);
                assert_eq!(q(0x53e8), 0x24010000);
                assert_eq!(q(0x6b48), 0x240100a0);
                assert_eq!(image[0xcbd..0xccd], identity().uuid.unwrap());
            })
            .unwrap();
        fixture_process(false);
        assert_eq!(owner.close(), Err(-11));
        assert_eq!(fixture_live(), 4);
        fixture_process(true);
        owner.close().unwrap();
        assert_eq!(fixture_live(), 1);
        assert!(owner.with_image(|_| ()).is_err());
        for fail in 1..=3 {
            fixture_failure(fail);
            let mut failure = pf_software::PfSoftware::construct_with_architecture(
                profile(),
                &identity(),
                NonZeroU64::new(0x24000000).unwrap(),
                architectures.get_or_create(key()).unwrap(),
            )
            .err()
            .expect("allocation failure");
            assert_eq!(failure.error, -12);
            assert!(failure.owner.with_image(|_| ()).is_err());
            if fail == 2 {
                assert_eq!(failure.owner.diagnostic().unwrap().site, 999);
            }
            fixture_process(false);
            assert_eq!(failure.owner.close(), Err(-11));
            fixture_process(true);
            failure.owner.close().unwrap();
            drop(failure);
            assert_eq!(fixture_live(), 1);
        }
        fixture_failure(0);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn actual_system_os_links_into_parent_and_retains_mmu_prefix_without_forged_policy() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut sys = system_os::SystemOs::construct(NonZeroU64::new(0x60000000).unwrap()).unwrap();
        let reference = sys.reference().unwrap();
        assert!(!reference.is_sim_mods());
        assert_eq!(
            reference.properties(),
            [0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let mut parent = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("PF parent"));
        let mut mmu = mmu_init::MmuInitialization::prepare_prefix(&parent).unwrap();
        assert_eq!(mmu.software_max_va_bytes(), 1u64 << 49);
        assert_eq!(mmu.software_format_version(), Some(2));
        assert_eq!(mmu.configured_big_page(), None);
        assert_eq!(
            mmu.advance_parent(&parent),
            Err(mmu_init::Error::Missing(mmu_init::Dependency::SystemOsLink))
        );
        assert_eq!(sys.close(), Err(-16));
        parent.attach_system_os(reference.logical_base()).unwrap();
        mmu.attach_system_os(&parent, reference)
            .unwrap_or_else(|_| panic!("same actual SYS/parent"));
        assert_eq!(
            mmu.advance_parent(&parent),
            Err(mmu_init::Error::Missing(
                mmu_init::Dependency::RegistryOwner
            ))
        );
        assert_eq!(mmu.configured_big_page(), None);
        assert_eq!(sys.close(), Err(-16));
        let mut foreign = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x25000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("foreign"));
        assert_eq!(
            mmu.advance_parent(&foreign),
            Err(mmu_init::Error::ForeignParent)
        );
        foreign.close().unwrap();
        fixture_process(false);
        assert_eq!(sys.close(), Err(-11));
        fixture_process(true);
        drop(mmu);
        parent.close().unwrap();
        sys.close().unwrap();
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn architecture_cache_seals_shutdown_and_retains_live_clients_without_aliasing() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut cache =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x70000000).unwrap());
        let mut reference = cache.get_or_create(key()).unwrap();
        let mut same = cache.get_or_create(key()).unwrap();
        assert_eq!(reference.logical_base(), same.logical_base());
        assert_eq!(fixture_live(), 1);
        cache.close().unwrap();
        assert!(matches!(cache.get_or_create(key()), Err(-19)));
        reference
            .with_image(|bytes| {
                assert_eq!(
                    u32::from_le_bytes(bytes[0x88..0x8c].try_into().unwrap()),
                    0x14
                )
            })
            .unwrap();
        fixture_process(false);
        assert_eq!(reference.close(), Err(-11));
        assert_eq!(fixture_live(), 1);
        fixture_process(true);
        reference.close().unwrap();
        assert_eq!(fixture_live(), 1);
        same.close().unwrap();
        assert_eq!(fixture_live(), 0);
        fixture_failure(1);
        let mut failed =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x71000000).unwrap());
        assert!(matches!(failed.get_or_create(key()), Err(-12)));
        assert_eq!(fixture_live(), 0);
        fixture_failure(0);
        failed.close().unwrap();
    }
}

#[test]
fn actual_boot_hal_and_primary_register_aperture_bind_owned_mapping_without_mmio() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut owner = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("PF"));
        assert_eq!(
            owner.bind_legacy_boot(0x140000a1, 0x14000000, 0),
            Ok(nv_rs_abi::NvStatus::OK)
        );
        owner
            .with_image(|image| {
                assert_eq!(
                    u32::from_le_bytes(image[0x9e8..0x9ec].try_into().unwrap()),
                    35
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1e68..0x1e70].try_into().unwrap()),
                    0x24030100
                );
            })
            .unwrap();
        assert_eq!(owner.construct_primary_register_access(), Err(-95));
        owner
            .attach_primary_mapping(NonZeroU64::new(0xf0000000).unwrap(), 0xabcd0000, 0x200000)
            .unwrap();
        fixture_failure(1);
        assert_eq!(
            owner.construct_primary_register_access(),
            Ok(nv_rs_abi::NvStatus(0x51))
        );
        owner
            .with_image(|image| {
                assert_eq!(
                    u64::from_le_bytes(image[0x4120..0x4128].try_into().unwrap()),
                    0x24000000
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1d98..0x1da0].try_into().unwrap()),
                    0x24000e30
                );
                assert_eq!(
                    u64::from_le_bytes(image[0x1d30..0x1d38].try_into().unwrap()),
                    0
                );
            })
            .unwrap();
        assert_eq!(fixture_live(), 4);
        fixture_failure(0);
        assert_eq!(
            owner.construct_primary_register_access(),
            Ok(nv_rs_abi::NvStatus::OK)
        );
        assert_eq!(fixture_live(), 5);
        owner
            .with_image(|image| {
                assert_eq!(
                    u64::from_le_bytes(image[0x1d30..0x1d38].try_into().unwrap()),
                    0x24020000
                )
            })
            .unwrap();
        assert_eq!(owner.construct_primary_register_access(), Err(-114));
        owner.close().unwrap();
        assert_eq!(fixture_live(), 1);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

include!("aperture_vectors.rs");
#[test]
fn complete_original_register_access_prefixes_match_owned_kernel_production() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        for &(length, failed, status, access, cached, aperture) in ORIGINAL_APERTURE_PREFIX {
            fixture_failure(0);
            let mut owner = pf_software::PfSoftware::construct_with_architecture(
                profile(),
                &identity(),
                NonZeroU64::new(0x24000000).unwrap(),
                architectures.get_or_create(key()).unwrap(),
            )
            .unwrap_or_else(|_| panic!("PF"));
            owner
                .attach_primary_mapping(
                    NonZeroU64::new(0xf0000000).unwrap(),
                    0xabcd0000,
                    u64::from(length),
                )
                .unwrap();
            if failed {
                fixture_failure(1);
            }
            assert_eq!(
                owner.construct_primary_register_access(),
                Ok(nv_rs_abi::NvStatus(status))
            );
            owner
                .with_image(|image| {
                    let q =
                        |offset| u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap());
                    assert_eq!(q(0x4120), access);
                    assert_eq!(q(0x1d98), cached);
                    assert_eq!(q(0x1d30), if aperture == 0 { 0 } else { 0x24020000 });
                })
                .unwrap();
            owner.close().unwrap();
            assert_eq!(fixture_live(), 1);
        }
        fixture_failure(0);
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn actual_named_registry_zero_is_required_for_cpu_shadow_policy() {
    let _lock = FIXTURE_LOCK.lock().unwrap();
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        unsafe extern "C" {
            fn fixture_registry_options(options: *const core::ffi::c_char);
        }
        let mut architectures =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let mut sys = system_os::SystemOs::construct(NonZeroU64::new(0x60000000).unwrap()).unwrap();
        let mut parent = pf_software::PfSoftware::construct_with_architecture(
            profile(),
            &identity(),
            NonZeroU64::new(0x24000000).unwrap(),
            architectures.get_or_create(key()).unwrap(),
        )
        .unwrap_or_else(|_| panic!("parent"));
        parent
            .attach_system_os(sys.reference().unwrap().logical_base())
            .unwrap();
        for (options, kind) in [
            (c"", 0),
            (c"RMAcrUseCeForShadowCopy=0", 1),
            (c"RMAcrUseCeForShadowCopy=1", 2),
            (c"RMAcrUseCeForShadowCopy=256", 1),
        ] {
            fixture_registry_options(options.as_ptr());
            let mut registry = registry::LinuxRegistry::open(&parent, sys.reference().unwrap())
                .unwrap_or_else(|_| panic!("registry"));
            let result = wpr_policy::CpuShadowPolicy::read(&mut registry, &parent);
            match kind {
                0 => assert!(matches!(
                    result,
                    Err(wpr_policy::Error::NeedsCompleteRegistry(_))
                )),
                1 => {
                    let policy = result.unwrap();
                    assert_eq!(policy.value() as u8, 0);
                    policy.validate().unwrap();
                }
                _ => assert!(matches!(
                    result,
                    Err(wpr_policy::Error::CopyEngineRequired(1))
                )),
            }
            assert_eq!(registry.executed_reads(), 1);
            assert_eq!(registry.last_base_status(), None);
            registry.close().unwrap();
        }
        fixture_registry_options(core::ptr::null());
        parent.close().unwrap();
        sys.close().unwrap();
        architectures.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}
