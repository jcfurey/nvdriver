#![allow(dead_code)]
#[path = "../../src/nvidia/kernel/mmu_init.rs"]
mod mmu_init;
#[path = "../../src/nvidia/kernel/pf_software.rs"]
mod pf_software;
#[path = "../../src/nvidia/kernel/registry.rs"]
mod registry;
#[path = "../../src/nvidia/kernel/rm_device_controls.rs"]
mod rm_device_controls;
#[path = "../../src/nvidia/kernel/system_os.rs"]
mod system_os;
#[path = "../../src/nvidia/kernel/system_platform.rs"]
mod system_platform;
struct SuppressionStorage;
impl nv_rs_core::gpu::rom_cache::Storage for SuppressionStorage {
    type Buffer = Vec<u8>;
    fn allocate(&mut self, bytes: usize) -> Result<Self::Buffer, NvStatus> {
        Ok(vec![0; bytes])
    }
    fn free(&mut self, _: Self::Buffer) {}
}
use core::num::NonZeroU64;
use nv_rs_abi::NvStatus;
use nv_rs_core::{
    gpu::{
        gpu_arch::Key as ArchKey,
        pf_construct::{Identity, PciSelection, Profile},
    },
    mmu::init::{Key, Registry, RegistryRead},
};
unsafe extern "C" {
    fn fixture_process(value: bool);
    fn fixture_failure(value: u32);
    fn fixture_live() -> u32;
    fn fixture_registry_parameters(text: *const core::ffi::c_char);
    fn fixture_registry_allocations() -> u32;
    fn fixture_registry_failure(at: u32);
}
struct Nbsi {
    reads: u32,
    available: bool,
}
impl registry::NbsiRegistry for Nbsi {
    fn read_nbsi(&mut self, _: &pf_software::PfSoftware, _: Key) -> Result<RegistryRead, NvStatus> {
        self.reads += 1;
        if !self.available {
            Err(NvStatus(0x40))
        } else {
            Ok(RegistryRead {
                status: NvStatus(0x31),
                value: 0,
            })
        }
    }
}
#[test]
fn actual_linux_base_lookup_and_mandatory_nbsi_keep_source_status_and_owners() {
    unsafe {
        fixture_process(true);
        fixture_failure(0);
        fixture_registry_failure(0);
        let options =
            std::ffi::CString::new("RMFermiBigPageSize=0x20000;RmDisableMmuInvalidate=1").unwrap();
        fixture_registry_parameters(options.as_ptr());
        let mut arch =
            pf_software::ArchitectureRegistry::<1>::new(NonZeroU64::new(0x24030000).unwrap());
        let architecture = arch
            .get_or_create(ArchKey {
                architecture: 0x14,
                implementation: 0,
                hidrev: 0,
                tegra_type: 0,
            })
            .unwrap();
        let profile = Profile::from_normal_pci(&PciSelection {
            boot42: 0x14000000,
            boot4: 0,
            virtualization_8f020: None,
            linux_is_virtfn: false,
        })
        .unwrap();
        let identity = Identity {
            word_c9c: 2,
            word_ca8: 34,
            owner_9d0: architecture.logical_base().unwrap().get(),
            uuid: None,
        };
        let mut parent = pf_software::PfSoftware::construct_with_architecture(
            profile,
            &identity,
            NonZeroU64::new(0x24000000).unwrap(),
            architecture,
        )
        .unwrap_or_else(|_| panic!("PF"));
        let mut sys = system_os::SystemOs::construct(NonZeroU64::new(0x60000000).unwrap()).unwrap();
        let reference = sys.reference().unwrap();
        parent.attach_system_os(reference.logical_base()).unwrap();
        let mut base = registry::LinuxRegistry::open(&parent, reference)
            .unwrap_or_else(|_| panic!("registry"));
        assert!(fixture_registry_allocations() > 0);
        assert_eq!(sys.close(), Err(-16));
        {
            let mut bytes = [0xa5; 32];
            let mut length = 32;
            assert_eq!(
                base.read_string_base(&parent, c"SuppressClassList", &mut bytes, &mut length),
                Ok(NvStatus(0xffff))
            );
            assert_eq!(length, 0);
            assert_eq!(bytes[0], 0);
            assert_eq!(bytes[1], 0xa5);
            let mut missing = registry::CompleteStringRegistry::new(&mut base, &parent, None);
            length = 32;
            assert_eq!(
                missing.read(c"SuppressClassList", &mut bytes, &mut length),
                Err(NvStatus::NOT_SUPPORTED)
            );
        }
        base.write_string(&parent, false, c"SuppressClassList", b"c36f 2080\0")
            .unwrap();
        {
            let mut bytes = [0xa5; 32];
            let mut length = 32;
            let mut complete = registry::CompleteStringRegistry::new(&mut base, &parent, None);
            assert_eq!(
                complete.read(c"SUPPRESSCLASSLIST", &mut bytes, &mut length),
                Ok(NvStatus::OK)
            );
            assert_eq!(length, 10);
            assert_eq!(&bytes[..10], b"c36f 2080\0");
            let mut suppression = rm_device_controls::Suppression::new(SuppressionStorage);
            suppression
                .initialize(|bytes, length| complete.read(c"SuppressClassList", bytes, length))
                .unwrap();
            assert_eq!(suppression.values().unwrap(), [0xc36f, 0x2080]);
            let rows = [
                rm_device_controls::ClassEntry {
                    class: 0x80,
                    engine: 1,
                },
                rm_device_controls::ClassEntry {
                    class: 0xc36f,
                    engine: 2,
                },
            ];
            let mut output = [0xa5; 804];
            assert_eq!(
                rm_device_controls::class_list_v2(
                    &mut output,
                    rm_device_controls::ClassState {
                        rows: &rows,
                        suppressed: suppression.values().unwrap()
                    },
                    true
                ),
                NvStatus::OK
            );
            assert_eq!(&output[..8], &[1, 0, 0, 0, 0x80, 0, 0, 0]);
            assert_eq!(output[8], 0xa5);
        }
        let got = base.read_base(&parent, Key::FermiBigPageSize).unwrap();
        assert_eq!(got.status, NvStatus::OK);
        assert_eq!(got.value, 131072);
        let got = base.read_base(&parent, Key::DisableFaultBuffer).unwrap();
        assert_eq!(got.status, NvStatus(0xffff));
        {
            let mut base_only = registry::CompleteRegistry::new(&mut base, &parent, None);
            assert_eq!(base_only.read(Key::FermiBigPageSize).unwrap().value, 131072);
            assert!(base_only.read(Key::DisableFaultBuffer).is_err());
            assert!(base_only.missing_nbsi());
        }
        let mut nbsi = Nbsi {
            reads: 0,
            available: false,
        };
        {
            let mut complete = registry::CompleteRegistry::new(&mut base, &parent, Some(&mut nbsi));
            assert_eq!(complete.read(Key::FermiBigPageSize).unwrap().value, 131072);
        }
        assert_eq!(nbsi.reads, 0);
        {
            let mut complete = registry::CompleteRegistry::new(&mut base, &parent, Some(&mut nbsi));
            assert!(complete.read(Key::DisableFaultBuffer).is_err());
        }
        assert_eq!(nbsi.reads, 1);
        nbsi.available = true;
        {
            let mut complete = registry::CompleteRegistry::new(&mut base, &parent, Some(&mut nbsi));
            assert_eq!(
                complete.read(Key::DisableFaultBuffer).unwrap().status,
                NvStatus(0x31)
            );
        }
        fixture_process(false);
        {
            let mut complete = registry::CompleteRegistry::new(&mut base, &parent, None);
            assert!(matches!(
                complete.read(Key::FermiBigPageSize),
                Err(NvStatus(0x40))
            ));
            assert_eq!(
                complete.last_base_error(),
                Some(registry::Error::Backend(-11))
            );
            assert!(!complete.missing_nbsi());
        }
        assert!(base.close().is_err());
        assert!(fixture_registry_allocations() > 0);
        assert_eq!(sys.close(), Err(-11));
        fixture_process(true);
        base.close().unwrap();
        assert_eq!(fixture_registry_allocations(), 0);
        let mut mmu = mmu_init::MmuInitialization::prepare_prefix(&parent).unwrap();
        mmu.attach_system_os(&parent, sys.reference().unwrap())
            .unwrap_or_else(|_| panic!("SYS link"));
        let base = registry::LinuxRegistry::open(&parent, sys.reference().unwrap())
            .unwrap_or_else(|_| panic!("base"));
        mmu.attach_registry(&parent, base)
            .unwrap_or_else(|_| panic!("registry link"));
        assert_eq!(
            mmu.configure_registry(&parent, None),
            Err(mmu_init::Error::Missing(
                mmu_init::Dependency::NbsiRegistryOwner
            ))
        );
        assert_eq!(
            mmu.registry_status(),
            Some((Key::DisablePerAddressSpaceBigPage, NvStatus(0xffff)))
        );
        assert_eq!(mmu.configured_big_page(), None);
        fixture_process(false);
        assert!(mmu.close().is_err());
        assert!(fixture_registry_allocations() > 0);
        fixture_process(true);
        mmu.close().unwrap();
        assert_eq!(fixture_registry_allocations(), 0);
        let mut platform =
            system_platform::SystemPlatform::construct(NonZeroU64::new(0x61000000).unwrap())
                .unwrap();
        let mut nbsi = platform.reference().unwrap();
        assert_eq!(platform.close(), Err(-16));
        let mut mmu = mmu_init::MmuInitialization::prepare_prefix(&parent).unwrap();
        mmu.attach_system_os(&parent, sys.reference().unwrap())
            .unwrap_or_else(|_| panic!("OS"));
        let base = registry::LinuxRegistry::open(&parent, sys.reference().unwrap())
            .unwrap_or_else(|_| panic!("base"));
        mmu.attach_registry(&parent, base)
            .unwrap_or_else(|_| panic!("base attachment"));
        mmu.configure_registry(&parent, Some(&mut nbsi)).unwrap();
        assert_eq!(
            mmu.blocked(),
            Some(mmu_init::Dependency::MemoryManagerOwner)
        );
        assert_eq!(mmu.configured_big_page(), None);
        assert_eq!(mmu.phase(), nv_rs_core::mmu::init::Phase::Configured);
        {
            let mut bytes = [0xa5; 16];
            let mut length = 16;
            assert_eq!(
                registry::NbsiStringRegistry::read_string_nbsi(
                    &mut nbsi,
                    &parent,
                    c"SuppressClassList",
                    &mut bytes,
                    &mut length
                ),
                Ok(NvStatus::NOT_SUPPORTED)
            );
            assert_eq!(length, 16);
            assert_eq!(bytes, [0xa5; 16]);
        }
        {
            let mut base = registry::LinuxRegistry::open(&parent, sys.reference().unwrap())
                .unwrap_or_else(|_| panic!("string base"));
            let mut complete =
                registry::CompleteStringRegistry::new(&mut base, &parent, Some(&mut nbsi));
            let mut suppression = rm_device_controls::Suppression::new(SuppressionStorage);
            suppression
                .initialize(|bytes, length| complete.read(c"SuppressClassList", bytes, length))
                .unwrap();
            assert!(suppression.initialized());
            assert_eq!(suppression.values().unwrap(), []);
            base.close().unwrap();
        }
        platform
            .begin_table_initialization(identity.word_c9c)
            .unwrap();
        assert!(
            registry::NbsiRegistry::read_nbsi(&mut nbsi, &parent, Key::FermiBigPageSize).is_err()
        );
        {
            let mut bytes = [0xa5; 16];
            let mut length = 16;
            assert_eq!(
                registry::NbsiStringRegistry::read_string_nbsi(
                    &mut nbsi,
                    &parent,
                    c"SuppressClassList",
                    &mut bytes,
                    &mut length
                ),
                Err(NvStatus(0x40))
            );
            assert_eq!(length, 16);
            assert_eq!(bytes, [0xa5; 16]);
        }
        mmu.close().unwrap();
        drop(nbsi);
        platform.close().unwrap();
        assert_eq!(fixture_registry_allocations(), 0);
        // All individual C allocation-failure boundaries must unwind the open copy.
        for fail in 1..=8 {
            fixture_registry_failure(fail);
            let reference = sys.reference().unwrap();
            match registry::LinuxRegistry::open(&parent, reference) {
                Ok(mut owner) => owner.close().unwrap(),
                Err(mut failure) => failure.owner.close().unwrap(),
            }
            assert_eq!(fixture_registry_allocations(), 0);
        }
        fixture_registry_failure(0);
        fixture_registry_parameters(core::ptr::null());
        parent.close().unwrap();
        sys.close().unwrap();
        arch.close().unwrap();
        assert_eq!(fixture_live(), 0);
    }
}

#[test]
fn original_string_wrapper_uses_constructed_leaf_without_dword_pm_rejection() {
    mod vectors {
        include!("../../src/nvidia/kernel/registry_string_vectors.rs");
    }
    let mut image = [0xa5; nv_rs_core::mmu::nbsi_prefix::BYTES];
    nv_rs_core::mmu::nbsi_prefix::initialize(&mut image);
    for &(key, index, _pm, _length, status) in vectors::STRING_READS {
        let got = nv_rs_core::mmu::nbsi_prefix::read_initial(&image, index, false, key.as_bytes())
            .unwrap();
        assert_eq!(got.status, NvStatus(status));
    }
}
