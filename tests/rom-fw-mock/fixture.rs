#[path = "../../src/nvidia/kernel/clock.rs"]
#[allow(dead_code)]
mod clock;
#[path = "../../src/nvidia/kernel/dma.rs"]
#[allow(dead_code)]
mod dma;
#[path = "../../src/nvidia/kernel/fifo.rs"]
#[allow(dead_code)]
mod fifo;
#[path = "../../src/nvidia/kernel/fifo_ids.rs"]
#[allow(dead_code)]
mod fifo_ids;
#[path = "../../src/nvidia/kernel/fifo_init.rs"]
#[allow(dead_code)]
mod fifo_init;
#[path = "../../src/nvidia/kernel/fifo_memory.rs"]
#[allow(dead_code)]
mod fifo_memory;
#[path = "../../src/nvidia/kernel/fifo_methods.rs"]
#[allow(dead_code)]
mod fifo_methods;
#[path = "fifo_methods.rs"]
mod fifo_methods_test;
#[path = "../../src/nvidia/kernel/fifo_ramfc.rs"]
#[allow(dead_code)]
mod fifo_ramfc;
#[path = "../../src/nvidia/kernel/fifo_reset.rs"]
#[allow(dead_code)]
mod fifo_reset;
#[path = "fifo.rs"]
mod fifo_test;
#[path = "../../src/nvidia/kernel/gpu.rs"]
#[allow(dead_code)]
mod gpu;
#[path = "../../src/nvidia/kernel/instance.rs"]
#[allow(dead_code)]
mod instance;
#[path = "../../src/nvidia/kernel/native_channel.rs"]
#[allow(dead_code)]
mod native_channel;
#[path = "../../src/nvidia/kernel/native_program.rs"]
#[allow(dead_code)]
mod native_program;
#[path = "../../src/nvidia/kernel/page_tables.rs"]
#[allow(dead_code)]
mod page_tables;
#[path = "../../src/nvidia/kernel/pci.rs"]
#[allow(dead_code)]
mod pci;
#[path = "../../src/nvidia/kernel/timer.rs"]
#[allow(dead_code)]
mod timer;
#[path = "../../src/nvidia/kernel/rm_device_controls.rs"]
#[allow(dead_code)]
mod rm_device_controls;
#[path = "../../src/nvidia/kernel/rm_devices.rs"]
#[allow(dead_code)]
mod rm_devices;
#[path = "rm_devices.rs"]
mod rm_devices_test;
#[path = "../../src/nvidia/kernel/rom.rs"]
#[allow(dead_code)]
mod rom;
#[path = "../../src/nvidia/kernel/rom_acquire.rs"]
mod rom_acquire;
#[path = "../../src/nvidia/kernel/rom_cache.rs"]
mod rom_cache;
#[path = "../../src/nvidia/kernel/rom_source.rs"]
mod rom_source;
#[path = "../../src/nvidia/kernel/small_vm.rs"]
#[allow(dead_code)]
mod small_vm;
struct RegistryCalls {
    calls: usize,
    expected_bytes: usize,
}
impl nv_rs_core::gpu::rom_tail::RegistryObserver for RegistryCalls {
    fn called(&mut self, name: &'static [u8], bytes: &[u8], status: nv_rs_abi::NvStatus) {
        assert_eq!(status, nv_rs_abi::NvStatus::NOT_SUPPORTED);
        if self.calls == 0 {
            assert_eq!(name, b"vbios");
            assert_eq!(bytes.len(), self.expected_bytes);
        } else {
            assert_eq!(name, b"vbiosSource");
            assert_eq!(bytes, [3]);
        }
        self.calls += 1;
    }
}
struct DisplayInterface {
    reads: std::vec::Vec<u32>,
    failure: bool,
}
impl nv_rs_core::gpu::registers::RegisterIo for DisplayInterface {
    fn read32(&mut self, offset: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        self.reads.push(offset);
        if self.failure {
            return Err(nv_rs_abi::NvStatus(0x40));
        }
        match offset {
            0x625480 => Ok(0x100),
            0x610630 => Ok(7 << 16),
            _ => panic!("unexpected source register {offset:x}"),
        }
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), nv_rs_abi::NvStatus> {
        panic!("source cannot write")
    }
}
#[path = "../../src/nvidia/kernel/rom_fw.rs"]
#[allow(dead_code)]
mod rom_fw;
struct NoRegisters;
impl nv_rs_core::gpu::rom_transform::Registers for NoRegisters {
    fn read_selected(&mut self, _: u32) -> Result<u32, nv_rs_abi::NvStatus> {
        panic!("no register predicates");
    }
}
struct RemoveDuringRegistry {
    raw: *mut gpu::KernelGpu,
    calls: usize,
}
impl nv_rs_core::gpu::rom_tail::RegistryObserver for RemoveDuringRegistry {
    fn called(&mut self, _: &'static [u8], _: &[u8], status: nv_rs_abi::NvStatus) {
        assert_eq!(status, nv_rs_abi::NvStatus::NOT_SUPPORTED);
        if self.calls == 0 {
            unsafe {
                gpu::nv_rs_gpu_mark_removed(self.raw);
            }
        }
        self.calls += 1;
    }
}
use nv_rs_core::gpu::timeout;
#[path = "acpi_time.rs"]
mod acpi_time;
use core::{ffi::c_void, mem::MaybeUninit};
use nv_rs_core::gpu::RuntimeVariant;
use std::sync::atomic::{AtomicU32, Ordering};
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_pci_remove(pci: *mut c_void);
    fn fixture_module_pins() -> u32;
    fn fixture_rom_reset(failure: u32, allocation_failure: u32);
    fn fixture_rom_buffers() -> u32;
    fn fixture_rom_valid_image();
    fn fixture_rom_nvgi();
    fn fixture_rom_prom_mode(enabled: u32);
    fn fixture_rom_allocation_calls() -> u32;
    fn fixture_rom_reads() -> u32;
    fn fixture_fw_reset();
    fn fixture_rom_source(value: u32, error: u32);
    fn fixture_rom_source_reads() -> u32;
    fn fixture_rom_allocation_bounds() -> u32;
    fn fixture_fw_fail(stage: u32, count: u32);
    fn fixture_fw_pages() -> u32;
    fn fixture_fw_heap() -> u32;
    fn fixture_fw_uc() -> u32;
    fn fixture_fw_wb() -> u32;
    fn fixture_fw_audits() -> u32;
    fn fixture_fw_sync_cpu() -> u32;
    fn fixture_fw_sync_device() -> u32;
    fn fixture_fw_compare(source: *const u8, bytes: u32) -> u32;
    fn fixture_fw_c_checks() -> u32;
    fn fixture_acpi_checks() -> u32;
    fn fixture_acpi_mode(mode: u32);
    fn fixture_acpi_calls() -> u32;
    fn fixture_acpi_live() -> u32;
}
static DESTROYED: AtomicU32 = AtomicU32::new(0);
static LOCKED: AtomicU32 = AtomicU32::new(0);
struct Owner {
    gpu: *mut MaybeUninit<gpu::KernelGpu>,
    pci: *mut c_void,
}
unsafe extern "C" fn destroy(raw: *mut c_void) {
    unsafe {
        let owner = Box::from_raw(raw.cast::<Owner>());
        assert_eq!(LOCKED.load(Ordering::Acquire), 0);
        assert_eq!(fixture_pci_close(owner.pci), 0);
        drop(Box::from_raw(owner.gpu));
        DESTROYED.fetch_add(1, Ordering::AcqRel);
    }
}
unsafe extern "C" fn retry(_: *mut c_void) {
    panic!("unexpected cleanup retry")
}
unsafe extern "C" fn lock(_: *mut c_void) -> i32 {
    assert_eq!(LOCKED.swap(1, Ordering::AcqRel), 0);
    0
}
unsafe extern "C" fn unlock(_: *mut c_void) {
    assert_eq!(LOCKED.swap(0, Ordering::AcqRel), 1);
}
unsafe fn prepare() -> (*mut c_void, *mut gpu::KernelGpu, gpu::GpuLease) {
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
        let gpu = storage.cast();
        assert_eq!(gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0), 0);
        (pci, gpu, gpu::GpuLease::acquire_pinned(gpu).unwrap())
    }
}

unsafe fn pipeline(lease: &gpu::GpuLease, pci: *mut c_void) -> rom_fw::Pipeline {
    unsafe {
        fixture_rom_reset(0, 0);
        fixture_rom_valid_image();
        let snapshot =
            rom::PromSnapshot::capture_selected_prom(lease, RuntimeVariant::PfMonolithic, 512)
                .unwrap();
        match rom_fw::Pipeline::prepare(snapshot, pci, 32, 4096) {
            Ok(owner) => owner,
            Err(failure) => panic!("prepare failed {}", failure.error),
        }
    }
}
unsafe fn close(mut owner: rom_fw::Pipeline) {
    unsafe {
        assert_eq!(owner.close(), Ok(()));
        drop(owner.into_candidate().ok().unwrap());
        assert_eq!(fixture_fw_pages(), 0);
        assert_eq!(fixture_fw_heap(), 0);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(LOCKED.load(Ordering::Acquire), 0);
        assert_eq!(fixture_module_pins(), 1);
    }
}
#[test]
fn actual_lease_and_c_adapter_contiguity_cache_dma_failure_and_removal() {
    unsafe {
        fixture_fw_reset();
        assert_eq!(fixture_rom_allocation_bounds(), 3);
        assert_eq!(fixture_fw_c_checks(), 43);
        assert_eq!(fixture_acpi_checks(), 13);
        fixture_fw_reset();
        let (pci, raw, lease) = prepare();
        rm_devices_test::check(&lease);
        fifo_test::check(&lease, pci);
        fifo_methods_test::check(&lease, pci);
        fifo_methods_test::check_native(&lease, pci);
        // Actual owning GPU operation guard + C MMIO bridge at selected1580.
        fixture_rom_source(1, 0);
        let mut source = nv_rs_core::gpu::rom_source::State::default();
        let mut interface = DisplayInterface {
            reads: std::vec::Vec::new(),
            failure: false,
        };
        assert_eq!(
            rom_source::initialize(
                &lease,
                RuntimeVariant::PfMonolithic,
                &mut source,
                Some(nv_rs_core::gpu::rom_source::Display {
                    disabled_190a: false,
                    child_1a70_present: true,
                    display_ip: 9,
                    interface: &mut interface
                })
            ),
            Ok(1)
        );
        assert_eq!((source.initialized_1728, source.gpu_929), (true, 1));
        assert_eq!(fixture_rom_source_reads(), 1);
        assert_eq!(interface.reads, [0x625480, 0x610630]);
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(LOCKED.load(Ordering::Acquire), 0);
        source.gpu_929 = 0xa5;
        assert_eq!(
            rom_source::initialize(
                &lease,
                RuntimeVariant::PfMonolithic,
                &mut source,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>
            ),
            Ok(0xa5)
        );
        assert_eq!(source.gpu_929, 1);
        assert_eq!(fixture_rom_source_reads(), 1);
        fixture_rom_source(1, 1);
        let mut source = nv_rs_core::gpu::rom_source::State::default();
        assert!(matches!(
            rom_source::initialize(
                &lease,
                RuntimeVariant::PfMonolithic,
                &mut source,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>
            ),
            Err(rom_source::Error::Stage(
                nv_rs_core::gpu::rom_source::Error::Register(_)
            ))
        ));
        assert_eq!(source, nv_rs_core::gpu::rom_source::State::default());
        fixture_rom_source(1, 0);
        let mut interface = DisplayInterface {
            reads: std::vec::Vec::new(),
            failure: true,
        };
        assert!(matches!(
            rom_source::initialize(
                &lease,
                RuntimeVariant::PfMonolithic,
                &mut source,
                Some(nv_rs_core::gpu::rom_source::Display {
                    disabled_190a: false,
                    child_1a70_present: true,
                    display_ip: 9,
                    interface: &mut interface
                })
            ),
            Err(rom_source::Error::Stage(
                nv_rs_core::gpu::rom_source::Error::Register(_)
            ))
        ));
        assert_eq!(source, nv_rs_core::gpu::rom_source::State::default());
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(LOCKED.load(Ordering::Acquire), 0);
        let mut owner = pipeline(&lease, pci);
        let expected = owner.candidate().unwrap().bytes().unwrap().to_vec();
        assert!(owner.candidate_mut().is_ok());
        let outcome = owner.copy_image(0).unwrap();
        assert_eq!(outcome.status.0, 0);
        assert!(outcome.copy_present && !outcome.cleanup_pending);
        let info = owner.info().unwrap();
        assert_eq!((info.bytes, info.allocated_bytes), (512, 4096));
        assert_eq!(
            (
                info.address_space,
                info.cpu_cache,
                info.physically_contiguous,
                info.tag,
                info.copied
            ),
            (1, 1, 1, 61, 1)
        );
        assert_eq!(
            fixture_fw_compare(expected.as_ptr(), expected.len() as u32),
            1
        );
        assert!(fixture_fw_audits() > 0);
        assert_eq!(
            (
                fixture_fw_uc(),
                fixture_fw_sync_cpu(),
                fixture_fw_sync_device()
            ),
            (1, 1, 1)
        );
        assert!(owner.candidate_mut().is_err());
        assert_eq!(owner.copy_image(0x30).unwrap().status.0, 0);
        assert_eq!(owner.info().unwrap(), info);
        fixture_fw_fail(4, 1);
        assert_eq!(owner.close(), Err(-16));
        assert_eq!(fixture_fw_pages(), 1);
        assert!(owner.info().is_err());
        let pending = owner.copy_image(0).unwrap();
        assert_eq!(pending.status.0, 0xffff);
        assert!(pending.cleanup_pending && !pending.copy_present);
        close(owner);
        assert_eq!(fixture_fw_wb(), 2);
        for failure in [1, 2, 3, 5, 6, 7] {
            fixture_fw_reset();
            let mut owner = pipeline(&lease, pci);
            fixture_fw_fail(failure, 1);
            let outcome = owner.copy_image(0).unwrap();
            assert_eq!(outcome.status.0, 0xffff, "failure stage {}", failure);
            assert!(!outcome.copy_present && !outcome.cleanup_pending);
            assert_eq!(fixture_fw_pages(), 0);
            close(owner);
        }
        fixture_fw_reset();
        let mut owner = pipeline(&lease, pci);
        fixture_fw_fail(2, 1);
        fixture_fw_fail(4, 1);
        let pending = owner.copy_image(0).unwrap();
        assert_eq!(pending.status.0, 0xffff);
        assert!(pending.cleanup_pending);
        assert_eq!(fixture_fw_pages(), 1);
        close(owner);
        fixture_fw_reset();
        let mut owner = pipeline(&lease, pci);
        assert_eq!(owner.copy_image(0x10).unwrap().status.0, 0);
        assert_eq!(owner.info().unwrap().cpu_cache, 0);
        assert_eq!(fixture_fw_uc(), 0);
        close(owner);
        assert_eq!(fixture_fw_wb(), 0);
        fixture_fw_reset();
        let mut owner = pipeline(&lease, pci);
        let unsupported = owner.copy_image(0x30).unwrap();
        assert_eq!(unsupported.status.0, 0xffff);
        assert!(!unsupported.copy_present && !unsupported.cleanup_pending);
        close(owner);
        // Actual supplied source acquisition cannot be replaced by a raw
        // buffer/winner flag. Only a completed original priority path yields
        // the private selected type accepted by the generic FW pipeline.
        fixture_fw_reset();
        fixture_rom_source(1, 0);
        fixture_rom_reset(0, 0);
        fixture_rom_valid_image();
        let input_owner =
            rom::PromSnapshot::capture_selected_prom(&lease, RuntimeVariant::PfMonolithic, 512)
                .unwrap();
        let supplied_bytes = input_owner.bytes().unwrap().to_vec();
        drop(input_owner);
        let policy = nv_rs_core::gpu::rom_acquire::Policy {
            pmu_present: true,
            packed_pci: 0x1db510de,
            ..Default::default()
        };
        let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
        let attempt = match rom_acquire::Attempt::supplied(
            &lease,
            RuntimeVariant::PfMonolithic,
            policy,
            &mut state,
            Some(&supplied_bytes),
            None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
        ) {
            Ok(v) => v,
            Err(e) => panic!(
                "supplied source failed {:?}, retained={}",
                e.error,
                e.owner.is_some()
            ),
        };
        assert_eq!(
            attempt.decision(),
            nv_rs_core::gpu::rom_acquire::Decision::Selected
        );
        assert_eq!(attempt.observed().replacement.unwrap().0, 0);
        assert_eq!(state.diagnostics[0], 3);
        assert_eq!(attempt.temporary_bytes().unwrap().unwrap(), supplied_bytes);
        assert_eq!(fixture_rom_buffers(), 1);
        let selected: rom_acquire::SuppliedCandidate = attempt.into_selected().ok().unwrap();
        assert_eq!(selected.source_id(), 3);
        assert_eq!(selected.capacity(), 0x80000);
        assert_eq!(selected.bytes().unwrap(), supplied_bytes);
        let mut owner = match rom_fw::Pipeline::prepare(selected, pci, 32, 4096) {
            Ok(v) => v,
            Err(e) => panic!("supplied FW prepare {}", e.error),
        };
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        let mut registry = RegistryCalls {
            calls: 0,
            expected_bytes: 512,
        };
        let outcome = owner
            .finish_selected_tail(
                RuntimeVariant::PfMonolithic,
                0x1db510de,
                false,
                &mut state.tail,
                &mut NoRegisters,
                nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                    source: 3,
                    observer: Some(&mut registry),
                },
                &mut cache,
                999,
                0,
            )
            .unwrap();
        assert_eq!(outcome.status.0, 0);
        assert_eq!(registry.calls, 2);
        assert!(outcome.published.is_some() && outcome.fw.unwrap().copy_present);
        assert!(owner.candidate().is_none());
        assert_eq!(fixture_rom_buffers(), 1); // actual max-sized source temp freed
        assert_eq!(
            fixture_fw_compare(
                cache.bytes(outcome.published.unwrap()).unwrap().as_ptr(),
                512
            ),
            1
        );
        assert_eq!(owner.close(), Ok(()));
        drop(owner);
        assert_eq!(cache.release(outcome.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        // Original prefix strip shrinks object length temporarily but the
        // tail restores the original supplied528bytes, including16zero bytes.
        let mut prefixed = vec![0; 16];
        prefixed[..4].copy_from_slice(&0x4947564eu32.to_le_bytes());
        prefixed[4..8].copy_from_slice(&0x80100u32.to_le_bytes());
        prefixed[12..16].copy_from_slice(&16u32.to_le_bytes());
        prefixed.extend_from_slice(&supplied_bytes);
        let mut prefix_state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
        let attempt = match rom_acquire::Attempt::supplied(
            &lease,
            RuntimeVariant::PfMonolithic,
            policy,
            &mut prefix_state,
            Some(&prefixed),
            None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
        ) {
            Ok(v) => v,
            Err(e) => panic!("NVGI source {:?} retained={}", e.error, e.owner.is_some()),
        };
        assert_eq!(
            attempt.decision(),
            nv_rs_core::gpu::rom_acquire::Decision::Selected
        );
        let selected = attempt.into_selected().ok().unwrap();
        assert_eq!(selected.bytes().unwrap().len(), 528);
        assert_eq!(&selected.bytes().unwrap()[512..], [0; 16]);
        let mut owner = match rom_fw::Pipeline::prepare(selected, pci, 32, 4096) {
            Ok(v) => v,
            Err(e) => panic!("NVGI prepare {}", e.error),
        };
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        let outcome = owner
            .finish_selected_tail(
                RuntimeVariant::PfMonolithic,
                0x1db510de,
                false,
                &mut prefix_state.tail,
                &mut NoRegisters,
                nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                    source: 3,
                    observer: None,
                },
                &mut cache,
                999,
                0,
            )
            .unwrap();
        assert_eq!(outcome.status.0, 0);
        assert_eq!(
            outcome.registry_status,
            Some([nv_rs_abi::NvStatus::NOT_SUPPORTED; 2])
        );
        assert_eq!(owner.info().unwrap().bytes, 528);
        assert_eq!(
            fixture_fw_compare(
                cache.bytes(outcome.published.unwrap()).unwrap().as_ptr(),
                528
            ),
            1
        );
        assert_eq!(
            &cache.bytes(outcome.published.unwrap()).unwrap()[512..],
            [0; 16]
        );
        assert_eq!(owner.close(), Ok(()));
        drop(owner);
        assert_eq!(cache.release(outcome.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        // CPUu32 storage is independent of the proven physicalFW subset.
        // Genuine >512KiB source reallocates and reaches cache; physicalFW
        // allocation fails explicitly and keeps its published cache owner.
        let mut large = supplied_bytes.clone();
        large.resize(0x80001, 0);
        large[0x80000] = 0x7b;
        let mut large_state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
        let attempt = match rom_acquire::Attempt::supplied(
            &lease,
            RuntimeVariant::PfMonolithic,
            policy,
            &mut large_state,
            Some(&large),
            None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
        ) {
            Ok(v) => v,
            Err(e) => panic!("large source {:?} retained={}", e.error, e.owner.is_some()),
        };
        assert_eq!(
            attempt.decision(),
            nv_rs_core::gpu::rom_acquire::Decision::Selected
        );
        let selected = attempt.into_selected().ok().unwrap();
        assert_eq!(selected.capacity(), 0x80001);
        assert_eq!(selected.bytes().unwrap(), large);
        assert_eq!(fixture_rom_buffers(), 1); // initial512KiBallocation freed
        let mut owner = match rom_fw::Pipeline::prepare(selected, pci, 32, 4096) {
            Ok(v) => v,
            Err(e) => panic!("large prepare {}", e.error),
        };
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        let mut registry = RegistryCalls {
            calls: 0,
            expected_bytes: 0x80001,
        };
        let outcome = owner
            .finish_selected_tail(
                RuntimeVariant::PfMonolithic,
                0x1db510de,
                false,
                &mut large_state.tail,
                &mut NoRegisters,
                nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                    source: 3,
                    observer: Some(&mut registry),
                },
                &mut cache,
                999,
                0,
            )
            .unwrap();
        assert_eq!(outcome.status.0, 0xffff);
        assert!(outcome.published.is_some());
        assert!(!outcome.fw.unwrap().copy_present);
        assert!(!outcome.fw.unwrap().cleanup_pending);
        assert_eq!(cache.bytes(outcome.published.unwrap()).unwrap(), large);
        assert_eq!(fixture_rom_buffers(), 1);
        assert!(owner.candidate().is_none());
        assert_eq!(fixture_fw_pages(), 0);
        assert_eq!(owner.close(), Ok(()));
        drop(owner);
        assert_eq!(cache.release(outcome.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
        let firmware_first = nv_rs_core::gpu::rom_acquire::Policy {
            platform_994: true,
            ..policy
        };
        let pending = match rom_acquire::Attempt::supplied(
            &lease,
            RuntimeVariant::PfMonolithic,
            firmware_first,
            &mut state,
            Some(&supplied_bytes),
            None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
        ) {
            Ok(v) => v,
            Err(e) => panic!(
                "pending source {:?}, retained={}",
                e.error,
                e.owner.is_some()
            ),
        };
        assert_eq!(
            pending.decision(),
            nv_rs_core::gpu::rom_acquire::Decision::Need(
                nv_rs_core::gpu::rom_acquire::Next::RegistryBlob
            )
        );
        assert!(pending.temporary_bytes().unwrap().unwrap().is_empty());
        let pending = pending.into_selected().err().unwrap();
        assert_eq!(fixture_rom_buffers(), 1);
        drop(pending);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        let mut invalid = supplied_bytes.clone();
        invalid[511] ^= 1;
        let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
        let pending = match rom_acquire::Attempt::supplied(
            &lease,
            RuntimeVariant::PfMonolithic,
            policy,
            &mut state,
            Some(&invalid),
            None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
        ) {
            Ok(v) => v,
            Err(e) => panic!(
                "invalid source {:?}, retained={}",
                e.error,
                e.owner.is_some()
            ),
        };
        assert_eq!(
            pending.decision(),
            nv_rs_core::gpu::rom_acquire::Decision::Need(
                nv_rs_core::gpu::rom_acquire::Next::Acpi {
                    supplied_fallback: true
                }
            )
        );
        assert_eq!(pending.observed().parse.unwrap().0, 0x25);
        assert!(!pending.observed().primary_visible);
        drop(pending.into_selected().err().unwrap());
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        // Cache source is a realglobalCache lookup+checksum+copy, not a
        // borrowed pointer promoted to a winner. Lookup itself gains no ref.
        for (cached_bytes, released_seed) in [
            (&supplied_bytes[..], false),
            (&large[..], false),
            (&supplied_bytes[..], true),
        ] {
            fixture_fw_reset();
            let checksum = cached_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .fold(0u32, |sum, b| sum.wrapping_add(u32::from_le_bytes(*b)));
            let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
            let seed = cache
                .handoff(cached_bytes, checksum, 999)
                .published
                .unwrap();
            if released_seed {
                assert_eq!(cache.release(seed).0, 0);
            }
            let initial_refs = u32::from(!released_seed);
            let mut cached_state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
            let mut attempt = match rom_acquire::Attempt::supplied(
                &lease,
                RuntimeVariant::PfMonolithic,
                policy,
                &mut cached_state,
                None,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
            ) {
                Ok(v) => v,
                Err(e) => panic!("cache attempt {:?} retained={}", e.error, e.owner.is_some()),
            };
            assert_eq!(
                attempt.decision(),
                nv_rs_core::gpu::rom_acquire::Decision::Need(
                    nv_rs_core::gpu::rom_acquire::Next::CacheLookup
                )
            );
            assert_eq!(
                attempt.resume_cache(&mut cached_state, &cache, 999),
                Ok(nv_rs_core::gpu::rom_acquire::Decision::Selected)
            );
            assert_eq!(
                attempt.observed().cache_lookup,
                Some(nv_rs_abi::NvStatus::OK)
            );
            assert_eq!(attempt.observed().cache_checksum_valid, Some(true));
            assert_eq!(attempt.observed().registry_query, None);
            assert_eq!(cache.references(seed).unwrap(), initial_refs);
            assert_eq!(cached_state.diagnostics[0], 4);
            assert_eq!(cached_state.diagnostics[0x5c], 0);
            let selected: rom_acquire::Candidate = attempt.into_selected().ok().unwrap();
            assert_eq!(selected.source_id(), 4);
            assert_eq!(selected.bytes().unwrap(), cached_bytes);
            let mut owner = match rom_fw::Pipeline::prepare(selected, pci, 32, 4096) {
                Ok(v) => v,
                Err(e) => panic!("cache prepare {}", e.error),
            };
            let outcome = owner
                .finish_selected_tail(
                    RuntimeVariant::PfMonolithic,
                    0x1db510de,
                    false,
                    &mut cached_state.tail,
                    &mut NoRegisters,
                    nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                        source: 4,
                        observer: None,
                    },
                    &mut cache,
                    999,
                    0,
                )
                .unwrap();
            assert_eq!(
                outcome.registry_status,
                Some([nv_rs_abi::NvStatus::NOT_SUPPORTED; 2])
            );
            assert_eq!(outcome.published, Some(seed));
            assert_eq!(cache.references(seed).unwrap(), initial_refs + 1);
            assert_eq!(cache.bytes(seed).unwrap(), cached_bytes);
            assert!(owner.candidate().is_none());
            assert_eq!(fixture_rom_buffers(), 1);
            if cached_bytes.len() <= 0x80000 {
                assert_eq!(outcome.status.0, 0);
                assert!(outcome.fw.unwrap().copy_present);
                assert_eq!(
                    fixture_fw_compare(cached_bytes.as_ptr(), cached_bytes.len() as u32),
                    1
                );
            } else {
                assert_eq!(outcome.status.0, 0xffff);
                assert!(!outcome.fw.unwrap().copy_present);
                assert_eq!(fixture_fw_pages(), 0);
            }
            assert_eq!(owner.close(), Ok(()));
            drop(owner);
            assert_eq!(cache.release(seed).0, 0);
            assert_eq!(cache.references(seed).unwrap(), initial_refs);
            if !released_seed {
                assert_eq!(cache.release(seed).0, 0);
            }
            drop(cache);
            assert_eq!(fixture_rom_buffers(), 0);
            assert_eq!(fixture_module_pins(), 1);
        }
        for bad_checksum in [false, true] {
            let checksum = supplied_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .fold(0u32, |sum, b| sum.wrapping_add(u32::from_le_bytes(*b)));
            let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
            let seed = cache
                .handoff(
                    &supplied_bytes,
                    checksum.wrapping_add(u32::from(bad_checksum)),
                    999,
                )
                .published
                .unwrap();
            let mut cached_state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
            let cache_policy = nv_rs_core::gpu::rom_acquire::Policy {
                skip_prom_6bdd: !bad_checksum,
                ..policy
            };
            let mut attempt = match rom_acquire::Attempt::supplied(
                &lease,
                RuntimeVariant::PfMonolithic,
                cache_policy,
                &mut cached_state,
                None,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
            ) {
                Ok(v) => v,
                Err(e) => panic!(
                    "cache negative {:?} retained={}",
                    e.error,
                    e.owner.is_some()
                ),
            };
            let next = if bad_checksum {
                nv_rs_core::gpu::rom_acquire::Next::Prom
            } else {
                nv_rs_core::gpu::rom_acquire::Next::Acpi {
                    supplied_fallback: false,
                }
            };
            assert_eq!(
                attempt.resume_cache(
                    &mut cached_state,
                    &cache,
                    if bad_checksum { 999 } else { 123 }
                ),
                Ok(nv_rs_core::gpu::rom_acquire::Decision::Need(next))
            );
            assert_eq!(
                attempt.observed().registry_query,
                Some(nv_rs_abi::NvStatus::NOT_SUPPORTED)
            );
            assert_eq!(
                cached_state.diagnostics[0x5c],
                if bad_checksum { 0x27 } else { 0x30 }
            );
            assert_eq!(cached_state.diagnostics[0], 0);
            assert_eq!(cache.references(seed).unwrap(), 1);
            assert!(attempt.temporary_bytes().unwrap().unwrap().is_empty());
            drop(attempt.into_selected().err().unwrap());
            assert_eq!(cache.release(seed).0, 0);
            drop(cache);
            assert_eq!(fixture_rom_buffers(), 0);
            assert_eq!(fixture_module_pins(), 1);
        }
        // Actual _ROM provider and complete candidate assembly under one
        // same-GPU operation guard; missing _ROM resumes deferred PROM.
        for mode in [0, 1] {
            fixture_rom_reset(0, 0);
            fixture_fw_reset();
            fixture_rom_valid_image();
            fixture_acpi_mode(mode);
            let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
            let mut attempt = match rom_acquire::Attempt::supplied(
                &lease,
                RuntimeVariant::PfMonolithic,
                nv_rs_core::gpu::rom_acquire::Policy {
                    skip_prom_6bdd: true,
                    ..policy
                },
                &mut state,
                None,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
            ) {
                Ok(v) => v,
                Err(e) => panic!("ACPI start {:?}", e.error),
            };
            let mut session = acpi_time::session(false);
            let mut time = acpi_time::NoClockPolicy { reset: false };
            assert_eq!(
                attempt.resume_acpi(pci, &mut state, &mut session, &mut time),
                Err(rom_acquire::Error::Stage(
                    nv_rs_core::gpu::rom_acquire::Error::InvalidContinuation
                ))
            );
            let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
            assert_eq!(
                attempt.resume_cache(&mut state, &cache, 999),
                Ok(nv_rs_core::gpu::rom_acquire::Decision::Need(
                    nv_rs_core::gpu::rom_acquire::Next::Acpi {
                        supplied_fallback: false
                    }
                ))
            );
            assert_eq!(
                attempt.resume_acpi(pci, &mut state, &mut session, &mut time),
                Ok(if mode == 0 {
                    nv_rs_core::gpu::rom_acquire::Decision::Need(
                        nv_rs_core::gpu::rom_acquire::Next::Prom,
                    )
                } else {
                    nv_rs_core::gpu::rom_acquire::Decision::Selected
                })
            );
            assert_eq!(fixture_acpi_live(), 0);
            assert_eq!(LOCKED.load(Ordering::Acquire), 0);
            if mode == 0 {
                assert_eq!(fixture_acpi_calls(), 0);
                fixture_rom_prom_mode(1);
                assert_eq!(
                    attempt.resume_prom(&mut state, false),
                    Ok(nv_rs_core::gpu::rom_acquire::Decision::Selected)
                );
                assert_eq!(attempt.observed().replacement, None);
                fixture_rom_prom_mode(0);
                let candidate = match attempt.into_selected() {
                    Ok(v) => v,
                    Err(_) => panic!("deferred PROM selection"),
                };
                assert_eq!(candidate.source_id(), 7);
                drop(candidate);
            } else {
                assert_eq!(fixture_acpi_calls(), 128);
                let candidate = match attempt.into_selected() {
                    Ok(v) => v,
                    Err(_) => panic!("ACPI selection"),
                };
                assert_eq!(candidate.source_id(), 6);
                assert_eq!(candidate.bytes().unwrap().len(), 0x80000);
                assert!(candidate.bytes().unwrap()[512..].iter().all(|b| *b == 0xff));
                let mut owner = match rom_fw::Pipeline::prepare(candidate, pci, 32, 4096) {
                    Ok(v) => v,
                    Err(e) => panic!("ACPI FW {}", e.error),
                };
                let outcome = owner
                    .finish_selected_tail(
                        RuntimeVariant::PfMonolithic,
                        0x1db510de,
                        false,
                        &mut state.tail,
                        &mut NoRegisters,
                        nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                            source: 6,
                            observer: None,
                        },
                        &mut cache,
                        999,
                        0,
                    )
                    .unwrap();
                assert_eq!(outcome.status.0, 0);
                assert!(outcome.fw.unwrap().copy_present);
                assert!(owner.candidate().is_none());
                assert_eq!(
                    fixture_fw_compare(
                        cache.bytes(outcome.published.unwrap()).unwrap().as_ptr(),
                        0x80000
                    ),
                    1
                );
                assert_eq!(owner.close(), Ok(()));
                drop(owner);
                assert_eq!(cache.release(outcome.published.unwrap()).0, 0);
            }
            drop(cache);
            assert_eq!(fixture_rom_buffers(), 0);
            assert_eq!(fixture_module_pins(), 1);
        }
        // Cold-source acquisition uses the same constructor allocation and
        // actual owning GPU operation guard; no standalone snapshot can win.
        for (prefixed, bypass) in [(false, false), (true, false), (false, true)] {
            fixture_rom_reset(0, 0);
            fixture_fw_reset();
            fixture_rom_valid_image();
            if prefixed {
                fixture_rom_nvgi();
            }
            fixture_rom_prom_mode(1);
            let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
            let mut attempt = match rom_acquire::Attempt::supplied(
                &lease,
                RuntimeVariant::PfMonolithic,
                policy,
                &mut state,
                None,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
            ) {
                Ok(v) => v,
                Err(e) => panic!("PROM start {:?}", e.error),
            };
            let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
            assert_eq!(
                attempt.resume_prom(&mut state, false),
                Err(rom_acquire::Error::Stage(
                    nv_rs_core::gpu::rom_acquire::Error::InvalidContinuation
                ))
            );
            assert_eq!(fixture_rom_reads(), 0);
            assert_eq!(
                attempt.resume_cache(&mut state, &cache, 999),
                Ok(nv_rs_core::gpu::rom_acquire::Decision::Need(
                    nv_rs_core::gpu::rom_acquire::Next::Prom
                ))
            );
            let allocations = fixture_rom_allocation_calls();
            assert_eq!(
                attempt.resume_prom(&mut state, bypass),
                Ok(nv_rs_core::gpu::rom_acquire::Decision::Selected)
            );
            assert_eq!(fixture_rom_allocation_calls(), allocations);
            assert_eq!(fixture_rom_buffers(), 1);
            assert_eq!(LOCKED.load(Ordering::Acquire), 0);
            assert_eq!(attempt.observed().prom_parse, Some(nv_rs_abi::NvStatus::OK));
            assert_eq!(
                attempt.observed().prom_validation,
                Some(nv_rs_abi::NvStatus::OK)
            );
            assert_eq!(state.diagnostics[0], 7);
            let candidate = match attempt.into_selected() {
                Ok(v) => v,
                Err(_) => panic!("PROM must be selected"),
            };
            assert_eq!(candidate.source_id(), 7);
            assert_eq!(candidate.capacity(), 0x80000);
            let expected_bytes = if bypass { 0x80000 } else { 512 };
            assert_eq!(candidate.bytes().unwrap().len(), expected_bytes);
            let mut owner = match rom_fw::Pipeline::prepare(candidate, pci, 32, 4096) {
                Ok(v) => v,
                Err(e) => panic!("PROM FW {}", e.error),
            };
            let outcome = owner
                .finish_selected_tail(
                    RuntimeVariant::PfMonolithic,
                    0x1db510de,
                    false,
                    &mut state.tail,
                    &mut NoRegisters,
                    nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                        source: 7,
                        observer: None,
                    },
                    &mut cache,
                    999,
                    0,
                )
                .unwrap();
            assert_eq!(outcome.status.0, 0);
            assert!(outcome.fw.unwrap().copy_present);
            assert!(owner.candidate().is_none());
            assert_eq!(
                fixture_fw_compare(
                    cache.bytes(outcome.published.unwrap()).unwrap().as_ptr(),
                    expected_bytes as u32
                ),
                1
            );
            assert_eq!(owner.close(), Ok(()));
            drop(owner);
            assert_eq!(cache.release(outcome.published.unwrap()).0, 0);
            drop(cache);
            assert_eq!(fixture_rom_buffers(), 0);
            assert_eq!(fixture_module_pins(), 1);
            fixture_rom_prom_mode(0);
        }
        // Failure at the first metadata read or inside the raw copy retains
        // the original allocation/lease and can never mint Selected.
        for failure in [1, 180] {
            fixture_rom_reset(failure, 0);
            fixture_rom_valid_image();
            fixture_rom_prom_mode(1);
            let mut state = nv_rs_core::gpu::rom_acquire::State::<8>::default();
            let mut attempt = match rom_acquire::Attempt::supplied(
                &lease,
                RuntimeVariant::PfMonolithic,
                policy,
                &mut state,
                None,
                None::<nv_rs_core::gpu::rom_source::Display<DisplayInterface>>,
            ) {
                Ok(v) => v,
                Err(e) => panic!("PROM fault start {:?}", e.error),
            };
            let cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
            attempt.resume_cache(&mut state, &cache, 999).unwrap();
            assert!(matches!(
                attempt.resume_prom(&mut state, false),
                Err(rom_acquire::Error::Stage(
                    nv_rs_core::gpu::rom_acquire::Error::Prom(
                        nv_rs_core::gpu::rom_prom::Error::Io(_)
                    )
                ))
            ));
            assert_eq!(fixture_rom_buffers(), 1);
            assert_eq!(fixture_rom_reads(), failure);
            assert_eq!(LOCKED.load(Ordering::Acquire), 0);
            assert!(attempt.into_selected().is_err());
            assert_eq!(fixture_rom_buffers(), 0);
            assert_eq!(fixture_module_pins(), 1);
            fixture_rom_prom_mode(0);
        }
        // Complete constructor tail uses actual cache allocation and FW C
        // services, then frees the temporary before the final FW owner closes.
        fixture_fw_reset();
        let mut owner = pipeline(&lease, pci);
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        let mut state = nv_rs_core::gpu::rom_tail::State::<8>::default();
        let tail = owner
            .finish_selected_tail(
                RuntimeVariant::PfMonolithic,
                0x1db510de,
                false,
                &mut state,
                &mut NoRegisters,
                nv_rs_core::gpu::rom_tail::Registry::PlatformManaged,
                &mut cache,
                999,
                0,
            )
            .unwrap();
        assert_eq!(tail.status.0, 0);
        assert_eq!(tail.transform_status.unwrap().0, 0xffff);
        assert!(tail.published.is_some() && tail.fw.unwrap().copy_present);
        assert!(owner.candidate().is_none());
        assert_eq!(fixture_rom_buffers(), 1); // cache only, temporary freed
        assert_eq!(owner.info().unwrap().bytes, 512);
        assert_eq!(
            fixture_fw_compare(cache.bytes(tail.published.unwrap()).unwrap().as_ptr(), 512),
            1
        );
        fixture_fw_fail(4, 1);
        assert_eq!(owner.close(), Err(-16));
        assert!(fixture_module_pins() > 1);
        assert_eq!(fixture_fw_pages(), 1);
        assert_eq!(owner.close(), Ok(()));
        assert!(owner.into_candidate().is_err()); // consumed original temporary
        assert_eq!(cache.release(tail.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        fixture_fw_reset();
        let mut owner = pipeline(&lease, pci);
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        for key in 1..=32 {
            assert_eq!(cache.handoff(&[0; 8], 0, key).status.0, 0);
        }
        let mut state = nv_rs_core::gpu::rom_tail::State::<8>::default();
        let tail = owner
            .finish_selected_tail(
                RuntimeVariant::PfMonolithic,
                0x1db510de,
                false,
                &mut state,
                &mut NoRegisters,
                nv_rs_core::gpu::rom_tail::Registry::PlatformManaged,
                &mut cache,
                999,
                0,
            )
            .unwrap();
        assert_eq!(tail.status.0, 0x1a);
        assert!(tail.published.is_some() && tail.fw.is_none());
        assert_eq!(cache.count(), 2);
        assert_eq!(cache.owner_count(), 32);
        assert_eq!(cache.references(tail.published.unwrap()).unwrap(), 1);
        assert_eq!(fixture_rom_buffers(), 2); // both cache entries, no temporary
        assert!(owner.candidate().is_none());
        assert_eq!(fixture_fw_pages(), 0);
        assert_eq!(owner.close(), Ok(()));
        drop(owner);
        assert_eq!(cache.release(tail.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(fixture_module_pins(), 1);
        fixture_fw_reset();
        fixture_rom_reset(0, 0);
        fixture_rom_valid_image();
        let snapshot =
            rom::PromSnapshot::capture_selected_prom(&lease, RuntimeVariant::PfMonolithic, 512)
                .unwrap();
        let foreign = fixture_pci_create();
        let mut failure = rom_fw::Pipeline::prepare(snapshot, foreign, 32, 4096)
            .err()
            .unwrap();
        assert_eq!(failure.error, -22);
        assert_eq!(failure.owner.close(), Ok(()));
        drop(failure.owner.into_candidate().ok().unwrap());
        assert_eq!(fixture_pci_close(foreign), 0);
        assert_eq!(fixture_fw_heap(), 0);
        let mut owner = pipeline(&lease, pci);
        let mut cache = nv_rs_core::gpu::rom_cache::Cache::new(rom_cache::LinuxRomStorage);
        let mut state = nv_rs_core::gpu::rom_tail::State::<8>::default();
        let mut removing = RemoveDuringRegistry { raw, calls: 0 };
        let tail = match owner.finish_selected_tail(
            RuntimeVariant::PfMonolithic,
            0x1db510de,
            false,
            &mut state,
            &mut NoRegisters,
            nv_rs_core::gpu::rom_tail::Registry::ShippedLinux {
                source: 7,
                observer: Some(&mut removing),
            },
            &mut cache,
            999,
            0,
        ) {
            Err(rom_fw::FinishError::Removed { error, outcome }) => {
                assert_eq!(error, -19);
                outcome
            }
            other => panic!("expected removal with retained effects, got {other:?}"),
        };
        assert_eq!(removing.calls, 2);
        assert_eq!(tail.status.0, 0);
        assert!(tail.published.is_some() && tail.fw.unwrap().copy_present);
        assert!(owner.candidate().is_none());
        assert_eq!(fixture_fw_pages(), 1);
        fixture_pci_remove(pci);
        gpu::nv_rs_gpu_release_driver(raw);
        assert_eq!(owner.info(), Err(-19));
        assert!(matches!(owner.copy_image(0), Err(-19)));
        assert_eq!(DESTROYED.load(Ordering::Acquire), 0);
        assert_eq!(owner.close(), Ok(()));
        drop(owner);
        assert_eq!(fixture_fw_pages(), 0);
        assert_eq!(cache.release(tail.published.unwrap()).0, 0);
        drop(cache);
        assert_eq!(fixture_rom_buffers(), 0);
        assert_eq!(DESTROYED.load(Ordering::Acquire), 0);
        drop(lease);
        assert_eq!(DESTROYED.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 0);
    }
}
