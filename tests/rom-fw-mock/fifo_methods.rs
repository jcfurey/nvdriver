//! BAR2 insertion is an explicit semantic model here; only backing/lease/DMA
//! operations execute the real Rust/C adapters. No hardware root is installed.
use crate::{
    fifo_methods::{self, Bar2Mapper, MapAttempt, MethodBuffers},
    gpu::GpuLease,
};
use core::ffi::c_void;
use nv_rs_abi::NvStatus;
use nv_rs_core::dma::DeviceMapping;
use std::{cell::RefCell, rc::Rc};
unsafe extern "C" {
    fn fixture_pci_create() -> *mut c_void;
    fn fixture_pci_close(pci: *mut c_void) -> i32;
    fn fixture_fifo_restore_pci(pci: *mut c_void);
    fn fixture_live_dma() -> u32;
    fn fixture_module_pins() -> u32;
}

struct ForeignOwner {
    gpu: *mut core::mem::MaybeUninit<crate::gpu::KernelGpu>,
    pci: *mut c_void,
    locked: std::sync::atomic::AtomicBool,
    done: *const std::sync::atomic::AtomicU32,
}
unsafe extern "C" fn foreign_destroy(context: *mut c_void) {
    unsafe {
        let owner = Box::from_raw(context.cast::<ForeignOwner>());
        assert!(!owner.locked.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(fixture_pci_close(owner.pci), 0);
        drop(Box::from_raw(owner.gpu));
        (*owner.done).fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}
unsafe extern "C" fn foreign_retry(_: *mut c_void) {
    unsafe {
        panic!("unexpected foreign cleanup retry");
    }
}
unsafe extern "C" fn foreign_lock(context: *mut c_void) -> i32 {
    unsafe {
        assert!(!(*context.cast::<ForeignOwner>())
            .locked
            .swap(true, std::sync::atomic::Ordering::AcqRel));
        0
    }
}
unsafe extern "C" fn foreign_unlock(context: *mut c_void) {
    unsafe {
        assert!((*context.cast::<ForeignOwner>())
            .locked
            .swap(false, std::sync::atomic::Ordering::AcqRel));
    }
}
unsafe fn foreign_gpu(
    done: &std::sync::atomic::AtomicU32,
) -> (*mut crate::gpu::KernelGpu, GpuLease) {
    unsafe {
        let pci = fixture_pci_create();
        let storage = Box::into_raw(Box::new(
            core::mem::MaybeUninit::<crate::gpu::KernelGpu>::uninit(),
        ));
        let context = Box::into_raw(Box::new(ForeignOwner {
            gpu: storage,
            pci,
            locked: std::sync::atomic::AtomicBool::new(false),
            done,
        }));
        let info = crate::gpu::ProbeInfo {
            vendor: 0x10de,
            device: 0x1db5,
            subvendor: 0x10de,
            subdevice: 0,
            boot0: 0x140000a1,
            boot1: 0,
            boot42: 0x14000000,
        };
        assert_eq!(
            crate::gpu::nv_rs_gpu_prepare_owned(
                pci,
                &info,
                storage.cast(),
                context.cast(),
                Some(foreign_destroy),
                Some(foreign_retry),
                Some(foreign_lock),
                Some(foreign_unlock)
            ),
            0
        );
        let gpu = storage.cast();
        assert_eq!(
            crate::gpu::nv_rs_gpu_set_probe_identity(gpu, 0, 1, 0, 0, 0),
            0
        );
        (gpu, GpuLease::acquire_pinned(gpu).unwrap())
    }
}
#[derive(Default)]
struct State {
    calls: usize,
    fail_insert: usize,
    fail_remove: bool,
    fail_close: bool,
    live: usize,
    removed: Vec<u64>,
    closed: bool,
}
struct Mapping {
    token: u64,
    address: u64,
    retired: bool,
}
impl Drop for Mapping {
    fn drop(&mut self) {
        assert!(self.retired, "active mapping token must not drop");
    }
}
struct Mapper {
    gpu: GpuLease,
    state: Rc<RefCell<State>>,
}
unsafe impl Bar2Mapper for Mapper {
    type Mapping = Mapping;
    fn matches_gpu(&self, gpu: &GpuLease) -> bool {
        self.gpu.same_owner(gpu)
    }
    unsafe fn insert_system_coherent(
        &mut self,
        backing: DeviceMapping,
        operation: &mut crate::gpu::LockedGpuRegisters,
    ) -> MapAttempt<Mapping> {
        unsafe {
            assert!(operation.matches_gpu(&self.gpu));
            assert_eq!(crate::LOCKED.load(core::sync::atomic::Ordering::Acquire), 1);
            assert_eq!(backing.address & 4095, 0);
            assert!((4096..=0x7000).contains(&backing.bytes));
            let mut state = self.state.borrow_mut();
            state.calls += 1;
            state.live += 1;
            let token = state.calls as u64;
            MapAttempt {
                mapping: Some(Mapping {
                    token,
                    address: 0x1_0000_0000 + token * 0x10000,
                    retired: false,
                }),
                status: if state.fail_insert == state.calls {
                    Err(NvStatus(0x31))
                } else {
                    Ok(())
                },
            }
        }
    }
    fn address(&self, mapping: &Mapping) -> Result<u64, NvStatus> {
        assert!(!mapping.retired);
        Ok(mapping.address)
    }
    unsafe fn remove(
        &mut self,
        mapping: &mut Mapping,
        operation: Option<&mut crate::gpu::LockedGpuRegisters>,
    ) -> Result<(), NvStatus> {
        unsafe {
            assert!(operation.unwrap().matches_gpu(&self.gpu));
            assert_eq!(crate::LOCKED.load(core::sync::atomic::Ordering::Acquire), 1);
            let mut state = self.state.borrow_mut();
            if state.fail_remove {
                state.fail_remove = false;
                return Err(NvStatus(0x65));
            }
            assert!(!mapping.retired);
            mapping.retired = true;
            state.live -= 1;
            state.removed.push(mapping.token);
            Ok(())
        }
    }
    fn close(&mut self) -> Result<(), NvStatus> {
        let mut state = self.state.borrow_mut();
        assert_eq!(state.live, 0);
        if state.fail_close {
            state.fail_close = false;
            return Err(NvStatus(0x40));
        }
        state.closed = true;
        Ok(())
    }
}
pub unsafe fn check(gpu: &GpuLease, pci: *mut c_void) {
    unsafe {
        let allocations = fixture_live_dma();
        let pins = fixture_module_pins();
        for (map_second, fail_insert) in [(false, 0), (true, 0), (true, 2)] {
            let state = Rc::new(RefCell::new(State {
                fail_insert,
                ..Default::default()
            }));
            let mapper = Mapper {
                gpu: gpu.try_clone().unwrap(),
                state: state.clone(),
            };
            let mut owner =
                MethodBuffers::prepare_system(gpu.try_clone().unwrap(), pci, 32, 0x3f, mapper)
                    .unwrap_or_else(|_| panic!("method backing"));
            assert_eq!(state.borrow().calls, 0);
            assert!(owner.bar2_address(0).is_err());
            owner.map_queue(0).unwrap();
            owner.map_queue(0).unwrap();
            assert_eq!(state.borrow().calls, 1);
            if map_second {
                if fail_insert == 0 {
                    owner.map_queue(1).unwrap();
                } else {
                    assert_eq!(
                        owner.map_queue(1),
                        Err(fifo_methods::Error::Mapping(NvStatus(0x31)))
                    );
                }
            }
            assert!(owner.matches_gpu(gpu));
            assert_eq!(owner.bytes_per_queue(), 0x3000);
            assert_eq!(fixture_live_dma(), allocations + 2);
            assert_eq!(fixture_module_pins(), pins + 2);
            let done = std::sync::atomic::AtomicU32::new(0);
            let mut foreign_raw = None;
            if fail_insert == 0 {
                let (raw, foreign) = foreign_gpu(&done);
                fixture_fifo_restore_pci(pci);
                let mut guard = foreign.lock_register_io().unwrap();
                assert!(!guard.matches_gpu(gpu));
                assert_eq!(
                    owner.map_queue_with_operation(0, &mut guard),
                    Err(fifo_methods::Error::Gpu(-22))
                );
                assert_eq!(
                    owner.close_with_operation(&mut guard),
                    Err(fifo_methods::Error::Gpu(-22))
                );
                assert_eq!(state.borrow().live, if map_second { 2 } else { 1 });
                assert!(state.borrow().removed.is_empty());
                drop(guard);
                drop(foreign);
                foreign_raw = Some(raw);
                assert_eq!(owner.bar2_address(0), Ok(0x1_0001_0000));
                if map_second {
                    assert_eq!(owner.bar2_address(1), Ok(0x1_0002_0000));
                } else {
                    assert!(owner.bar2_address(1).is_err());
                }
                use crate::small_vm::{Layout, Program, SmallVm};
                let mut vm = SmallVm::prepare(
                    gpu.try_clone().unwrap(),
                    pci,
                    Layout::from_base(0x200000).unwrap(),
                    Program {
                        code: &[1; 256],
                        constants: &[0; 368],
                        output_initial: &[0; 256],
                        qmd: &[0; 256],
                    },
                )
                .unwrap_or_else(|_| panic!("method test VM"));
                fifo_methods::bind_to_ramfc(&mut vm, gpu, &owner, 0).unwrap();
                let mut words = [0u8; 8];
                vm.read_instance(0x220, &mut words).unwrap();
                assert_eq!(u64::from_le_bytes(words), 0x1_0001_0000);
                vm.freeze().unwrap();
                assert!(fifo_methods::bind_to_ramfc(&mut vm, gpu, &owner, 0).is_err());
                vm.thaw_after_gpu_quiescence().unwrap();
                vm.close().unwrap();
                owner.mark_gpu_visible().unwrap();
                owner.map_queue(0).unwrap();
                assert_eq!(state.borrow().calls, if map_second { 2 } else { 1 });
                assert_eq!(owner.close(), Err(fifo_methods::Error::State));
                // The model never submitted a channel; there are no GPU consumers.
                owner.mark_quiescent();
            } else {
                assert_eq!(owner.bar2_address(0), Ok(0x1_0001_0000));
                assert!(owner.bar2_address(1).is_err());
            }
            state.borrow_mut().fail_remove = true;
            let mut operation = gpu.lock_register_io().unwrap();
            assert!(operation.matches_gpu(gpu));
            assert_eq!(
                owner.close_with_operation(&mut operation),
                Err(fifo_methods::Error::Mapping(NvStatus(0x65)))
            );
            drop(operation);
            assert_eq!(fixture_live_dma(), allocations + 2);
            assert_eq!(state.borrow().live, if map_second { 2 } else { 1 });
            state.borrow_mut().fail_close = true;
            assert_eq!(
                owner.close(),
                Err(fifo_methods::Error::Mapping(NvStatus(0x40)))
            );
            assert_eq!(fixture_live_dma(), allocations);
            assert_eq!(fixture_module_pins(), pins + 2);
            assert_eq!(
                state.borrow().removed,
                if map_second {
                    std::vec![2, 1]
                } else {
                    std::vec![1]
                }
            );
            owner.close().unwrap();
            drop(owner);
            assert!(state.borrow().closed);
            assert_eq!(fixture_module_pins(), pins);
            assert_eq!(state.borrow().live, 0);
            if let Some(raw) = foreign_raw {
                crate::gpu::nv_rs_gpu_release_driver(raw);
                assert_eq!(done.load(std::sync::atomic::Ordering::Acquire), 1);
            }
            fixture_fifo_restore_pci(pci);
        }
    }
}

// Context is a semantic test provider only: these words do NOT establish any
// real GR context. The production owner has no GrContext implementation yet.
struct ContextModel {
    gpu: GpuLease,
    root: u64,
    failures: Rc<RefCell<usize>>,
}
unsafe impl crate::native_channel::GrContext for ContextModel {
    fn matches(&self, gpu: &GpuLease, vm: &crate::small_vm::SmallVm) -> bool {
        self.gpu.same_owner(gpu) && vm.root_address() == Ok(self.root)
    }
    fn ramfc_binding(&self) -> Result<[nv_rs_core::mmu::ramin::Word; 2], NvStatus> {
        Ok([
            nv_rs_core::mmu::ramin::Word {
                offset: 0x210,
                value: 0x12340000,
            },
            nv_rs_core::mmu::ramin::Word {
                offset: 0x214,
                value: 4,
            },
        ])
    }
    fn close(&mut self) -> Result<(), NvStatus> {
        let mut remaining = self.failures.borrow_mut();
        if *remaining != 0 {
            *remaining -= 1;
            Err(NvStatus(0x65))
        } else {
            Ok(())
        }
    }
}
struct NativePolicy(bool);
impl crate::fifo_ramfc::Policy for NativePolicy {
    fn register_timeslice(&mut self) -> Result<NvStatus, NvStatus> {
        Ok(NvStatus(0x65))
    }
    fn resolve_copy_engine_runlist(&mut self) -> Result<NvStatus, NvStatus> {
        Ok(if self.0 { NvStatus(0x31) } else { NvStatus::OK })
    }
}
pub unsafe fn check_native(gpu: &GpuLease, pci: *mut c_void) {
    unsafe {
        use crate::{
            native_channel::{NativeChannel, Parameters},
            small_vm::{Layout, Program, SmallVm},
        };
        let before = fixture_live_dma();
        let pins = fixture_module_pins();
        check_fifo_init(gpu, pci);
        check_fifo_reset(gpu);
        for failure in 0..3 {
            let mut namespace =
                crate::fifo_ids::FifoNamespace::attach_gv100(gpu.try_clone().unwrap(), 2)
                    .unwrap_or_else(|_| panic!("native namespace"));
            let ids = namespace.reserve_native_pair().unwrap();
            let vm = SmallVm::prepare(
                gpu.try_clone().unwrap(),
                pci,
                Layout::from_base(0x400000).unwrap(),
                Program {
                    code: &[0; 256],
                    constants: &[0; 368],
                    output_initial: &[0; 256],
                    qmd: &[0; 256],
                },
            )
            .unwrap_or_else(|_| panic!("native VM"));
            let context_failures = Rc::new(RefCell::new(1));
            let context = ContextModel {
                gpu: gpu.try_clone().unwrap(),
                root: vm.root_address().unwrap(),
                failures: context_failures.clone(),
            };
            let memory = crate::fifo_memory::FifoMemory::prepare(gpu.try_clone().unwrap(), pci, 32)
                .unwrap_or_else(|_| panic!("native USERD"));
            let state = Rc::new(RefCell::new(State {
                fail_insert: if failure == 1 { 1 } else { 0 },
                ..Default::default()
            }));
            let methods = MethodBuffers::prepare_system(
                gpu.try_clone().unwrap(),
                pci,
                32,
                0x3f,
                Mapper {
                    gpu: gpu.try_clone().unwrap(),
                    state: state.clone(),
                },
            )
            .unwrap_or_else(|_| panic!("native methods"));
            assert_eq!(fixture_live_dma(), before + 17);
            let result = NativeChannel::prepare(
                vm,
                memory,
                methods,
                ids,
                context,
                Parameters {
                    ramfc: nv_rs_core::fifo::RamfcParameters {
                        gpfifo_va: 0,
                        gpfifo_entries: 512,
                        channel_id: 2047,
                        veid: 0,
                        device_mask: 1,
                        default_device: 0,
                        acquire_timeout_ms: 1,
                        acquire_timeout_enabled: true,
                        privileged: true,
                        flag_3f9: false,
                        engine_mode_84c: Some(2),
                        method_buffer: None,
                    },
                    runqueue: 0,
                    timeslice_scale: 3,
                    timeslice_timeout: 128,
                    seed: 0x1234,
                    completion: core::num::NonZeroU32::new(0x4567).unwrap(),
                    subchannel: 0,
                },
                &mut NativePolicy(failure == 2),
            );
            let mut channel = if failure == 0 {
                let mut channel = result.unwrap_or_else(|_| panic!("native prepare"));
                assert_eq!(channel.program().unwrap().initial_gp_put, 1);
                let mut bytes = [0; 8];
                channel.read_instance(0x210, &mut bytes).unwrap();
                assert_eq!(bytes, [0, 0, 0x34, 0x12, 4, 0, 0, 0]);
                channel.read_instance(0x220, &mut bytes).unwrap();
                assert_eq!(u64::from_le_bytes(bytes), 0x1_0001_0000);
                channel
            } else {
                let failed = result.err().unwrap();
                assert!(failed.owner.program().is_err());
                failed.owner
            };
            assert_eq!(namespace.live_count(), Ok(1));
            assert_eq!(
                channel.close(),
                Err(crate::native_channel::Error::Context(NvStatus(0x65)))
            );
            assert_eq!(fixture_live_dma(), before + 17);
            assert!(channel.program().is_err());
            state.borrow_mut().fail_remove = true;
            assert!(channel.close().is_err());
            assert_eq!(namespace.live_count(), Ok(1));
            channel.close().unwrap();
            channel.close().unwrap();
            assert_eq!(fixture_live_dma(), before);
            assert_eq!(namespace.live_count(), Ok(0));
            namespace.close().unwrap();
            assert_eq!(fixture_module_pins(), pins);
        }
    }
}

unsafe fn check_fifo_init(gpu: &GpuLease, pci: *mut c_void) {
    unsafe {
        use crate::fifo_init::{self, DiscoveredCapacity};
        unsafe extern "C" {
            fn fixture_fifo_init(capacity: u32, fail: u32);
            fn fixture_fifo_init_disable();
            fn fixture_fifo_init_calls() -> u32;
        }
        for (reported, limit, count) in [(2048, None, 2048), (2048, Some(32), 32), (33, None, 33)] {
            fixture_fifo_init(reported, 0);
            let mut operation = gpu.lock_register_io().unwrap();
            let found = DiscoveredCapacity::discover(gpu, &mut operation, limit).unwrap();
            assert!(found.matches_gpu(gpu));
            assert_eq!(found.capacity().channels, count);
            assert_eq!(found.capacity().groups, count);
            assert_eq!(fixture_fifo_init_calls(), 1);
            drop(operation);
            let mut namespace = found
                .into_namespace()
                .unwrap_or_else(|_| panic!("actual discovered count"));
            let ids = namespace.reserve_native_pair().unwrap();
            assert_eq!(ids.channel(), Ok(0));
            drop(ids);
            namespace.close().unwrap();
        }
        for (reported, limit) in [(0, None), (2048, Some(0)), (4096, None)] {
            fixture_fifo_init(reported, 0);
            let mut operation = gpu.lock_register_io().unwrap();
            assert!(DiscoveredCapacity::discover(gpu, &mut operation, limit).is_err());
            assert_eq!(fixture_fifo_init_calls(), 1);
        }
        fixture_fifo_init(2048, 1);
        {
            let mut operation = gpu.lock_register_io().unwrap();
            assert!(DiscoveredCapacity::discover(gpu, &mut operation, None).is_err());
        }
        let done = std::sync::atomic::AtomicU32::new(0);
        let (raw, foreign) = foreign_gpu(&done);
        fixture_fifo_restore_pci(pci);
        fixture_fifo_init(2048, 0);
        {
            let mut operation = foreign.lock_register_io().unwrap();
            assert!(matches!(
                DiscoveredCapacity::discover(gpu, &mut operation, None),
                Err(fifo_init::Error::ForeignGpu)
            ));
            assert_eq!(fixture_fifo_init_calls(), 0);
        }
        drop(foreign);
        crate::gpu::nv_rs_gpu_release_driver(raw);
        assert_eq!(done.load(std::sync::atomic::Ordering::Acquire), 1);
        fixture_fifo_restore_pci(pci);
        // Test model only: no actual GPU/controller is initialized by these calls.
        // Every borrowed-guard register attempt reaches the actual Rust/C boundary.
        for failure in 0..=15 {
            fixture_fifo_init(2048, failure);
            let mut operation = gpu.lock_register_io().unwrap();
            let result = fifo_init::reset_register_children(
                gpu,
                &mut operation,
                nv_rs_core::fifo::init::interrupt_masks(true, false),
                2,
                &[],
            );
            assert_eq!(result.is_ok(), failure == 0);
            assert_eq!(
                fixture_fifo_init_calls(),
                if failure == 0 { 15 } else { failure }
            );
        }
        fixture_fifo_init(2048, 0);
        {
            let mut operation = gpu.lock_register_io().unwrap();
            fifo_init::load_timeout_tail(gpu, &mut operation, 2, 0, false).unwrap();
            assert_eq!(fixture_fifo_init_calls(), 6);
        }
        fixture_fifo_init_disable();
        for failure in 0..=3 {
            fixture_fifo_init(2048, failure);
            let mut operation = gpu.lock_register_io().unwrap();
            let result = fifo_init::initialize_bif_fifo(gpu, &mut operation, pci);
            assert_eq!(result.is_ok(), failure == 0);
            assert_eq!(
                fixture_fifo_init_calls(),
                if failure == 0 { 3 } else { failure }
            );
        }
        fixture_fifo_init_disable();
    }
}

// OS/TMR/controller services are explicitly a model here. DMA/GPU leases,
// borrowed operation locking and reset MMIO ABI use the actual Rust/C bridge.
struct ResetModel {
    gpu: GpuLease,
    mask: u32,
    flag: bool,
    close_failures: usize,
    delays: usize,
}
impl nv_rs_core::fifo::reset::Services for ResetModel {
    fn set_fifo_enabled(&mut self, value: bool) {
        self.flag = value;
    }
    fn set_bus_interrupt_mask(&mut self, value: u32) {
        self.mask = value;
    }
    fn delay_us(&mut self, value: u32) -> Result<NvStatus, NvStatus> {
        assert_eq!(value, 2);
        self.delays += 1;
        Ok(NvStatus(0x65))
    }
    fn timer_delay_ns(
        &mut self,
        _: &mut impl nv_rs_core::gpu::registers::RegisterIo,
        value: u32,
    ) -> Result<NvStatus, NvStatus> {
        assert_eq!(value, 0);
        assert_eq!(crate::LOCKED.load(std::sync::atomic::Ordering::Acquire), 1);
        self.delays += 1;
        Ok(NvStatus(0x65))
    }
    fn report_bus_error(&mut self, _: u32, _: u32, _: bool) {
        panic!("unexpected model bus fault");
    }
}
unsafe impl crate::fifo_reset::Dependencies for ResetModel {
    fn matches_gpu(&self, gpu: &GpuLease) -> bool {
        self.gpu.same_owner(gpu)
    }
    fn bus_interrupt_mask(&self) -> u32 {
        self.mask
    }
    fn close(&mut self) -> Result<(), NvStatus> {
        if self.close_failures != 0 {
            self.close_failures -= 1;
            Err(NvStatus(0x65))
        } else {
            Ok(())
        }
    }
}
unsafe fn check_fifo_reset(gpu: &GpuLease) {
    unsafe {
        use crate::fifo_reset::Domain4;
        use nv_rs_core::fifo::reset::Phase;
        unsafe extern "C" {
            fn fixture_fifo_init(capacity: u32, fail: u32);
            fn fixture_fifo_init_disable();
            fn fixture_fifo_init_calls() -> u32;
        }
        let pins = fixture_module_pins();
        for failure in 0..=10 {
            fixture_fifo_init(2048, failure);
            let mut owner = Domain4::new(
                gpu.try_clone().unwrap(),
                ResetModel {
                    gpu: gpu.try_clone().unwrap(),
                    mask: 0xf0,
                    flag: true,
                    close_failures: 1,
                    delays: 0,
                },
            )
            .unwrap_or_else(|_| panic!("reset owner"));
            assert_eq!(fixture_module_pins(), pins + 2);
            {
                let mut operation = gpu.lock_register_io().unwrap();
                let result = owner.execute(&mut operation);
                assert_eq!(result.is_ok(), failure == 0);
                assert_eq!(
                    fixture_fifo_init_calls(),
                    if failure == 0 { 10 } else { failure }
                );
                if failure != 0 {
                    assert_eq!(owner.state().phase, Phase::Failed);
                    assert_eq!(owner.close(), Err(crate::fifo_reset::Error::State));
                    assert_eq!(
                        owner.execute(&mut operation),
                        Err(crate::fifo_reset::Error::Executed(NvStatus(0x40)))
                    );
                    // Model never owned a live producer; explicit quiescence is real
                    // only for this isolated model, not a hardware admission proof.
                    owner.restore_after_quiescence(&mut operation).unwrap();
                    assert_eq!(owner.state().phase, Phase::Recovered);
                } else {
                    assert_eq!(owner.state().phase, Phase::Complete);
                }
            }
            assert_eq!(
                owner.close(),
                Err(crate::fifo_reset::Error::Executed(NvStatus(0x65)))
            );
            assert_eq!(fixture_module_pins(), pins + 2);
            owner.close().unwrap();
            owner.close().unwrap();
            assert_eq!(fixture_module_pins(), pins);
        }
        fixture_fifo_init_disable();
    }
}
