use super::fifo_methods::Bar2Mapper;
use super::shared_bar2::{Dependency, Error, Phase, SharedBar2};
use super::*;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use nv_rs_core::{
    dma::{Backend, DeviceMapping},
    gpu::{timeout::GpuId, RuntimeVariant},
    mmu::{
        bar2::{BindMode, BoardPlan, Formats, HiddenDemand, Window},
        fault_setup::SizePolicy,
    },
};
struct NeverRegisters;
impl fault_ring::FaultRegisters for NeverRegisters {
    fn clear_nonreplayable_interrupt(&mut self) -> Result<(), nv_rs_abi::NvStatus> {
        panic!("unpublished fault interrupt")
    }
    fn publish_get(&mut self, _: u32) -> Result<(), nv_rs_abi::NvStatus> {
        panic!("unpublished fault GET")
    }
}
unsafe extern "C" {
    fn fixture_fault_size_config(value: u32, capacity: u32, fail_at: u32);
    fn fixture_fault_size_disable();
    fn fixture_bind_config(states: *const u32, count: u32, fail_write: bool);
    fn fixture_bind_disable();
    fn fixture_tlb_config(fail: bool, busy: bool);
    fn fixture_tlb_disable();
    fn fixture_volta_fault_sys_pte(address: u64) -> u64;
}
fn plan() -> BoardPlan {
    let format = Formats::initialize_selected(RuntimeVariant::PfMonolithic, 65536)
        .unwrap()
        .default_format()
        .unwrap();
    let demand = HiddenDemand::from_actual(128 * 32, 4096, &[4096, 4096], 2048).unwrap();
    BoardPlan::from_actual(
        format,
        Some(Window::new(0, 0x2000000).unwrap()),
        Window::new(0x2000000, 0x2010000).unwrap(),
        demand,
        0,
    )
    .unwrap()
}
unsafe fn root(gpu: *mut kernel_gpu::KernelGpu, pci: *mut c_void) -> SharedBar2<NeverRegisters> {
    unsafe {
        fixture_fault_size_config(0x20000000, 128, 0);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let fault = match fault_owner::FaultOwner::prepare_default(
            lease,
            pci,
            32,
            SizePolicy::HardwareDefault,
        ) {
            Ok(o) => o,
            Err(_) => panic!("fault size"),
        };
        let root = match SharedBar2::prepare_after_admission(fault, pci, 32, plan(), GpuId(3)) {
            Ok(o) => o,
            Err(e) => panic!("shared root {:?}", e.error),
        };
        fixture_fault_size_disable();
        root
    }
}
#[test]
fn canonical_root_references_map_real_dma_in_same_full_board_hierarchy_and_retain_cleanup() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        assert!(matches!(
            shared_bar2::required_reference::<NeverRegisters>(None, &lease),
            Err(Error::Dependency(Dependency::MissingCanonicalRoot))
        ));
        let mut owner = root(gpu, pci);
        assert_eq!(owner.phase(), Ok(Phase::Staged));
        //21 table pages for full visible plus distinct hidden window, fault and instance.
        assert_eq!(fixture_live_dma(), 23);
        let root_address = owner.root_address().unwrap();
        let mut mapper = shared_bar2::required_reference(Some(&owner), &lease).unwrap();
        assert_eq!(owner.close(), Err(Error::Busy));
        let mut dma = dma::LinuxDma::from_owned_pci(pci, 32).unwrap();
        let backing = dma.allocate(8192, 4096).unwrap();
        let mapping = dma.map(&backing).unwrap();
        let mut op = lease.lock_register_io().unwrap();
        let attempt = mapper.insert_system_coherent(mapping, &mut op);
        assert_eq!(attempt.status, Ok(()));
        let mut token = attempt.mapping.unwrap();
        let va = mapper.address(&token).unwrap();
        assert_eq!(va, 0x2001000);
        assert_ne!(va, mapping.address);
        assert_eq!(owner.root_address().unwrap(), root_address);
        for i in 0..2 {
            // Ordinary cached method backing differs from uncached fault PTE by volatility bit.
            let leaf = owner.inspect_unpublished(&mut op, va + i * 4096).unwrap()[4];
            assert_eq!(
                leaf,
                fixture_volta_fault_sys_pte(mapping.address + i * 4096) & !(1 << 3)
            );
        }
        assert!(owner.inspect_unpublished(&mut op, 0x1fff000).unwrap()[4] == 8);
        mapper.remove(&mut token, Some(&mut op)).unwrap();
        assert_eq!(owner.inspect_unpublished(&mut op, va).unwrap()[4], 8);
        assert!(mapper.address(&token).is_err());
        drop(token);
        mapper.close().unwrap();
        drop(op);
        dma.unmap(&backing, &mapping).unwrap();
        dma.release(&backing).unwrap();
        assert!(dma.close().is_ok());
        fixture_fail_context_closes(1);
        assert!(owner.close().is_err());
        assert!(fixture_module_pins() > 0);
        owner.close().unwrap();
        assert_eq!(fixture_live_dma(), 0);
        drop(lease);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 0);
    }
}
#[test]
fn actual_shared_root_bind_and_tlb_completion_gate_maps_and_retire_before_backing_free() {
    use super::shared_bar2::Progress;
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        let mut owner = root(gpu, pci);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let mut mapper = owner.reference().unwrap();
        let mut op = lease.lock_register_io().unwrap();
        owner.freeze(&mut op).unwrap();
        let denied = mapper.insert_system_coherent(
            DeviceMapping {
                address: 0x1000,
                bytes: 4096,
                token: 1,
            },
            &mut op,
        );
        assert!(denied.status.is_err());
        assert!(denied.mapping.is_none());
        let mut timing = fault_bar2_ffi::BindTime::default();
        let mut session = fault_bar2_ffi::bind_session();
        drop(op);
        let mut services = fault_bar2_ffi::FlushOwner::default();
        let states = [0u32];
        for mode in [BindMode::Virtual, BindMode::Physical] {
            fixture_bind_config(states.as_ptr(), 1, false);
            fixture_tlb_config(false, false);
            let mut op = lease.lock_register_io().unwrap();
            owner.issue_bind(&mut op, mode).unwrap();
            assert_eq!(
                owner
                    .begin_wait(&mut op, &mut timing, &mut session)
                    .unwrap(),
                Progress::Pending
            );
            assert_eq!(
                owner.poll_bind(&mut op, &mut timing, &mut session).unwrap(),
                Progress::Complete
            );
            assert_eq!(owner.phase(), Ok(Phase::Bound));
            owner.begin_tlb(&mut op, &mut timing, &mut session).unwrap();
            for _ in 0..8 {
                if owner
                    .poll_tlb(&mut op, &mut timing, &mut session, &mut services)
                    .unwrap()
                    == Progress::Complete
                {
                    break;
                }
            }
            assert_eq!(
                owner.phase(),
                Ok(if mode == BindMode::Virtual {
                    Phase::Active
                } else {
                    Phase::Retired
                })
            );
            drop(op);
            fixture_bind_disable();
            fixture_tlb_disable();
        }
        mapper.close().unwrap();
        drop(lease);
        fixture_fail_context_closes(1);
        assert!(owner.close().is_err());
        // Retired proof survives Closing so a backend cleanup retry can succeed.
        owner.close().unwrap();
        assert_eq!(fixture_live_dma(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 0);
    }
}
#[test]
fn real_method_buffers_use_one_canonical_root_and_remove_before_dma_unpin() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        let mut owner = root(gpu, pci);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let reference = shared_bar2::required_reference(Some(&owner), &lease).unwrap();
        let mut methods = match fifo_methods::MethodBuffers::prepare_system(
            lease.try_clone().unwrap(),
            pci,
            32,
            0,
            reference,
        ) {
            Ok(m) => m,
            Err(e) => panic!("method buffers {:?}", e.error),
        };
        assert_eq!(fixture_live_dma(), 25);
        assert!(methods.bar2_address(0).is_err());
        assert!(methods.bar2_address(1).is_err());
        let mut op = lease.lock_register_io().unwrap();
        methods.map_queue_with_operation(0, &mut op).unwrap();
        let address = methods.bar2_address(0).unwrap();
        assert_eq!(address, 0x2001000);
        assert!(methods.bar2_address(1).is_err()); // original lazy second queue
        assert_ne!(owner.inspect_unpublished(&mut op, address).unwrap()[4], 8);
        assert_eq!(owner.close(), Err(Error::Busy));
        methods.close_with_operation(&mut op).unwrap();
        assert_eq!(owner.inspect_unpublished(&mut op, address).unwrap()[4], 8);
        assert_eq!(fixture_live_dma(), 23);
        drop(op);
        drop(lease);
        owner.close().unwrap();
        assert_eq!(fixture_live_dma(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(fixture_module_pins(), 0);
    }
}
#[test]
fn every_canonical_root_dma_failure_retains_actual_fault_and_partial_tables_for_close() {
    unsafe extern "C" {
        fn fixture_fail_nth_dma(n: u32);
    }
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for nth in 1..=22 {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            fixture_fault_size_config(0x20000000, 128, 0);
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let fault = match fault_owner::FaultOwner::<NeverRegisters>::prepare_default(
                lease,
                pci,
                32,
                SizePolicy::HardwareDefault,
            ) {
                Ok(o) => o,
                Err(_) => panic!("fault setup"),
            };
            fixture_fail_nth_dma(nth);
            let mut owner =
                match SharedBar2::prepare_after_admission(fault, pci, 32, plan(), GpuId(3)) {
                    Err(e) => e.owner.expect("retained root"),
                    Ok(_) => panic!("failure not reached {nth}"),
                };
            fixture_fail_nth_dma(0);
            fixture_fault_size_disable();
            assert_eq!(owner.phase(), Ok(Phase::Failed));
            assert!(fixture_module_pins() > 0);
            owner.close().unwrap();
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(fixture_module_pins(), 0);
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
        }
    }
}

// One test-owned context, not a production initialized TMR provider. BAR2/TLB
// operations use the actual C register bridge; only PTIMER samples are modeled.
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{registers::RegisterIo, thread_timeout as thread, timeout, timer};
#[derive(Clone, Debug, PartialEq, Eq)]
enum WaitEvent {
    Read(u32),
    Write(u32, u32),
    State,
    Resolution,
    Monotonic,
    TimerCandidates,
    GpuTime,
    GpuDelay,
    Yield(usize),
    Check(usize),
    Reset(usize),
    Blocked,
}
struct NodeServices {
    now: u64,
}
impl thread::Services for NodeServices {
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus> {
        self.now += 32;
        Ok(self.now)
    }
    fn delay_us(&mut self, _: u32) -> Result<(), NvStatus> {
        panic!("OS_TIMER thread requested delay")
    }
    fn print_node(&mut self, _: &thread::Node) -> Result<(), NvStatus> {
        panic!("print disabled")
    }
    fn log_configured_timeout(&mut self, _: u64) -> Result<(), NvStatus> {
        panic!("unexpired test thread")
    }
    fn assert_timeout(&mut self) -> Result<(), NvStatus> {
        panic!("assert disabled")
    }
    fn schedule_cpu(&mut self) -> Result<NvStatus, NvStatus> {
        panic!("yield threshold not reached")
    }
    fn log_yield(&mut self) -> Result<(), NvStatus> {
        panic!("yield threshold not reached")
    }
}
struct SharedThread {
    node: thread::Node,
    database: thread::Database,
    services: NodeServices,
}
impl SharedThread {
    fn new() -> Self {
        let mut s = Self {
            node: thread::Node::default(),
            database: thread::Database {
                setup_flags: 3,
                timeout_flags: timeout::OS_TIMER,
                compute_ms: 1000,
                non_compute_ms: 1000,
                compute_gpu_mask: 0,
            },
            services: NodeServices { now: 100_000 },
        };
        assert_eq!(
            thread::reset_current(&mut s.services, &s.database, || Ok(thread::Lookup::Found(
                &mut s.node
            )))
            .unwrap(),
            NvStatus::OK
        );
        s
    }
    fn address(&self) -> usize {
        &self.node as *const thread::Node as usize
    }
}
struct OneContext<'a> {
    operation: &'a mut kernel_gpu::LockedGpuRegisters,
    gpu: GpuId,
    thread: SharedThread,
    timer: Option<timer::State>,
    timer_now: u32,
    events: Vec<WaitEvent>,
    fail_reset: bool,
}
impl<'a> OneContext<'a> {
    fn new(operation: &'a mut kernel_gpu::LockedGpuRegisters) -> Self {
        Self {
            operation,
            gpu: GpuId(3),
            thread: SharedThread::new(),
            timer: Some(timer::State {
                runtime: RuntimeVariant::PfMonolithic,
                usermode_enabled_96c: false,
                retry_times_2510: 4,
                error_count_2514: 0,
            }),
            timer_now: 0,
            events: Vec::new(),
            fail_reset: false,
        }
    }
    fn held(&self) {
        unsafe extern "C" {
            fn fixture_fault_size_locked() -> bool;
        }
        assert!(unsafe { fixture_fault_size_locked() });
    }
    fn sample(&mut self) -> Result<u64, NvStatus> {
        let mut state = self.timer.take().expect("exclusive timer-state borrow");
        let result =
            timer::read_time_ns(self, &mut state, core::num::NonZeroU32::new(512).unwrap());
        self.timer = Some(state);
        result
            .map(timer::Sample::original_value)
            .map_err(|_| NvStatus(0x40))
    }
}
impl shared_bar2::WaitContext for OneContext<'_> {
    fn operation(&self) -> &kernel_gpu::LockedGpuRegisters {
        self.operation
    }
    fn gpu_id(&self) -> GpuId {
        self.gpu
    }
}
impl RegisterIo for OneContext<'_> {
    fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
        self.held();
        self.events.push(WaitEvent::Read(offset));
        match offset {
            timer::TIME_HI => Ok(0),
            timer::TIME_LO => {
                self.timer_now += 1024;
                Ok(self.timer_now)
            }
            _ => self.operation.read32(offset),
        }
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
        self.held();
        self.events.push(WaitEvent::Write(offset, value));
        self.operation.write32(offset, value)
    }
}
impl timer::Io for OneContext<'_> {
    fn bad_low_diagnostic(&mut self, _: u32) {
        panic!("stable sample")
    }
    fn unstable_low_diagnostic(&mut self, _: u32) {
        panic!("stable sample")
    }
    // An absent full TMR recovery owner is unavailable, never fake reset OK.
    fn state_init_locked(
        &mut self,
        _: &mut timer::State,
    ) -> Result<nv_rs_core::gpu::bringup::ExecutedStatus, NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
    fn state_load(
        &mut self,
        _: &mut timer::State,
        _: u32,
    ) -> Result<nv_rs_core::gpu::bringup::ExecutedStatus, NvStatus> {
        Err(NvStatus::NOT_SUPPORTED)
    }
}
impl timer::delay::OwnerIo for OneContext<'_> {
    fn delay_gpu_state(&mut self) -> Result<Option<timer::delay::GpuState>, NvStatus> {
        self.held();
        Ok(Some(timer::delay::GpuState {
            attached_915: true,
            reset_917: false,
            reset_918: 0,
            reset_926: false,
            trace_4de0: false,
            simulation_4de2: false,
        }))
    }
    fn delay_attached_now(&mut self) -> Result<bool, NvStatus> {
        self.held();
        Ok(true)
    }
    fn delay_trace_enabled_now(&mut self) -> Result<bool, NvStatus> {
        self.held();
        Ok(false)
    }
    fn delay_diagnostic(&mut self, _: timer::delay::Diagnostic) {
        panic!("trace disabled and short wait")
    }
}
impl timeout::Io for OneContext<'_> {
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus> {
        self.held();
        self.events.push(WaitEvent::Monotonic);
        thread::Services::monotonic_ns(&mut self.thread.services)
    }
    fn tick_resolution_ns(&mut self) -> Result<u64, NvStatus> {
        self.held();
        self.events.push(WaitEvent::Resolution);
        Ok(1)
    }
    fn gpu_state(&mut self, gpu: GpuId) -> Result<timeout::GpuState, NvStatus> {
        self.held();
        assert_eq!(gpu, GpuId(3));
        self.events.push(WaitEvent::State);
        Ok(timeout::GpuState {
            attached_915: true,
            reset_917: false,
            reset_918: 0,
            reset_926: false,
            emulation_90e: false,
            timer_present: true,
        })
    }
    fn timer_candidates(&mut self, gpu: GpuId) -> Result<timeout::TimerCandidates, NvStatus> {
        self.held();
        assert_eq!(gpu, GpuId(3));
        self.events.push(WaitEvent::TimerCandidates);
        Ok(timeout::TimerCandidates {
            own: gpu,
            parent: gpu,
            parent_full_power: false,
            parent_resuming: false,
            parent_reset_917: false,
        })
    }
    fn gpu_time_ns(&mut self, gpu: GpuId) -> Result<u64, NvStatus> {
        assert_eq!(gpu, GpuId(3));
        self.events.push(WaitEvent::GpuTime);
        self.sample()
    }
    fn gpu_delay_ns(&mut self, gpu: GpuId, duration: u64) -> Result<(), NvStatus> {
        self.held();
        assert_eq!(gpu, GpuId(3));
        assert_eq!(duration, 5000);
        self.events.push(WaitEvent::GpuDelay);
        let mut state = self.timer.take().unwrap();
        let result = match timer::delay::Service::new(
            self,
            &mut state,
            core::num::NonZeroU32::new(512).unwrap(),
        ) {
            Ok(mut service) => service
                .delay_ns(duration as u32, core::num::NonZeroU32::new(512).unwrap())
                .map_err(|_| NvStatus(0x40)),
            Err(e) => Err(e),
        };
        self.timer = Some(state);
        let executed = result?;
        assert_eq!(executed, NvStatus::OK);
        Ok(())
    }
    fn os_delay_us(&mut self, _: u32) -> Result<(), NvStatus> {
        panic!("no OS_DELAY")
    }
    fn yield_cpu(&mut self, gpu: Option<GpuId>, quiet: bool) -> Result<(), NvStatus> {
        assert_eq!(gpu, Some(GpuId(3)));
        self.events.push(WaitEvent::Yield(self.thread.address()));
        let s = &mut self.thread;
        thread::yield_current(&mut s.services, &s.database, quiet, || {
            Ok(thread::Lookup::Found(&mut s.node))
        })
    }
    fn thread_timeout(&mut self, gpu: Option<GpuId>) -> Result<NvStatus, NvStatus> {
        assert_eq!(gpu, Some(GpuId(3)));
        self.events.push(WaitEvent::Check(self.thread.address()));
        let s = &mut self.thread;
        thread::check_current(
            &mut s.services,
            &s.database,
            Some(thread::Gpu {
                id: GpuId(3),
                instance: 0,
                attached_915: true,
                reset_918: 0,
            }),
            None,
            || Ok(thread::Lookup::Found(&mut s.node)),
        )
    }
    fn journal_timeout(&mut self, _: Option<GpuId>, _: u32) -> Result<(), NvStatus> {
        panic!("journal bypassed")
    }
    fn log_gpu_deadline(&mut self, _: u64, _: u64) -> Result<(), NvStatus> {
        panic!("journal bypassed")
    }
}
impl nv_rs_core::mmu::rm_tlb::FlushServices for OneContext<'_> {
    fn reset_current_thread_timeout(&mut self) -> Result<NvStatus, NvStatus> {
        self.held();
        self.events.push(WaitEvent::Reset(self.thread.address()));
        if self.fail_reset {
            return Err(NvStatus(0x51));
        }
        let s = &mut self.thread;
        thread::reset_current(&mut s.services, &s.database, || {
            Ok(thread::Lookup::Found(&mut s.node))
        })
    }
    fn blocked_91e(&mut self, gpu: GpuId) -> Result<bool, NvStatus> {
        self.held();
        assert_eq!(gpu, GpuId(3));
        self.events.push(WaitEvent::Blocked);
        Ok(false)
    }
}
fn context_session(gpu_clock: bool) -> timeout::Session {
    timeout::Session::new(
        timeout::Data {
            default_us: 1000,
            default_flags: (if gpu_clock {
                timeout::GPU_TIMER
            } else {
                timeout::OS_TIMER
            }) | timeout::BYPASS_JOURNAL,
            gpu: Some(GpuId(3)),
        },
        core::num::NonZeroU32::new(32).unwrap(),
    )
}
#[test]
fn one_real_guard_and_one_thread_node_compose_os_and_gpu_timer_waits_without_aliases() {
    use super::shared_bar2::Progress;
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for gpu_clock in [false, true] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            let mut owner = root(gpu, pci);
            let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
            let states = [0xc, 0];
            fixture_bind_config(states.as_ptr(), 2, false);
            fixture_tlb_config(false, false);
            let mut op = lease.lock_register_io().unwrap();
            owner.freeze(&mut op).unwrap();
            owner.issue_bind(&mut op, BindMode::Virtual).unwrap();
            let mut context = OneContext::new(&mut op);
            let mut session = context_session(gpu_clock);
            context.gpu = GpuId(4);
            assert_eq!(
                owner.begin_wait_on(&mut context, &mut session),
                Err(Error::ForeignSession)
            );
            assert!(context.events.is_empty());
            context.gpu = GpuId(3);
            assert_eq!(
                owner.begin_wait_on(&mut context, &mut session).unwrap(),
                Progress::Pending
            );
            assert_eq!(
                owner.poll_bind_on(&mut context, &mut session).unwrap(),
                Progress::Pending
            );
            assert_eq!(
                owner.poll_bind_on(&mut context, &mut session).unwrap(),
                Progress::Complete
            );
            owner.begin_tlb_on(&mut context, &mut session).unwrap();
            for _ in 0..8 {
                if owner.poll_tlb_on(&mut context, &mut session).unwrap() == Progress::Complete {
                    break;
                }
            }
            assert_eq!(owner.phase(), Ok(Phase::Active));
            let address = context.thread.address();
            assert!(context.events.contains(&WaitEvent::Yield(address)));
            assert!(context.events.contains(&WaitEvent::Check(address)));
            assert_eq!(
                context
                    .events
                    .iter()
                    .filter(|e| **e == WaitEvent::Reset(address))
                    .count(),
                2
            );
            let reset = context
                .events
                .iter()
                .position(|e| *e == WaitEvent::Reset(address))
                .unwrap();
            let flush = context
                .events
                .iter()
                .position(|e| *e == WaitEvent::Write(0x70000, 1))
                .unwrap();
            assert!(reset < flush);
            assert_eq!(
                context
                    .events
                    .iter()
                    .filter_map(|e| if let WaitEvent::Write(o, v) = e {
                        Some((*o, *v))
                    } else {
                        None
                    })
                    .collect::<Vec<_>>(),
                vec![
                    (
                        0x100cb8,
                        ((owner.root_address().unwrap() >> 12) as u32) << 4
                    ),
                    (0x100cec, 0),
                    (0x100cbc, 0x800000c1),
                    (0x70000, 1),
                    (0x70000, 1)
                ]
            );
            assert_eq!(context.events.contains(&WaitEvent::GpuDelay), gpu_clock);
            assert_eq!(context.events.contains(&WaitEvent::GpuTime), gpu_clock);
            // Retain owner after the modeled activation; no physical GPU was accessed.
            owner
                .retire_after_gpu_quiescence(Some(context.operation))
                .unwrap();
            drop(context);
            drop(op);
            fixture_bind_disable();
            fixture_tlb_disable();
            owner.close().unwrap();
            drop(lease);
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(fixture_module_pins(), 0);
        }
    }
}
#[test]
fn combined_context_unavailable_thread_reset_retains_all_root_backing() {
    use super::shared_bar2::Progress;
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        let mut owner = root(gpu, pci);
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        let states = [0u32];
        fixture_bind_config(states.as_ptr(), 1, false);
        fixture_tlb_config(false, false);
        let mut op = lease.lock_register_io().unwrap();
        owner.freeze(&mut op).unwrap();
        owner.issue_bind(&mut op, BindMode::Virtual).unwrap();
        let mut c = OneContext::new(&mut op);
        let mut s = context_session(false);
        owner.begin_wait_on(&mut c, &mut s).unwrap();
        assert_eq!(
            owner.poll_bind_on(&mut c, &mut s).unwrap(),
            Progress::Complete
        );
        owner.begin_tlb_on(&mut c, &mut s).unwrap();
        for _ in 0..2 {
            assert_eq!(
                owner.poll_tlb_on(&mut c, &mut s).unwrap(),
                Progress::Pending
            );
        }
        c.fail_reset = true;
        assert_eq!(
            owner.poll_tlb_on(&mut c, &mut s),
            Err(Error::Tlb(nv_rs_core::mmu::rm_tlb::Error::Service(
                NvStatus(0x51)
            )))
        );
        assert_eq!(owner.phase(), Ok(Phase::Failed));
        assert!(!c.events.contains(&WaitEvent::Write(0x70000, 1)));
        assert_eq!(fixture_live_dma(), 23);
        assert!(owner.close().is_err());
        owner
            .retire_after_gpu_quiescence(Some(c.operation))
            .unwrap();
        drop(c);
        drop(op);
        fixture_bind_disable();
        fixture_tlb_disable();
        owner.close().unwrap();
        drop(lease);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(fixture_module_pins(), 0);
    }
}
