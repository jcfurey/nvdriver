use super::fault_bar2::{FaultBar2, HiddenRange, Phase};
use super::fault_owner::FaultOwner;
use super::fault_ring::Gv100Registers;
use super::*;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::registers::RegisterIo;
struct NeverIo;
impl RegisterIo for NeverIo {
    fn read32(&mut self, _: u32) -> Result<u32, NvStatus> {
        panic!("unpublished BAR2 touched hardware")
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
        panic!("unpublished BAR2 touched hardware")
    }
}
type Registers = Gv100Registers<NeverIo>;
unsafe extern "C" {
    fn fixture_volta_fault_sys_pte(address: u64) -> u64;
}
unsafe fn fault(
    gpu: *mut kernel_gpu::KernelGpu,
    pci: *mut c_void,
    entries: u32,
) -> FaultOwner<Registers> {
    unsafe {
        let lease = kernel_gpu::GpuLease::acquire_pinned(gpu).unwrap();
        match FaultOwner::prepare(lease, pci, 32, entries) {
            Ok(o) => o,
            Err(_) => panic!("fault owner"),
        }
    }
}
#[test]
fn actual_owned_bar2_candidate_maps_all_rounded_pages_and_retains_frozen_owners() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let owner = fault(gpu, pci, 129); //4128 logical bytes must own two full PTE pages.
        let dma = owner.dma_address().unwrap();
        let mut candidate = FaultBar2::<_, 8>::new(
            owner,
            HiddenRange {
                start: 0x101ff000,
                end_exclusive: 0x1020f000,
            },
        );
        candidate.initialize(pci, 32).unwrap();
        assert_eq!(candidate.phase(), Phase::Staged);
        assert_eq!(candidate.mapped_pages(), 2);
        assert_eq!(candidate.backing_extent(), Some((dma, 8192)));
        assert_eq!(candidate.unpublished_virtual_address().unwrap(), 0x101ff000);
        assert_ne!(candidate.unpublished_virtual_address().unwrap(), dma);
        assert_eq!(candidate.unpublished_root_address().unwrap() & 4095, 0);
        for page in 0..2 {
            assert_eq!(
                candidate.inspect_page(page).unwrap()[4],
                fixture_volta_fault_sys_pte(dma + page * 4096)
            );
        }
        assert!(candidate.inspect_page(2).is_err());
        assert_eq!(fixture_live_dma(), 7); //one fault allocation +six real nodes across a 2MiB boundary.
        candidate.freeze().unwrap();
        assert_eq!(candidate.phase(), Phase::Frozen);
        assert!(candidate.close_unpublished().is_err());
        assert!(candidate.inspect_page(0).is_err());
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(destroyed.load(Ordering::Acquire), 0);
        // No root, producer or IRQ was ever installed in this host fixture.
        candidate.thaw_after_gpu_quiescence().unwrap();
        fixture_fail_context_closes(1);
        assert!(candidate.close_unpublished().is_err());
        assert_eq!(candidate.phase(), Phase::Closing);
        assert_eq!(fixture_module_pins(), 1);
        assert_eq!(fixture_live_dma(), 1);
        candidate.close_unpublished().unwrap();
        assert_eq!(candidate.phase(), Phase::Closed);
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(fixture_module_pins(), 0);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
    }
}
#[test]
fn partial_table_capacity_failure_retains_target_and_reservation_for_cleanup() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let mut candidate = FaultBar2::<_, 4>::new(
            fault(gpu, pci, 4),
            HiddenRange {
                start: 0x10000000,
                end_exclusive: 0x10010000,
            },
        );
        assert!(candidate.initialize(pci, 32).is_err());
        assert_eq!(candidate.phase(), Phase::Failed);
        assert_eq!(candidate.mapped_pages(), 0);
        assert!(candidate.unpublished_virtual_address().is_err());
        assert!(candidate.initialize(pci, 32).is_err()); //no replay of partial mapping.
        assert!(fixture_live_dma() >= 1);
        assert_eq!(fixture_module_pins(), 1);
        candidate.close_unpublished().unwrap();
        assert_eq!(fixture_live_dma(), 0);
        assert_eq!(fixture_module_pins(), 0);
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
    }
}
#[test]
fn invalid_hidden_bounds_or_capacity_cannot_publish_mapping() {
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for range in [
        HiddenRange {
            start: 0x10000001,
            end_exclusive: 0x10010000,
        },
        HiddenRange {
            start: 0x10000000,
            end_exclusive: 0x10001000,
        },
        HiddenRange {
            start: (1u64 << 49) - 4096,
            end_exclusive: (1u64 << 49) + 4096,
        },
    ] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
            let mut candidate = FaultBar2::<_, 8>::new(fault(gpu, pci, 129), range);
            assert!(candidate.initialize(pci, 32).is_err());
            assert_eq!(candidate.phase(), Phase::Failed);
            assert_eq!(fixture_live_dma(), 1);
            assert_eq!(fixture_module_pins(), 1);
            candidate.close_unpublished().unwrap();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}
unsafe extern "C" {
    fn fixture_bar2_instance_low(address: u64, big64: u32, volatile_root: u32) -> u64;
    fn fixture_volta_sparse_pte() -> u64;
}
#[test]
fn full_board_windows_and_selected_format_construct_actual_bar2_instance() {
    use nv_rs_core::{
        gpu::RuntimeVariant,
        mmu::bar2::{BoardPlan, Formats, HiddenDemand, Window},
    };
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for big_page in [0, 65536, 131072] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
            let formats =
                Formats::initialize_selected(RuntimeVariant::PfMonolithic, big_page).unwrap();
            let format = formats.default_format().unwrap();
            let demand = HiddenDemand::from_actual(129 * 32, 4096, &[512, 512], 2048).unwrap();
            assert_eq!(demand.bytes(), 16384);
            let hidden = Window::new(0x200000, 0x204000).unwrap();
            let plan = BoardPlan::from_actual(
                format,
                Some(Window::new(0, 0x200000).unwrap()),
                hidden,
                demand,
                0,
            )
            .unwrap();
            let mut candidate = FaultBar2::<_, 8>::new(
                fault(gpu, pci, 129),
                HiddenRange {
                    start: hidden.start(),
                    end_exclusive: hidden.end_exclusive(),
                },
            );
            candidate.initialize_board(pci, 32, plan).unwrap();
            assert_eq!(candidate.board_plan(), Some(plan));
            assert_eq!(candidate.sparse_pages(), 516);
            for va in [0, 0x1000, 0x1ff000, 0x202000, 0x203000] {
                assert_eq!(
                    candidate.inspect_virtual_page(va).unwrap()[4],
                    fixture_volta_sparse_pte()
                );
            }
            for page in 0..2 {
                let dma = candidate.backing_extent().unwrap().0;
                assert_eq!(
                    candidate.inspect_page(page).unwrap()[4],
                    fixture_volta_fault_sys_pte(dma + page * 4096)
                );
            }
            assert!(candidate.inspect_virtual_page(0x204000).is_err());
            candidate.prepare_instance(pci, 32).unwrap();
            let root = candidate.unpublished_root_address().unwrap();
            assert_eq!(candidate.unpublished_instance_address().unwrap() & 4095, 0);
            let mut words = [0u8; 16];
            candidate.inspect_instance(0x200, &mut words).unwrap();
            assert_eq!(
                u32::from_le_bytes(words[0..4].try_into().unwrap()) as u64,
                fixture_bar2_instance_low(root, u32::from(format.big_page_size() == 65536), 1)
            );
            assert_eq!(
                u32::from_le_bytes(words[4..8].try_into().unwrap()),
                (root >> 32) as u32
            );
            assert_eq!(
                u64::from_le_bytes(words[8..16].try_into().unwrap()),
                plan.va_limit()
            );
            assert_eq!(fixture_live_dma(), 8); //fullvisible/hidden tree6nodes+fault+instance.
            candidate.freeze().unwrap();
            assert!(candidate.close_unpublished().is_err());
            assert!(candidate.inspect_instance(0x200, &mut words).is_err());
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(fixture_module_pins(), 1);
            candidate.thaw_after_gpu_quiescence().unwrap();
            fixture_fail_context_closes(1);
            assert!(candidate.close_unpublished().is_err());
            assert_eq!(fixture_module_pins(), 1);
            assert_eq!(fixture_live_dma(), 7);
            candidate.close_unpublished().unwrap();
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(fixture_module_pins(), 0);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}
#[test]
fn board_plan_rejects_fault_size_surrogate_and_full_range_capacity_failure() {
    use nv_rs_core::{
        gpu::RuntimeVariant,
        mmu::bar2::{BoardPlan, Formats, HiddenDemand, Window},
    };
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for mismatch in [true, false] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
            let format = Formats::initialize_selected(RuntimeVariant::PfMonolithic, 65536)
                .unwrap()
                .default_format()
                .unwrap();
            let demand =
                HiddenDemand::from_actual(if mismatch { 128 } else { 129 * 32 }, 4096, &[], 4096)
                    .unwrap();
            let hidden = Window::new(0x200000, 0x204000).unwrap();
            let plan = BoardPlan::from_actual(
                format,
                Some(Window::new(0, 0x200000).unwrap()),
                hidden,
                demand,
                0,
            )
            .unwrap();
            let mut candidate = FaultBar2::<_, 5>::new(
                fault(gpu, pci, 129),
                HiddenRange {
                    start: hidden.start(),
                    end_exclusive: hidden.end_exclusive(),
                },
            );
            assert!(candidate.initialize_board(pci, 32, plan).is_err());
            assert_eq!(candidate.phase(), Phase::Failed);
            //With5tables one small mapping fits, but the fullboard second leaf
            //cannot be reserved. It must not silently fall back to that mapping.
            if mismatch {
                assert_eq!(candidate.sparse_pages(), 0);
            } else {
                assert_eq!(candidate.sparse_pages(), 512);
            }
            assert!(candidate.unpublished_instance_address().is_err());
            assert!(candidate.unpublished_virtual_address().is_err());
            assert_eq!(fixture_module_pins(), 1);
            candidate.close_unpublished().unwrap();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}
unsafe extern "C" {
    fn fixture_bind_config(states: *const u32, count: u32, fail_write: bool);
    fn fixture_bind_last_word() -> u32;
    fn fixture_bind_status_reads() -> u32;
    fn fixture_bind_disable();
    fn fixture_fault_size_locked() -> bool;
}
#[derive(Default)]
pub(super) struct BindTime {
    now: u64,
    step: u64,
    reset: bool,
    reset918: u16,
    reset926: bool,
}
impl nv_rs_core::gpu::timeout::Io for BindTime {
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus> {
        let now = self.now;
        self.now += self.step;
        Ok(now)
    }
    fn tick_resolution_ns(&mut self) -> Result<u64, NvStatus> {
        Ok(1)
    }
    fn gpu_state(
        &mut self,
        gpu: nv_rs_core::gpu::timeout::GpuId,
    ) -> Result<nv_rs_core::gpu::timeout::GpuState, NvStatus> {
        assert_eq!(gpu, nv_rs_core::gpu::timeout::GpuId(3));
        Ok(nv_rs_core::gpu::timeout::GpuState {
            attached_915: true,
            reset_917: self.reset,
            reset_918: self.reset918,
            reset_926: self.reset926,
            emulation_90e: false,
            timer_present: false,
        })
    }
    fn timer_candidates(
        &mut self,
        _: nv_rs_core::gpu::timeout::GpuId,
    ) -> Result<nv_rs_core::gpu::timeout::TimerCandidates, NvStatus> {
        panic!("OS-clock binding requested GPU timer")
    }
    fn gpu_time_ns(&mut self, _: nv_rs_core::gpu::timeout::GpuId) -> Result<u64, NvStatus> {
        panic!("unexpected GPU time")
    }
    fn gpu_delay_ns(&mut self, _: nv_rs_core::gpu::timeout::GpuId, _: u64) -> Result<(), NvStatus> {
        panic!("unexpected GPU delay")
    }
    fn os_delay_us(&mut self, _: u32) -> Result<(), NvStatus> {
        panic!("unexpected OS delay")
    }
    fn yield_cpu(
        &mut self,
        _: Option<nv_rs_core::gpu::timeout::GpuId>,
        _: bool,
    ) -> Result<(), NvStatus> {
        panic!("bypassed yield")
    }
    fn thread_timeout(
        &mut self,
        _: Option<nv_rs_core::gpu::timeout::GpuId>,
    ) -> Result<NvStatus, NvStatus> {
        panic!("bypassed thread timeout")
    }
    fn journal_timeout(
        &mut self,
        _: Option<nv_rs_core::gpu::timeout::GpuId>,
        _: u32,
    ) -> Result<(), NvStatus> {
        panic!("bypassed journal")
    }
    fn log_gpu_deadline(&mut self, _: u64, _: u64) -> Result<(), NvStatus> {
        panic!("unexpected GPU log")
    }
}
pub(super) fn bind_session() -> nv_rs_core::gpu::timeout::Session {
    use nv_rs_core::gpu::timeout::{self, Data, GpuId, Session};
    Session::new(
        Data {
            default_us: 1,
            default_flags: timeout::OS_TIMER
                | timeout::BYPASS_THREAD_STATE
                | timeout::BYPASS_JOURNAL
                | timeout::BYPASS_CPU_YIELD,
            gpu: Some(GpuId(3)),
        },
        core::num::NonZeroU32::new(4).unwrap(),
    )
}
unsafe fn bind_candidate(
    gpu: *mut kernel_gpu::KernelGpu,
    pci: *mut c_void,
) -> FaultBar2<Registers, 8> {
    unsafe {
        use nv_rs_core::{
            gpu::RuntimeVariant,
            mmu::bar2::{BoardPlan, Formats, HiddenDemand, Window},
        };
        let format = Formats::initialize_selected(RuntimeVariant::PfMonolithic, 65536)
            .unwrap()
            .default_format()
            .unwrap();
        let demand = HiddenDemand::from_actual(129 * 32, 4096, &[512, 512], 2048).unwrap();
        let hidden = Window::new(0x200000, 0x204000).unwrap();
        let plan = BoardPlan::from_actual(
            format,
            Some(Window::new(0, 0x200000).unwrap()),
            hidden,
            demand,
            0,
        )
        .unwrap();
        let mut candidate = FaultBar2::new(
            fault(gpu, pci, 129),
            HiddenRange {
                start: hidden.start(),
                end_exclusive: hidden.end_exclusive(),
            },
        );
        candidate.initialize_board(pci, 32, plan).unwrap();
        candidate.prepare_instance(pci, 32).unwrap();
        candidate.freeze().unwrap();
        candidate
    }
}
#[test]
fn actual_bind_issue_fence_status_and_expired_clear_order_then_physical_retirement() {
    use super::fault_bar2::{BindMode, BindPhase, BindPoll};
    use nv_rs_core::gpu::timeout::GpuId;
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = super::fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
        let mut candidate = bind_candidate(gpu, pci);
        let instance = candidate.unpublished_instance_address().unwrap();
        let statuses = [0xc, 0];
        fixture_bind_config(statuses.as_ptr(), 2, false);
        candidate.issue_bind(BindMode::Virtual, GpuId(3)).unwrap();
        assert_eq!(
            fixture_bind_last_word(),
            0xe0000000 | ((instance >> 12) as u32)
        );
        assert!(fixture_fault_size_locked());
        assert_eq!(fixture_module_pins(), 2);
        let mut timing = BindTime {
            now: 0,
            step: 2000,
            reset: false,
            ..BindTime::default()
        };
        let mut session = bind_session();
        assert_eq!(
            candidate.begin_bind_wait(&mut timing, &mut session),
            Ok(BindPoll::Pending)
        );
        assert_eq!(
            candidate.poll_bind(&mut timing, &mut session),
            Ok(BindPoll::Pending)
        );
        assert_eq!(
            candidate.bind_progress().unwrap().last_timeout,
            NvStatus(0x65)
        );
        assert_eq!(
            candidate.poll_bind(&mut timing, &mut session),
            Ok(BindPoll::Complete)
        );
        assert_eq!(
            candidate.bind_progress().unwrap().phase,
            BindPhase::Complete
        );
        assert_eq!(fixture_bind_status_reads(), 2);
        assert!(!fixture_fault_size_locked());
        assert_eq!(fixture_module_pins(), 1);
        assert!(candidate.close_unpublished().is_err()); //bind completion is not DMA quiescence.
        let statuses = [0];
        fixture_bind_config(statuses.as_ptr(), 1, false);
        candidate.issue_bind(BindMode::Physical, GpuId(3)).unwrap();
        assert_eq!(fixture_bind_last_word(), 0x40000000);
        let mut session = bind_session();
        candidate
            .begin_bind_wait(&mut timing, &mut session)
            .unwrap();
        assert_eq!(
            candidate.poll_bind(&mut timing, &mut session),
            Ok(BindPoll::Complete)
        );
        fixture_bind_disable();
        //No DMA request/IRQ/producer ever ran in this actual-C host fixture.
        candidate.thaw_after_gpu_quiescence().unwrap();
        candidate.close_unpublished().unwrap();
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
    }
}
#[test]
fn bind_timeout_reset_skip_and_uncertain_mmio_retain_every_pin_for_explicit_recovery() {
    use super::fault_bar2::{BindMode, BindPhase, BindPoll, Error};
    use nv_rs_core::gpu::timeout::GpuId;
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for (reset, write_fail, wrong_session) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) =
                super::fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            let mut candidate = bind_candidate(gpu, pci);
            let states = [0xc];
            fixture_bind_config(states.as_ptr(), 1, write_fail);
            let issued = candidate.issue_bind(BindMode::Virtual, GpuId(3));
            let mut timing = BindTime {
                now: 0,
                step: 2000,
                reset,
                ..BindTime::default()
            };
            let mut session = if wrong_session {
                use nv_rs_core::gpu::timeout::{Data, Session, BYPASS_THREAD_STATE, OS_TIMER};
                Session::new(
                    Data {
                        default_us: 1,
                        default_flags: OS_TIMER | BYPASS_THREAD_STATE,
                        gpu: Some(GpuId(4)),
                    },
                    core::num::NonZeroU32::new(4).unwrap(),
                )
            } else {
                bind_session()
            };
            if write_fail {
                assert!(issued.is_err());
                assert_eq!(candidate.bind_progress().unwrap().phase, BindPhase::Failed);
            } else {
                issued.unwrap();
                if wrong_session {
                    assert_eq!(
                        candidate.begin_bind_wait(&mut timing, &mut session),
                        Err(Error::SessionGpuMismatch)
                    );
                    assert_eq!(fixture_bind_status_reads(), 0);
                } else if reset {
                    assert_eq!(
                        candidate.begin_bind_wait(&mut timing, &mut session),
                        Ok(BindPoll::ResetSkipped)
                    );
                    assert_eq!(
                        candidate.bind_progress().unwrap().phase,
                        BindPhase::ResetSkipped
                    );
                    assert_eq!(fixture_bind_status_reads(), 0);
                } else {
                    candidate
                        .begin_bind_wait(&mut timing, &mut session)
                        .unwrap();
                    candidate.poll_bind(&mut timing, &mut session).unwrap();
                    assert_eq!(
                        candidate.poll_bind(&mut timing, &mut session),
                        Err(Error::Timeout)
                    );
                    let reads = fixture_bind_status_reads();
                    assert!(candidate.poll_bind(&mut timing, &mut session).is_err());
                    assert_eq!(fixture_bind_status_reads(), reads);
                }
            }
            assert_eq!(fixture_live_dma(), 8);
            assert_eq!(fixture_module_pins(), 2);
            assert!(candidate.close_unpublished().is_err());
            candidate.release_bind_guard_for_recovery();
            assert!(!fixture_fault_size_locked());
            assert_eq!(fixture_module_pins(), 1);
            let states = [0];
            fixture_bind_config(states.as_ptr(), 1, false);
            timing.reset = false;
            candidate.issue_bind(BindMode::Physical, GpuId(3)).unwrap();
            let mut session = bind_session();
            candidate
                .begin_bind_wait(&mut timing, &mut session)
                .unwrap();
            assert_eq!(
                candidate.poll_bind(&mut timing, &mut session),
                Ok(BindPoll::Complete)
            );
            fixture_bind_disable();
            candidate.thaw_after_gpu_quiescence().unwrap();
            candidate.close_unpublished().unwrap();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
            assert_eq!(fixture_module_pins(), 0);
        }
    }
}
#[path = "../../src/nvidia/src/mmu/bar2_bind_vectors.rs"]
mod native_bind;
#[test]
fn native_bind_status_reads_and_outcomes_match_actual_kernel_path() {
    use super::fault_bar2::{BindMode, BindPhase, BindPoll, Error};
    use nv_rs_core::gpu::timeout::{self, Data, GpuId, Session};
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for row in native_bind::VECTORS
        .iter()
        .filter(|row| row.virtual_mode && row.aperture == 2 && row.address == 0x100000)
    {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) =
                super::fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            let mut candidate = bind_candidate(gpu, pci);
            fixture_bind_config(row.statuses.as_ptr(), row.status_count as u32, false);
            candidate.issue_bind(BindMode::Virtual, GpuId(3)).unwrap();
            let instance = candidate.unpublished_instance_address().unwrap();
            assert_eq!(fixture_bind_last_word() & 0xf0000000, row.word & 0xf0000000);
            assert_eq!(
                fixture_bind_last_word() & 0x0fffffff,
                (instance >> 12) as u32
            );
            let mut timing = BindTime {
                now: 0,
                step: if row.checks[0] == 0x65 { 2000 } else { 0 },
                reset: row.reset & 1 != 0,
                reset918: if row.reset & 2 != 0 { 0x100 } else { 0 },
                reset926: row.reset & 4 != 0,
            };
            let no_timer = row.checks[0] == 0x40;
            let flags = timeout::BYPASS_THREAD_STATE
                | timeout::BYPASS_JOURNAL
                | timeout::BYPASS_CPU_YIELD
                | if no_timer { 0 } else { timeout::OS_TIMER };
            let mut session = Session::new(
                Data {
                    default_us: 1,
                    default_flags: flags,
                    gpu: Some(GpuId(3)),
                },
                core::num::NonZeroU32::new(8).unwrap(),
            );
            let mut result = candidate.begin_bind_wait(&mut timing, &mut session);
            for _ in 0..4 {
                if result != Ok(BindPoll::Pending) {
                    break;
                }
                result = candidate.poll_bind(&mut timing, &mut session);
            }
            if row.reset != 0 {
                assert_eq!(result, Ok(BindPoll::ResetSkipped));
                assert_ne!(
                    candidate.bind_progress().unwrap().phase,
                    BindPhase::Complete
                );
            } else if row.expected == 0x65 {
                assert_eq!(result, Err(Error::Timeout));
            } else {
                assert_eq!(result, Ok(BindPoll::Complete));
            }
            assert_eq!(fixture_bind_status_reads(), row.reads);
            candidate.release_bind_guard_for_recovery();
            let statuses = [0];
            fixture_bind_config(statuses.as_ptr(), 1, false);
            timing.reset = false;
            timing.reset918 = 0;
            timing.reset926 = false;
            candidate.issue_bind(BindMode::Physical, GpuId(3)).unwrap();
            let mut session = bind_session();
            candidate
                .begin_bind_wait(&mut timing, &mut session)
                .unwrap();
            assert_eq!(
                candidate.poll_bind(&mut timing, &mut session),
                Ok(BindPoll::Complete)
            );
            fixture_bind_disable();
            candidate.thaw_after_gpu_quiescence().unwrap();
            candidate.close_unpublished().unwrap();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(destroyed.load(Ordering::Acquire), 1);
            assert_eq!(closed.load(Ordering::Acquire), 0);
        }
    }
}
#[test]
fn large_board_plan_reserves_all_32m_visible_pages_and_entire_hidden_demand() {
    use nv_rs_core::{
        gpu::RuntimeVariant,
        mmu::bar2::{BoardPlan, Formats, HiddenDemand, Window},
    };
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    let destroyed = AtomicU32::new(0);
    let retries = AtomicU32::new(0);
    let closed = AtomicI32::new(-999);
    unsafe {
        let (gpu, pci) = prepare_pinned_gpu(&destroyed, &retries, &closed);
        let format = Formats::initialize_selected(RuntimeVariant::PfMonolithic, 65536)
            .unwrap()
            .default_format()
            .unwrap();
        let demand = HiddenDemand::from_actual(10240 * 32, 10240 * 32, &[2048], 65536).unwrap();
        let start = 32 * 1024 * 1024;
        let end = start + u64::from(demand.bytes());
        let hidden = Window::new(start, end).unwrap();
        let plan = BoardPlan::from_actual(
            format,
            Some(Window::new(0, start).unwrap()),
            hidden,
            demand,
            0,
        )
        .unwrap();
        let mut candidate = FaultBar2::<_, 32>::new(
            fault(gpu, pci, 10240),
            HiddenRange {
                start,
                end_exclusive: end,
            },
        );
        candidate.initialize_board(pci, 32, plan).unwrap();
        assert_eq!(
            candidate.sparse_pages(),
            (start + u64::from(demand.bytes())) / 4096
        );
        assert_eq!(candidate.mapped_pages(), 80);
        assert_eq!(
            candidate.inspect_virtual_page(start - 4096).unwrap()[4],
            fixture_volta_sparse_pte()
        );
        assert_eq!(
            candidate.inspect_virtual_page(end - 4096).unwrap()[4],
            fixture_volta_sparse_pte()
        );
        candidate.prepare_instance(pci, 32).unwrap();
        assert_eq!(fixture_live_dma(), 23); //21real hierarchy nodes,target,instance.
        candidate.close_unpublished().unwrap();
        kernel_gpu::nv_rs_gpu_mark_removed(gpu);
        fixture_pci_remove(pci);
        kernel_gpu::nv_rs_gpu_release_driver(gpu);
        assert_eq!(destroyed.load(Ordering::Acquire), 1);
        assert_eq!(closed.load(Ordering::Acquire), 0);
        assert_eq!(fixture_live_dma(), 0);
    }
}

unsafe extern "C" {
    fn fixture_tlb_config(fail: bool, busy: bool);
    fn fixture_tlb_disable();
    fn fixture_tlb_flush_count() -> u32;
    fn fixture_tlb_target_low() -> u32;
    fn fixture_tlb_target_high() -> u32;
    fn fixture_tlb_trigger() -> u32;
}
#[derive(Default)]
pub(super) struct FlushOwner {
    resets: u32,
}
impl nv_rs_core::mmu::rm_tlb::FlushServices for FlushOwner {
    fn reset_current_thread_timeout(&mut self) -> Result<NvStatus, NvStatus> {
        self.resets += 1;
        Ok(NvStatus(0x40))
    }
    fn blocked_91e(&mut self, gpu: nv_rs_core::gpu::timeout::GpuId) -> Result<bool, NvStatus> {
        assert_eq!(gpu, nv_rs_core::gpu::timeout::GpuId(3));
        Ok(false)
    }
}
#[test]
fn actual_owned_root_tlb_target_ack_pair_sysmembars_and_uncertain_failure_pins() {
    use super::fault_bar2::{BindMode, BindPoll};
    use nv_rs_core::{gpu::timeout::GpuId, mmu::rm_tlb};
    let _lock = OS_MOCK_LOCK.lock().unwrap();
    for failure in [false, true] {
        let destroyed = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let closed = AtomicI32::new(-999);
        unsafe {
            let (gpu, pci) =
                super::fault_owner_ffi::prepare_size_gpu(&destroyed, &retries, &closed);
            let mut c = bind_candidate(gpu, pci);
            let root = c.unpublished_root_address().unwrap();
            let clear = [0];
            fixture_bind_config(clear.as_ptr(), 1, false);
            c.issue_bind(BindMode::Virtual, GpuId(3)).unwrap();
            let mut time = BindTime::default();
            let mut session = bind_session();
            c.begin_bind_wait(&mut time, &mut session).unwrap();
            assert_eq!(
                c.poll_bind(&mut time, &mut session).unwrap(),
                BindPoll::Complete
            );
            fixture_tlb_config(failure, false);
            let mut services = FlushOwner::default();
            c.begin_tlb_completion(&mut time, &mut session).unwrap();
            if failure {
                assert!(c
                    .poll_tlb_completion(&mut time, &mut session, &mut services)
                    .is_err());
                assert_eq!(c.tlb_phase(), Some(rm_tlb::Phase::Failed));
                assert!(fixture_fault_size_locked());
                assert_eq!(fixture_module_pins(), 2);
                assert_eq!(fixture_live_dma(), 8);
                assert!(c.close_unpublished().is_err());
                assert_eq!(services.resets, 0);
                assert_eq!(fixture_tlb_flush_count(), 0);
                c.release_bind_guard_for_recovery();
            } else {
                for _ in 0..8 {
                    if c.poll_tlb_completion(&mut time, &mut session, &mut services)
                        .unwrap()
                        == rm_tlb::Poll::Complete
                    {
                        break;
                    }
                }
                assert_eq!(c.tlb_phase(), Some(rm_tlb::Phase::Complete));
                assert_eq!(services.resets, 2);
                assert_eq!(fixture_tlb_flush_count(), 2);
                assert!(!fixture_fault_size_locked());
                assert_eq!(fixture_live_dma(), 8);
                assert!(c.close_unpublished().is_err());
            }
            assert_eq!(fixture_tlb_target_low(), ((root >> 12) as u32) << 4);
            assert_eq!(fixture_tlb_target_high(), (root >> 40) as u32);
            assert_eq!(fixture_tlb_trigger(), 0x800000c1);
            fixture_tlb_disable();
            fixture_bind_config(clear.as_ptr(), 1, false);
            c.issue_bind(BindMode::Physical, GpuId(3)).unwrap();
            c.begin_bind_wait(&mut time, &mut session).unwrap();
            assert_eq!(
                c.poll_bind(&mut time, &mut session).unwrap(),
                BindPoll::Complete
            );
            // Only mock hardware existed; no NVIDIA producer or DMA request was issued.
            c.thaw_after_gpu_quiescence().unwrap();
            c.close_unpublished().unwrap();
            fixture_bind_disable();
            kernel_gpu::nv_rs_gpu_mark_removed(gpu);
            fixture_pci_remove(pci);
            kernel_gpu::nv_rs_gpu_release_driver(gpu);
            assert_eq!(fixture_live_dma(), 0);
            assert_eq!(fixture_module_pins(), 0);
        }
    }
}
