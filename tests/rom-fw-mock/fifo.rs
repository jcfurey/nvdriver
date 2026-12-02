struct Policy(u32);
impl crate::fifo_ramfc::Policy for Policy {
    fn register_timeslice(&mut self) -> Result<nv_rs_abi::NvStatus, nv_rs_abi::NvStatus> {
        Ok(nv_rs_abi::NvStatus(0x65))
    }
    fn resolve_copy_engine_runlist(&mut self) -> Result<nv_rs_abi::NvStatus, nv_rs_abi::NvStatus> {
        Ok(nv_rs_abi::NvStatus(self.0))
    }
}
use crate::{
    fifo_memory::{self, FifoMemory},
    gpu::GpuLease,
};
use core::ffi::c_void;
use nv_rs_core::{fifo::RunlistChannel, mmu::ramin::Aperture};
unsafe extern "C" {
    fn fixture_process(allowed: bool);
    fn fixture_failure(at: u32);
    fn fixture_live() -> u32;
    fn fixture_live_dma() -> u32;
    fn fixture_module_pins() -> u32;
    fn fixture_fail_context_closes(count: u32);
}
pub unsafe fn check(lease: &GpuLease, pci: *mut c_void) {
    unsafe {
        assert!(!lease.hardware_ready());
        fixture_process(true);
        fixture_failure(0);
        let references = fixture_module_pins();
        let mut ids = crate::fifo_ids::FifoNamespace::attach_gv100(lease.try_clone().unwrap(), 2)
            .unwrap_or_else(|_| panic!("isolated namespace"));
        assert!(ids.matches_gpu(lease));
        assert_eq!(fixture_live(), 1);
        assert_eq!(fixture_module_pins(), references + 1);
        let mut first = ids.reserve_native_pair().unwrap();
        assert_eq!((first.channel(), first.group()), (Ok(0), Ok(0)));
        assert!(first.matches_gpu(lease));
        let second = ids.reserve_native_pair().unwrap();
        assert_eq!((second.channel(), second.group()), (Ok(1), Ok(1)));
        assert!(ids.reserve_native_pair().is_err());
        assert_eq!(ids.live_count(), Ok(2));
        assert_eq!(ids.close(), Err(crate::fifo_ids::Error::Busy));
        first.mark_gpu_visible().unwrap();
        assert_eq!(
            first.rollback_unpublished(),
            Err(crate::fifo_ids::Error::Published)
        );
        // No device MMIO occurs here: the isolated namespace's hypothetical refs are quiescent.
        first.release_after_gpu_quiescence().unwrap();
        drop(first);
        drop(second);
        assert_eq!(ids.live_count(), Ok(0));
        {
            let recycled = ids.reserve_native_pair().unwrap();
            assert_eq!((recycled.channel(), recycled.group()), (Ok(0), Ok(0)));
        }
        fixture_process(false);
        assert_eq!(ids.close(), Err(crate::fifo_ids::Error::Context));
        assert_eq!(fixture_module_pins(), references + 1);
        fixture_process(true);
        ids.close().unwrap();
        assert_eq!(fixture_live(), 0);
        assert_eq!(fixture_module_pins(), references);
        fixture_failure(1);
        let failed = crate::fifo_ids::FifoNamespace::attach_gv100(lease.try_clone().unwrap(), 2)
            .err()
            .unwrap();
        assert_eq!(failed.error, crate::fifo_ids::Error::Allocation);
        assert!(failed.owner.is_none());
        drop(failed);
        assert_eq!(fixture_live(), 0);
        assert_eq!(fixture_module_pins(), references);
        fixture_failure(0);
        let before = fixture_live_dma();
        let pins = fixture_module_pins();
        let mut memory = FifoMemory::prepare(lease.try_clone().unwrap(), pci, 32)
            .unwrap_or_else(|failure| panic!("FIFO DMA {:?}", failure.error));
        assert_eq!(fixture_live_dma(), before + 2);
        assert_eq!(fixture_module_pins(), pins + 1);
        let userd = memory.userd_address().unwrap();
        let runlist = memory.runlist_address().unwrap();
        assert_eq!(userd & 4095, 0);
        assert_eq!(runlist & 4095, 0);
        assert_ne!(userd, runlist);
        let channel = RunlistChannel {
            tsg: 7,
            channel: 7,
            runqueue: 0,
            instance_address: 0x12345000,
            instance_aperture: Aperture::SystemCoherent,
            userd_address: 0,
            userd_aperture: Aperture::Video,
            timeslice_scale: 3,
            timeslice_timeout: 128,
        };
        // The actual instance here is deliberately only a RAM packet input. No MMIO
        // publication follows, so this fixture does not fabricate an initialized VM.
        memory.configure(channel, 8).unwrap();
        let mut bytes = [0; 32];
        memory.read_unpublished_runlist(&mut bytes).unwrap();
        let words: Vec<_> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes(*b))
            .collect();
        assert_eq!(
            words,
            [
                0x80030001,
                1,
                7,
                0,
                userd as u32 | 0xa0,
                (userd >> 32) as u32,
                0x12345007,
                0
            ]
        );
        use crate::small_vm::{Layout, Program, Role, SmallVm};
        let mut vm = SmallVm::prepare(
            lease.try_clone().unwrap(),
            pci,
            Layout::from_base(0x100000).unwrap(),
            Program {
                code: &[1; 256],
                constants: &[0; 368],
                output_initial: &[0; 256],
                qmd: &[0; 256],
            },
        )
        .unwrap_or_else(|failure| panic!("actual VM {:?}", failure.error));
        assert!(vm.matches_gpu(lease));
        let instance = vm.instance_address().unwrap();
        let mut old = [0u8; 4096];
        vm.read_instance(0, &mut old).unwrap();
        let parameters = nv_rs_core::fifo::RamfcParameters {
            gpfifo_va: vm.gpu_va(Role::Gpfifo).unwrap(),
            gpfifo_entries: 8,
            channel_id: 7,
            veid: 0,
            device_mask: 1,
            default_device: 0,
            acquire_timeout_ms: 0,
            acquire_timeout_enabled: false,
            privileged: false,
            flag_3f9: false,
            engine_mode_84c: None,
            method_buffer: None,
        };
        // This fixture scripts required software policy leaves and never activates
        // the prepared instance; BAR2 method/GR/runtime owners are still absent.
        assert_eq!(
            crate::fifo_ramfc::initialize(&mut vm, lease, parameters, &mut Policy(0x31)),
            Err(crate::fifo_ramfc::Error::Policy(
                nv_rs_core::fifo::Error::Executed(nv_rs_abi::NvStatus(0x31))
            ))
        );
        let mut partial = [0u8; 4];
        vm.read_instance(0xac, &mut partial).unwrap();
        assert_eq!(partial, [0; 4]);
        let outcome =
            crate::fifo_ramfc::initialize(&mut vm, lease, parameters, &mut Policy(0)).unwrap();
        assert_eq!(outcome.timeslice_status, nv_rs_abi::NvStatus(0x65));
        assert_eq!(outcome.flush_status, nv_rs_abi::NvStatus::OK);
        crate::fifo_ramfc::bind_userd(&mut vm, lease, &memory).unwrap();
        let mut now = [0u8; 4096];
        vm.read_instance(0, &mut now).unwrap();
        assert_eq!(&now[0x200..0x218], &old[0x200..0x218]);
        assert_eq!(&now[0x21c..0x220], &old[0x21c..0x220]);
        assert_eq!(&now[0x228..], &old[0x228..]);
        assert_eq!(
            u32::from_le_bytes(now[8..12].try_into().unwrap()),
            userd as u32 | 2
        );
        assert_eq!(
            u32::from_le_bytes(now[0x48..0x4c].try_into().unwrap()),
            parameters.gpfifo_va as u32
        );
        let actual_channel = RunlistChannel {
            instance_address: instance,
            ..channel
        };
        memory.configure(actual_channel, 8).unwrap();
        vm.freeze().unwrap();
        assert!(crate::fifo_ramfc::bind_userd(&mut vm, lease, &memory).is_err());
        memory.freeze().unwrap();
        assert!(memory.frozen());
        assert_eq!(memory.close(), Err(fifo_memory::Error::State));
        assert_eq!(fixture_live_dma(), before + 15);
        assert!(memory.configure(channel, 8).is_err());
        assert!(memory.read_unpublished_runlist(&mut bytes).is_err());
        assert_eq!(memory.read_gp_get(), Ok(0));
        assert_eq!(memory.write_gp_put(7), Ok(()));
        assert!(memory.write_gp_put(8).is_err());
        // No GPU was ever bound/submitted in this fixture, so there are no GPU refs.
        memory.thaw_after_quiescence().unwrap();
        vm.thaw_after_gpu_quiescence().unwrap();
        vm.close().unwrap();
        assert_eq!(fixture_live(), 0);
        fixture_fail_context_closes(1);
        assert!(memory.close().is_err());
        assert_eq!(fixture_live_dma(), before);
        assert_eq!(fixture_module_pins(), pins + 1);
        assert!(memory.userd_address().is_err());
        memory.close().unwrap();
        assert_eq!(fixture_live_dma(), before);
        assert_eq!(fixture_module_pins(), pins);
        let mut failed = FifoMemory::prepare(lease.try_clone().unwrap(), core::ptr::null_mut(), 32)
            .err()
            .unwrap();
        assert_eq!(fixture_live_dma(), before);
        failed.owner.close().unwrap();
        assert_eq!(fixture_module_pins(), pins);
    }
}
