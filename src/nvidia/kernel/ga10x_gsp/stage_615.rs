//! GA102 first-open DMA preparation. No buffer address has been published to
//! the GSP at this stage, including on failure.
use super::{fw_errno, note, Bytes, DmaBuf, Heap, LinuxDma, ENOMEM};
use crate::{gpu::GpuLease, gsp_bringup::LoadedGspFirmware};
use core::sync::atomic::{AtomicBool, Ordering};
use nv_rs_core::gpu::ga10x_gsp::{
    dma_615::{BootBuffers, CoherentDma},
    firmware_615::{Firmware, QUEUE_BYTES, RMARGS_BYTES},
    Queues, GSP_PAGE,
};

static SELECTED: AtomicBool = AtomicBool::new(false);

pub(crate) fn select(abi: u32, level: u32, runtime: bool) -> bool {
    let enabled = abi == 615 && level == 1 && !runtime;
    SELECTED.store(enabled, Ordering::Relaxed);
    enabled
}

pub(crate) fn selected() -> bool {
    SELECTED.load(Ordering::Relaxed)
}

impl CoherentDma for LinuxDma {
    type Buffer = DmaBuf;
    fn allocate(&mut self, slot: &mut DmaBuf, bytes: u64) -> Result<u64, i32> {
        slot.alloc_into(self, bytes)?;
        Ok(slot.addr())
    }
    fn write(&self, slot: &DmaBuf, offset: u64, bytes: &[u8]) -> Result<(), i32> {
        slot.write(self, offset, bytes)
    }
    fn read(&mut self, slot: &DmaBuf, offset: u64, bytes: &mut [u8]) -> Result<(), i32> {
        slot.read(self, offset, bytes)
    }
    fn fence(&self, slot: &DmaBuf) -> Result<(), i32> {
        self.flush_backing(&slot.backing).map_err(|e| e.0)
    }
    fn release(&mut self, slot: &mut DmaBuf) {
        slot.free(self);
    }
}

pub(crate) fn first_open(lease: &GpuLease, instance: u32) -> Result<(), i32> {
    let pci = lease.pci_token();
    let image =
        unsafe { LoadedGspFirmware::request_named(pci, b"nvidia/615.71.09/gsp_ga10x.bin\0") }?;
    let ucodes =
        unsafe { LoadedGspFirmware::request_named(pci, b"nvidia/615.71.09/ucodes_ga10x.bin\0") }?;
    let fw = Firmware::parse(image.bytes(), ucodes.bytes()).map_err(fw_errno)?;
    let mut queue = Bytes::zeroed(Queues::new(QUEUE_BYTES).total_bytes() as usize)?;
    let mut page = Bytes::zeroed(GSP_PAGE as usize + RMARGS_BYTES)?;
    // All-zero is valid for DmaBuf (live=false), PageRun, the counts and ready flag.
    let mut storage = unsafe { Heap::<BootBuffers<DmaBuf>>::zeroed() }.ok_or(ENOMEM)?;
    let b = storage.get();
    let mut dma = unsafe { LinuxDma::from_owned_pci(pci, 32) }.map_err(|e| e.0)?;
    let prepared = b.prepare(&mut dma, &fw, instance, queue.get(), page.get());
    let result = prepared.and_then(|addresses| {
        // Snapshot only. The bootloader has received no addresses, and writing
        // QUEUE_HEAD at this point would ring the GSP doorbell.
        let mut regs = unsafe { lease.lock_register_io() }?;
        let counters = b.queues(&mut dma, &mut regs)?.counters()?;
        note(
            pci,
            b"615.71.09 MSGQ snapshot (command head/tail, status head/tail)\0",
            counters[0].into(),
            counters[1].into(),
            counters[2].into(),
            counters[3].into(),
        );
        note(
            pci,
            b"615.71.09 DMA staged (image bytes, ucodes bytes, queue DMA, RMARGS DMA)\0",
            fw.image.len() as u64,
            fw.ucodes.len() as u64,
            addresses.queue,
            addresses.rmargs,
        );
        Ok(())
    });
    b.release(&mut dma);
    let closed = dma.close_in_place().map_err(|e| e.0);
    result.and(closed)
}
