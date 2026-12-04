//! GA102 615.71.09 first-open diagnostics.
use super::{
    fw, fw_errno, note, Bytes, DmaBuf, Ga10xGsp, Heap, LinuxDma, EBUSY, EIO, ENOMEM, EOPNOTSUPP,
    EREMOTEIO, ETIMEDOUT,
};
use crate::{
    gpu::{GpuLease, LockedGpuRegisters},
    gsp_bringup::LoadedGspFirmware,
};
use core::sync::atomic::{AtomicU32, Ordering};
use fw::{
    boot_615,
    dma_615::{BootAddresses, BootBuffers, CoherentDma, MappedQueues},
    firmware_615::{Firmware, QUEUE_BYTES, RMARGS_BYTES},
    log_615,
    msgq_615::CommandQueue,
    Queues, GSP_PAGE,
};

static SELECTED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn select(abi: u32, level: u32, runtime: bool) -> bool {
    let enabled = abi == 615 && matches!(level, 1 | 2) && !runtime;
    SELECTED.store(if enabled { level } else { 0 }, Ordering::Relaxed);
    enabled
}

pub(crate) fn selected() -> bool {
    SELECTED.load(Ordering::Relaxed) != 0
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
    if SELECTED.load(Ordering::Relaxed) == 2 {
        let mut regs = unsafe { lease.lock_register_io() }?;
        if lease.boot_dma_retained() {
            return Err(super::EBUSY);
        }
        return cold_boot(lease, &mut regs, &fw, instance, b, queue.get(), page.get());
    }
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

unsafe extern "C" {
    fn nv_rs_ga10x_drain_master(pci: *mut core::ffi::c_void) -> i32;
}

/// Report the first failing operation before teardown. The GA10x error logger
/// prints its four arguments in hex: errno magnitude, item, and two unused words.
fn failed(pci: *mut core::ffi::c_void, operation: &'static [u8], item: u64) -> impl FnOnce(&i32) {
    move |errno| super::error(pci, operation, errno.unsigned_abs().into(), item, 0, 0)
}

fn read_register(regs: &mut LockedGpuRegisters, offset: u32) -> Result<u32, i32> {
    let value = regs.read(offset)?;
    if value == u32::MAX || value & 0xffff_0000 == 0xbadf_0000 {
        Err(EIO)
    } else {
        Ok(value)
    }
}

/// Preserve the PCI command register's original master-enable state.
fn master_enabled(g: &Ga10xGsp) -> Result<bool, i32> {
    let mut command = 0;
    let rc = unsafe { super::nv_rs_ga10x_cfg_read32(g.pci, 4, &mut command) };
    if rc != 0 {
        return Err(rc);
    }
    if command == u32::MAX {
        return Err(EIO);
    }
    Ok(command & 4 != 0)
}

fn set_flush_target(
    g: &Ga10xGsp,
    regs: &mut LockedGpuRegisters,
    target: Option<u64>,
) -> Result<(), i32> {
    boot_615::set_flush_target(regs, target, |hi, lo| {
        g.note(
            b"615 sysmem flush readback (expected DMA, high register, low register)\0",
            target.unwrap_or(0),
            hi.into(),
            lo.into(),
            0,
        )
    })
    .map_err(|status| {
        g.error(
            b"615 sysmem flush target verification failed (expected DMA, status)\0",
            target.unwrap_or(0),
            status.0.into(),
            0,
            0,
        );
        EIO
    })
}

#[inline(never)]
fn boot_arguments(
    g: &mut Ga10xGsp,
    fw: &Firmware<'_>,
    dma: &BootAddresses,
    page: &mut [u8],
) -> Result<(), i32> {
    let pci = g.pci;
    g.layout.frts_addr = boot_615::write_wpr(page, &g.layout, fw, dma).map_err(|err| {
        g.error(
            b"615 WPR metadata rejected (FB bytes, VGA offset, GSP image bytes, bootloader bytes)\0",
            g.layout.fb_size,
            g.layout.vga_addr,
            fw.image.len() as u64,
            fw.bootloader.image.len() as u64,
        );
        fw_errno(err)
    })?;
    g.wpr_meta
        .alloc_into(&mut g.dma, GSP_PAGE)
        .inspect_err(failed(
            pci,
            b"615 WPR metadata allocation failed (errno)\0",
            0,
        ))?;
    g.wpr_meta
        .write(&g.dma, 0, &page[..256])
        .inspect_err(failed(pci, b"615 WPR metadata copy failed (errno)\0", 0))?;

    g.libos
        .alloc_into(&mut g.dma, GSP_PAGE)
        .inspect_err(failed(
            pci,
            b"615 LibOS argument allocation failed (errno)\0",
            0,
        ))?;
    let mut addresses = [0; boot_615::LOGS.len()];
    for (i, &(_, len)) in boot_615::LOGS.iter().enumerate() {
        let log = &mut g.logs[i];
        log.alloc_into(&mut g.dma, len).inspect_err(failed(
            pci,
            b"615 LibOS log allocation failed (errno, log index)\0",
            i as u64,
        ))?;
        // _setupLogBufferBaremetal stores the GPA after the put pointer.
        addresses[i] = log.addr();
        log.write(&g.dma, 8, &addresses[i].to_le_bytes())
            .inspect_err(failed(
                pci,
                b"615 LibOS log address copy failed (errno, log index)\0",
                i as u64,
            ))?;
    }
    boot_615::write_libos(page, &addresses, dma.rmargs)
        .map_err(fw_errno)
        .inspect_err(failed(
            pci,
            b"615 LibOS argument encoding failed (errno)\0",
            0,
        ))?;
    g.libos.write(&g.dma, 0, page).inspect_err(failed(
        pci,
        b"615 LibOS argument copy failed (errno)\0",
        0,
    ))?;
    g.dma
        .fence(&g.libos)
        .inspect_err(failed(pci, b"615 LibOS argument fence failed (errno)\0", 0))
}

fn retry<T>(
    timeout_us: u64,
    retry_errno: i32,
    mut op: impl FnMut() -> Result<T, i32>,
) -> Result<T, i32> {
    let start = super::now_ns();
    loop {
        match op() {
            Err(e) if e == retry_errno => (),
            result => return result,
        }
        if super::now_ns().wrapping_sub(start) >= timeout_us * 1000 {
            return Err(ETIMEDOUT);
        }
        super::sleep_us(1000);
    }
}

/// At entry the first scratch page holds the complete command. Stock links
/// the receive queue only after Booter Load, then polls synchronously for GSP_INIT.
#[inline(never)]
fn first_reply(
    pci: *mut core::ffi::c_void,
    q: &mut MappedQueues<'_, LinuxDma, LockedGpuRegisters>,
    tx: &mut CommandQueue,
    scratch: &mut [u8],
    sequence: u64,
) -> Result<(), i32> {
    let mut rx = retry(4_000_000, -22, || q.link_status(tx)).inspect_err(|err| {
        super::error(pci, b"615 status queue link failed before GSP_INIT (errno)\0",
            err.unsigned_abs().into(), 0, 0, 0);
        if let Ok(header) = q.status_header() {
            note(pci, b"615 status header after link failure (version, queue bytes, entry count, entry offset)\0",
                fw::rd32(&header, 0).unwrap_or(0).into(), fw::rd32(&header, 4).unwrap_or(0).into(),
                fw::rd32(&header, 12).unwrap_or(0).into(), fw::rd32(&header, 16).unwrap_or(0).into());
        }
    })?;
    let page_bytes = GSP_PAGE as usize;
    let frame_bytes = fw::rd32(scratch, 4).map_err(fw_errno)? as usize;
    let command = scratch[..page_bytes].get(..frame_bytes).ok_or(EIO)?;
    log_words(
        pci,
        b"615 GSP_INIT transmit (word index, up to 3 words, zero padded)\0",
        0,
        command,
    );
    q.try_send(tx, &scratch[..page_bytes]).inspect_err(failed(
        pci,
        b"615 GSP_INIT submission failed (errno)\0",
        0,
    ))?;
    let reply = retry(15_000_000, -11, || q.try_init_reply(&mut rx, scratch, sequence))
        .inspect_err(|&err| {
            super::error(pci, b"615 reply failed after GSP_INIT submission (errno)\0",
                err.unsigned_abs().into(), 0, 0, 0);
            if err == -71 || err == EOPNOTSUPP {
                note(pci, b"615 unexpected first status (NVDM header, payload word 0, payload word 3, errno)\0",
                    fw::rd32(scratch, 12).unwrap_or(0).into(), fw::rd32(scratch, 24).unwrap_or(0).into(),
                    fw::rd32(scratch, 36).unwrap_or(0).into(), err as u64);
            }
        })?;
    note(
        pci,
        b"615 GSP_INIT response (sequence, firmware status, static-info bytes, command)\0",
        reply.sequence,
        reply.param.into(),
        reply.size.into(),
        reply.command.into(),
    );
    if reply.param != 0 {
        return Err(EREMOTEIO);
    }
    Ok(())
}

fn log_words(pci: *mut core::ffi::c_void, label: &'static [u8], first: u64, data: &[u8]) {
    for (group, words) in data.chunks(24).enumerate() {
        note(
            pci,
            label,
            first + (group * 3) as u64,
            fw::rd64(words, 0).unwrap_or(0),
            fw::rd64(words, 8).unwrap_or(0),
            fw::rd64(words, 16).unwrap_or(0),
        );
    }
}

// Capture while the log buffers are still mapped, before attempting signed unload.
// The scratch page is CPU-owned. Only the individual shared reads touch live DMA.
#[inline(never)]
fn capture_logs(g: &Ga10xGsp, scratch: &mut [u8]) {
    for (&(name, bytes), log) in boot_615::LOGS.iter().zip(&g.logs) {
        if !matches!(name, b"LOGINIT" | b"LOGRM" | b"LOGKRNL") {
            continue;
        }
        let region = fw::libos_id8(name);
        let snapshot = log_615::snapshot(
            bytes,
            scratch,
            |offset| {
                unsafe { g.dma.read_shared_word(&log.backing, &log.mapping, offset) }
                    .map_err(|e| e.0)
            },
            || g.dma.flush_backing(&log.backing).map_err(|e| e.0),
        );
        let (mut end, mut tail) = match snapshot {
            Ok(snapshot) => snapshot,
            Err(errno) => {
                g.note(
                    b"615 LibOS snapshot unavailable (region ID8, errno)\0",
                    region,
                    errno.unsigned_abs().into(),
                    0,
                    0,
                );
                continue;
            }
        };
        g.note(
            b"615 LibOS tail (region ID8, put, captured words)\0",
            region,
            end,
            (tail.len() / 8) as u64,
            0,
        );
        for _ in 0..log_615::MAX_RECORDS {
            if tail.is_empty() {
                break;
            }
            let record = match log_615::pop_record(&mut tail) {
                Ok(record) => record,
                Err(_) => {
                    let raw = &tail[tail.len().saturating_sub(log_615::MAX_RECORD_WORDS * 8)..];
                    g.note(b"615 LibOS incomplete or unsupported record (region ID8, end word, raw words)\0",
                        region, end, (raw.len() / 8) as u64, 0);
                    log_words(
                        g.pci,
                        b"615 LibOS raw (word index, up to 3 values, zero padded)\0",
                        end - (raw.len() / 8) as u64,
                        raw,
                    );
                    break;
                }
            };
            g.note(
                b"615 LibOS record (region ID8, end word, packed metadata, timestamp)\0",
                region,
                end,
                record.metadata,
                record.timestamp,
            );
            log_words(
                g.pci,
                b"615 LibOS args (first index, up to 3 values, zero padded)\0",
                0,
                record.args,
            );
            end -= (record.args.len() / 8 + 2) as u64;
        }
    }
}

#[inline(never)]
fn cold_boot(
    lease: &GpuLease,
    regs: &mut LockedGpuRegisters,
    fw: &Firmware<'_>,
    instance: u32,
    buffers: &mut BootBuffers<DmaBuf>,
    queue: &mut [u8],
    page: &mut [u8],
) -> Result<(), i32> {
    let pci = lease.pci_token();
    let identity = lease.pci_identity()?;
    if identity.is_virtfn
        || !cfg!(target_arch = "x86_64")
        || (read_register(regs, 0)? >> 20) & 0x1ff != 0x172
    {
        return Err(EOPNOTSUPP);
    }
    if read_register(regs, 0x1f_a828)? != 0 {
        return Err(EBUSY);
    }
    // This lease can pin the module and owner if device DMA cannot be stopped.
    let keepalive = lease.try_clone()?;
    let mut state = unsafe { Heap::<Ga10xGsp>::zeroed() }.ok_or(ENOMEM)?;
    let g = state.get();
    Ga10xGsp::new_into(g, pci);
    let had_master = master_enabled(g)?;
    g.dma = unsafe { LinuxDma::from_owned_pci(pci, 32) }.map_err(|e| e.0)?;
    let mut launched = false;
    let mut enabled_master = false;
    let result = (|| {
        let addresses = buffers.prepare(&mut g.dma, fw, instance, queue, page)?;
        g.init()?;
        boot_arguments(g, fw, &addresses, &mut page[..GSP_PAGE as usize])?;
        let mut facts = g.pci_system_info().inspect_err(failed(
            pci,
            b"615 PCI system info failed (errno)\0",
            0,
        ))?;
        facts.bdf = identity.domain_bus_device();
        // Unix osinit supplies no ioPhysAddr in its GPU attach arguments.
        facts.io = 0;
        if facts.bar3 == 0 {
            facts.bar3 = facts
                .bar0
                .checked_add(0x70_0000)
                .ok_or(EIO)
                .inspect_err(failed(
                    pci,
                    b"615 BAR3 address overflow (errno, BAR0)\0",
                    facts.bar0,
                ))?;
        }
        let sequence = 0;
        boot_615::init_request(&mut queue[..GSP_PAGE as usize], &facts, sequence)
            .map_err(fw_errno)
            .inspect_err(failed(
                pci,
                b"615 GSP_INIT encoding failed (errno, host page size)\0",
                facts.host_page_size,
            ))?;
        if !had_master {
            let rc = unsafe { super::nv_rs_pci_bus_master(pci, true) };
            if rc != 0 {
                g.error(
                    b"615 enable PCI bus mastering failed (errno)\0",
                    rc.unsigned_abs().into(),
                    0,
                    0,
                    0,
                );
                return Err(rc);
            }
            enabled_master = true;
            if !master_enabled(g).inspect_err(failed(
                pci,
                b"615 PCI command readback failed (errno)\0",
                0,
            ))? {
                g.error(b"615 PCI bus mastering still disabled\0", 0, 0, 0, 0);
                return Err(EIO);
            }
        }
        g.bus_master = true;
        g.prepare_frts().and_then(|()| g.hs_patch(3)).inspect_err(failed(
            pci,
            b"615 FWSEC-FRTS preparation failed (errno)\0",
            0,
        ))?;
        let mut q = buffers.queues(&mut g.dma, regs).inspect_err(failed(
            pci,
            b"615 command queue mapping failed (errno)\0",
            0,
        ))?;
        let mut tx = CommandQueue::create(&mut q).inspect_err(failed(
            pci,
            b"615 command queue creation failed (errno)\0",
            0,
        ))?;
        // SYS_MEMBAR may read the target before GSP_INIT. From the first
        // register write it must stay mapped, including on a readback error.
        g.sysmem_flush
            .alloc_into(&mut g.dma, GSP_PAGE)
            .inspect_err(failed(
                pci,
                b"615 sysmem flush allocation failed (errno)\0",
                0,
            ))?;
        set_flush_target(g, regs, Some(g.sysmem_flush.addr()))?;
        launched = true;
        g.fwsec_frts()?;
        // kgspExecuteFwsec_TU102 checks FRTS against the live WPR2 lower bound.
        let wpr = read_register(regs, 0x1f_a824)?;
        if u64::from(wpr >> 4) != g.layout.frts_addr >> 12 {
            g.error(
                b"615 FRTS offset mismatch (metadata byte offset, WPR2 lower register)\0",
                g.layout.frts_addr,
                wpr.into(),
                0,
                0,
            );
            return Err(EIO);
        }
        g.launch_signed(true)?;
        let reply = first_reply(
            pci,
            &mut buffers.queues(&mut g.dma, regs)?,
            &mut tx,
            queue,
            sequence,
        );
        capture_logs(g, page);
        reply?;
        let page = &mut queue[..GSP_PAGE as usize];
        boot_615::suspend_request(page, sequence + 1).map_err(fw_errno)?;
        buffers.queues(&mut g.dma, regs)?.try_send(&mut tx, page)?;
        retry(2_000_000, -11, || {
            let mailbox = read_register(regs, super::GSP + 0x040)?;
            if mailbox & 0x8000_0000 != 0 {
                Ok(())
            } else {
                Err(-11)
            }
        })
        .inspect_err(failed(
            pci,
            b"615 GSP_SUSPEND acknowledgement failed (errno)\0",
            0,
        ))
    })();
    // After normal suspend or a failed launch, signed teardown releases WPR2.
    let (stopped, signed_teardown) = if !launched {
        (true, Ok(()))
    } else if read_register(regs, 0).is_err() {
        (false, Err(EIO))
    } else {
        let (reset, signed) = g.stop_falcons_615();
        (reset && read_register(regs, 0x1f_a828) == Ok(0), signed)
    };
    g.release_os();
    let flush_live = g.sysmem_flush.live;
    let drained = !(flush_live || enabled_master) || unsafe { nv_rs_ga10x_drain_master(pci) } == 0;
    if flush_live && !(stopped && drained && set_flush_target(g, regs, None).is_ok()) {
        lease.retain_boot_dma();
        core::mem::forget(keepalive);
        g.error(b"615 teardown could not confirm DMA quiescence and flush target removal; retaining DMA until reboot (falcons/WPR stopped, PCI drained)\0", stopped.into(), drained.into(), 0, 0);
        return Err(EIO);
    }
    buffers.release(&mut g.dma);
    g.free_all();
    let closed = g.dma.close_in_place().map_err(|e| e.0);
    if flush_live && had_master {
        let rc = unsafe { super::nv_rs_pci_bus_master(pci, true) };
        if rc != 0 || !master_enabled(g)? {
            return Err(EIO);
        }
    }
    if !drained {
        return Err(EIO);
    }
    result.and(signed_teardown).and(closed)
}
