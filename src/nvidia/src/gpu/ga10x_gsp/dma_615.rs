//! Device-addressable GA102 boot buffers. The CPU owns every byte until the
//! caller gives the bootloader the addresses. A failed preparation unwinds
//! partial allocations before returning.
use super::firmware_615::{ColdBoot, Firmware, Radix3Target, QUEUE_BYTES, RMARGS_BYTES};
use super::msgq_615::{CommandQueue, QueueRegisters, StatusQueue};
use super::{Queues, GSP_PAGE, MAX_ELEMENT_BYTES};
use crate::gpu::gsp_boot::{GspRadix3Layout, PageRun};
use crate::gpu::gsp_transport::{GspPayloadBuffer, GspPayloadSink};
use crate::gpu::registers::RegisterIo;
use nv_rs_abi::NvStatus;

const RUN_BYTES: u64 = 2 << 20;
const MAX_RUNS: usize = 32;

/// Zeroed device-coherent memory, with one token per live allocation. An allocation
/// failure leaves its slot empty. Releasing an empty slot is a no-op.
pub trait CoherentDma {
    type Buffer;
    fn allocate(&mut self, slot: &mut Self::Buffer, bytes: u64) -> Result<u64, i32>;
    fn write(&self, slot: &Self::Buffer, offset: u64, bytes: &[u8]) -> Result<(), i32>;
    fn read(&mut self, slot: &Self::Buffer, offset: u64, bytes: &mut [u8]) -> Result<(), i32>;
    /// Order all prior coherent memory stores before passing addresses to the device.
    fn fence(&self, slot: &Self::Buffer) -> Result<(), i32>;
    fn release(&mut self, slot: &mut Self::Buffer);
}

#[derive(Default)]
struct Mapping<B> {
    tables: B,
    chunks: [B; MAX_RUNS],
    runs: [PageRun; MAX_RUNS],
    count: usize,
}

impl<B> Mapping<B> {
    fn allocate(
        &mut self,
        dma: &mut impl CoherentDma<Buffer = B>,
        size: usize,
    ) -> Result<u64, i32> {
        let layout = GspRadix3Layout::compute(size as u64).ok_or(-22)?;
        let mut left = layout.num_pages * GSP_PAGE;
        let count = left.div_ceil(RUN_BYTES) as usize;
        if count > MAX_RUNS {
            return Err(-7);
        }
        let root = dma.allocate(&mut self.tables, layout.pt_bytes)?;
        for i in 0..count {
            let bytes = left.min(RUN_BYTES);
            let address = dma.allocate(&mut self.chunks[i], bytes)?;
            self.runs[i] = PageRun::new(address, bytes);
            self.count += 1;
            left -= bytes;
        }
        Ok(root)
    }

    fn release(&mut self, dma: &mut impl CoherentDma<Buffer = B>) {
        for slot in &mut self.chunks[..self.count] {
            dma.release(slot);
        }
        self.count = 0;
        dma.release(&mut self.tables);
    }
}

struct Sink<'a, D: CoherentDma> {
    dma: &'a D,
    mapping: &'a Mapping<D::Buffer>,
    loader: &'a D::Buffer,
    signature: &'a D::Buffer,
    errno: i32,
}

impl<D: CoherentDma> Sink<'_, D> {
    fn scatter(&self, mut offset: u64, mut bytes: &[u8]) -> Result<(), i32> {
        while !bytes.is_empty() {
            let run = (offset / RUN_BYTES) as usize;
            if run >= self.mapping.count {
                return Err(-22);
            }
            let at = offset % RUN_BYTES;
            let available = self.mapping.runs[run].bytes.checked_sub(at).ok_or(-22)?;
            let n = bytes.len().min(available as usize);
            if n == 0 {
                return Err(-22);
            }
            self.dma.write(&self.mapping.chunks[run], at, &bytes[..n])?;
            bytes = &bytes[n..];
            offset += n as u64;
        }
        Ok(())
    }
}

impl<D: CoherentDma> GspPayloadSink for Sink<'_, D> {
    fn write(&mut self, target: GspPayloadBuffer, off: u64, bytes: &[u8]) -> Result<(), NvStatus> {
        let result = match target {
            GspPayloadBuffer::Radix3 => self.dma.write(&self.mapping.tables, off, bytes),
            GspPayloadBuffer::Radix3Data => self.scatter(off, bytes),
            GspPayloadBuffer::Bootloader => self.dma.write(self.loader, off, bytes),
            GspPayloadBuffer::Signature => self.dma.write(self.signature, off, bytes),
            GspPayloadBuffer::CrashReport => Err(-22),
        };
        result.map_err(|errno| {
            self.errno = errno;
            NvStatus::INVALID_ARGUMENT
        })
    }
}

/// Empty buffer tokens and zero counters before the first preparation. Keep
/// these mappings alive through any future device use. Release only after the
/// device has stopped accessing them.
#[derive(Default)]
pub struct BootBuffers<B> {
    image: Mapping<B>,
    ucodes: Mapping<B>,
    loader: B,
    signature: B,
    queue: B,
    rmargs: B,
    rm_state_monitor: B,
    ready: bool,
}

/// Device addresses owned by a successfully prepared BootBuffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootAddresses {
    pub image_radix3: u64,
    pub ucodes_radix3: u64,
    pub loader: u64,
    pub signature: u64,
    pub queue: u64,
    pub rmargs: u64,
}

impl<B> BootBuffers<B> {
    pub fn prepare(
        &mut self,
        dma: &mut impl CoherentDma<Buffer = B>,
        fw: &Firmware<'_>,
        gpu_instance: u32,
        queue_memory: &mut [u8],
        page: &mut [u8],
    ) -> Result<BootAddresses, i32> {
        if self.ready {
            return Err(-16);
        }
        let r = self.populate(dma, fw, gpu_instance, queue_memory, page);
        if r.is_err() {
            self.release(dma);
        } else {
            self.ready = true;
        }
        r
    }

    #[inline(never)]
    fn populate(
        &mut self,
        dma: &mut impl CoherentDma<Buffer = B>,
        fw: &Firmware<'_>,
        gpu_instance: u32,
        queue_memory: &mut [u8],
        page: &mut [u8],
    ) -> Result<BootAddresses, i32> {
        let qsize = Queues::new(QUEUE_BYTES).total_bytes();
        if queue_memory.len() as u64 != qsize || page.len() < GSP_PAGE as usize + RMARGS_BYTES {
            return Err(-22);
        }
        let image_root = self.image.allocate(dma, fw.image.len())?;
        let ucodes_root = self.ucodes.allocate(dma, fw.ucodes.len())?;
        let loader = dma.allocate(&mut self.loader, fw.bootloader.image.len() as u64)?;
        let signature = dma.allocate(
            &mut self.signature,
            (fw.signature.len() as u64).next_multiple_of(256),
        )?;
        let queue = dma.allocate(&mut self.queue, qsize)?;
        let rmargs = dma.allocate(&mut self.rmargs, GSP_PAGE)?;
        // kgspAllocRmStateMonitorBuffer is best-effort during a normal R615 boot.
        let rm_state_monitor = dma.allocate(&mut self.rm_state_monitor, GSP_PAGE).ok();
        let mut image = Sink {
            dma,
            mapping: &self.image,
            loader: &self.loader,
            signature: &self.signature,
            errno: 0,
        };
        let mut ucodes = Sink {
            mapping: &self.ucodes,
            ..image
        };
        let (page, args) = page.split_at_mut(GSP_PAGE as usize);
        let args = &mut args[..RMARGS_BYTES];
        fw.stage(
            Radix3Target {
                root_dma: image_root,
                data_runs: &self.image.runs[..self.image.count],
                sink: &mut image,
            },
            Radix3Target {
                root_dma: ucodes_root,
                data_runs: &self.ucodes.runs[..self.ucodes.count],
                sink: &mut ucodes,
            },
            &mut ColdBoot {
                queue_memory,
                queue_pages: &[PageRun::new(queue, qsize)],
                gpu_instance,
                stack_in_dmem: true,
                rm_state_monitor,
            },
            page,
            args,
        )
        .map_err(|_| {
            if image.errno != 0 {
                image.errno
            } else if ucodes.errno != 0 {
                ucodes.errno
            } else {
                -22
            }
        })?;
        dma.write(&self.queue, 0, queue_memory)?;
        dma.write(&self.rmargs, 0, args)?;
        dma.fence(&self.rmargs)?;
        Ok(BootAddresses {
            image_radix3: image_root,
            ucodes_radix3: ucodes_root,
            loader,
            signature,
            queue,
            rmargs,
        })
    }

    /// Borrow the staged coherent queue and ordered BAR0 accessor together.
    /// The device owns the status ring and its producer register after boot.
    pub fn queues<'a, D: CoherentDma<Buffer = B>, R: RegisterIo>(
        &'a mut self,
        dma: &'a mut D,
        regs: &'a mut R,
    ) -> Result<MappedQueues<'a, D, R>, i32> {
        if !self.ready {
            return Err(-22);
        }
        Ok(MappedQueues {
            dma,
            regs,
            queue: &self.queue,
        })
    }

    pub fn release(&mut self, dma: &mut impl CoherentDma<Buffer = B>) {
        self.image.release(dma);
        self.ucodes.release(dma);
        for slot in [
            &mut self.loader,
            &mut self.signature,
            &mut self.queue,
            &mut self.rmargs,
            &mut self.rm_state_monitor,
        ] {
            dma.release(slot);
        }
        self.ready = false;
    }
}

/// Queue 0 on the retained DMA mapping. The caller serializes use of the
/// endpoints and supplies one complete, page-padded MSGQ element per send.
pub struct MappedQueues<'a, D: CoherentDma, R> {
    dma: &'a mut D,
    regs: &'a mut R,
    queue: &'a D::Buffer,
}

impl<D: CoherentDma, R: RegisterIo> QueueRegisters for MappedQueues<'_, D, R> {
    fn read_acquire(&mut self, reg: u32) -> Result<u32, i32> {
        let value = self.regs.read32(reg).map_err(|_| -5)?;
        self.dma.fence(self.queue)?;
        Ok(value)
    }
    fn write_release(&mut self, reg: u32, value: u32) -> Result<(), i32> {
        self.dma.fence(self.queue)?;
        self.regs.write32(reg, value).map_err(|_| -5)
    }
    fn full_fence(&mut self) -> Result<(), i32> {
        self.dma.fence(self.queue)
    }
}

impl<D: CoherentDma, R: RegisterIo> MappedQueues<'_, D, R> {
    /// Observe the four BAR0 registers without claiming either endpoint or
    /// treating old counter values as evidence that this firmware is running.
    pub fn counters(&mut self) -> Result<[u32; 4], i32> {
        use crate::gpu::gsp_rpc::{
            NV_PGSP_CMDQ_TAIL_0, NV_PGSP_MSGQ_TAIL_0, NV_PGSP_QUEUE_HEAD_0, NV_PGSP_QUEUE_TAIL_0,
        };
        Ok([
            self.read_acquire(NV_PGSP_QUEUE_HEAD_0)?,
            self.read_acquire(NV_PGSP_CMDQ_TAIL_0)?,
            self.read_acquire(NV_PGSP_QUEUE_TAIL_0)?,
            self.read_acquire(NV_PGSP_MSGQ_TAIL_0)?,
        ])
    }

    pub fn status_header(&mut self) -> Result<[u8; 32], i32> {
        let mut header = [0u8; 32];
        let q = Queues::new(QUEUE_BYTES);
        self.dma.fence(self.queue)?;
        self.dma.read(self.queue, q.msgq, &mut header)?;
        Ok(header)
    }

    pub fn link_status(&mut self, tx: &mut CommandQueue) -> Result<StatusQueue, i32> {
        let header = self.status_header()?;
        tx.link_status(self, &header)
    }

    pub fn try_send(&mut self, tx: &mut CommandQueue, element: &[u8]) -> Result<(), i32> {
        if element.is_empty()
            || element.len() > MAX_ELEMENT_BYTES
            || !element.len().is_multiple_of(GSP_PAGE as usize)
        {
            return Err(-22);
        }
        let pages = (element.len() / GSP_PAGE as usize) as u32;
        // Reserve enough slots before the first write. On a failed copy no head
        // is published, so retrying overwrites the same unsubmitted slots.
        if tx.slot(self, pages - 1)?.is_none() {
            return Err(-11);
        }
        for (n, page) in element.chunks(GSP_PAGE as usize).enumerate() {
            let offset = tx.slot(self, n as u32)?.ok_or(-11)?;
            self.dma.write(self.queue, offset, page)?;
        }
        tx.submit(self, pages)
    }

    /// A partial record, unexpected event or malformed NVKV stream must never
    /// advance the consumer index or report a successful GSP_INIT.
    pub fn try_init_reply(
        &mut self,
        rx: &mut StatusQueue,
        scratch: &mut [u8],
        sequence: u64,
    ) -> Result<crate::gpu::gsp_rpc::GmcApiHeader, i32> {
        let page = GSP_PAGE as usize;
        let first = scratch.get_mut(..page).ok_or(-22)?;
        self.peek_status(rx, 0, first)?;
        let (pages, reply) = super::boot_615::reply_pages(first, sequence).map_err(|e| {
            if e == super::Error::Unsupported {
                -95
            } else {
                -71
            }
        })?;
        let frame = scratch.get_mut(..pages * page).ok_or(-22)?;
        if rx.available(self)? < pages as u32 {
            return Err(-11);
        }
        for (n, dst) in frame.chunks_exact_mut(page).enumerate().skip(1) {
            self.peek_status(rx, n as u32, dst)?;
        }
        if reply.param == 0 {
            super::boot_615::check_static_info(frame, reply.size as usize).map_err(|_| -71)?;
        }
        rx.consume(self, pages as u32)?;
        Ok(reply)
    }

    /// Read a page without releasing it. The caller checks the framing and
    /// calls StatusQueue::consume only after reading the whole element.
    pub fn peek_status(
        &mut self,
        rx: &mut StatusQueue,
        n: u32,
        page: &mut [u8],
    ) -> Result<(), i32> {
        if page.len() != GSP_PAGE as usize {
            return Err(-22);
        }
        let offset = rx.slot(self, n)?.ok_or(-11)?;
        self.dma.read(self.queue, offset, page)
    }
}
