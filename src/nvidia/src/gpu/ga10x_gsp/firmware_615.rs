//! GA102 cold-boot inputs for GSP-RM 615.71.09. The caller owns the two
//! radix-3 mappings and keeps them and the signature alive through boot.
use super::{rd32, rd64, wr16, wr32, wr64, zero, Error, Queues, Result, GSP_PAGE};
use crate::gpu::gsp_boot::{
    checked_page_run_bytes, page_run_address, GspFirmwareChipFamily, PageRun,
};
use crate::gpu::gsp_image::GspFirmware;
use crate::gpu::gsp_transport::{
    write_boot_signature, write_radix3_payload, GspPayloadBuffer, GspPayloadSink,
};
use crate::gpu::gsp_ucode::{bootloader_for, GspBootUcode};
use nv_rs_abi::NvStatus;

pub const RMARGS_BYTES: usize = 184;
pub const QUEUE_BYTES: u64 = 0x40000;

// BINDATA_UCODES_BIN_HEADER from bin_data_pvt.h. The count and filename-list
// fingerprint identify the GA10x microcode catalog shipped in this release.
const UCODES_ENTRIES: u32 = 1293;
const UCODES_FINGERPRINT: u64 = 0x2d38_befe_cdb7_03a6;
const UCODES_FILE_BYTES: usize = 58_215_936;

pub struct Radix3Target<'a, S> {
    pub root_dma: u64,
    pub data_runs: &'a [PageRun],
    pub sink: &'a mut S,
}

pub struct ColdBoot<'a> {
    /// CPU mapping and device page runs for the single stock MSGQ allocation.
    pub queue_memory: &'a mut [u8],
    pub queue_pages: &'a [PageRun],
    pub gpu_instance: u32,
    pub stack_in_dmem: bool,
    /// One zeroed RM state-monitor page, when its best-effort allocation succeeded.
    pub rm_state_monitor: Option<u64>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Firmware<'a> {
    pub image: &'a [u8],
    pub bootloader: GspBootUcode,
    pub signature: &'a [u8],
    pub ucodes: &'a [u8],
}

impl<'a> Firmware<'a> {
    pub fn parse(container: &'a [u8], ucodes: &'a [u8]) -> Result<Self> {
        let elf = GspFirmware::parse(container).map_err(|_| Error::BadLayout)?;
        if elf.fwversion() != Some(b"615.71.09\0".as_slice()) {
            return Err(Error::Unsupported);
        }
        let image = elf
            .fwimage()
            .filter(|s| !s.is_empty())
            .ok_or(Error::NotFound)?;
        let signature = elf
            .section(".fwsignature_ga10x")
            .filter(|s| !s.is_empty())
            .ok_or(Error::NotFound)?;
        if ucodes.get(..8) != Some(b"NVUCODES".as_slice()) {
            return Err(Error::BadMagic);
        }
        if rd32(ucodes, 8)? != 1
            || rd32(ucodes, 12)? != UCODES_ENTRIES
            || rd64(ucodes, 16)? != UCODES_FINGERPRINT
        {
            return Err(Error::Unsupported);
        }
        if ucodes.len() != UCODES_FILE_BYTES {
            return Err(Error::BadLayout);
        }
        // The GA102 production image and descriptor are byte-identical in
        // NVIDIA's 580.178.04 and 615.71.09 generated bootloader archives.
        let bootloader = bootloader_for(GspFirmwareChipFamily::Ga10x).ok_or(Error::NotFound)?;
        Ok(Self {
            image,
            bootloader,
            signature,
            ucodes,
        })
    }

    /// Prepare disjoint caller-owned DMA allocations. The image sink also
    /// receives the signature and bootloader. A failed write can leave the
    /// buffers partially populated. RMARGS is written last, after all writes succeed.
    pub fn stage(
        &self,
        image: Radix3Target<'_, impl GspPayloadSink>,
        ucodes: Radix3Target<'_, impl GspPayloadSink>,
        config: &mut ColdBoot,
        scratch: &mut [u8],
        rmargs: &mut [u8],
    ) -> core::result::Result<(), NvStatus> {
        if image.root_dma == ucodes.root_dma || rmargs.len() < RMARGS_BYTES {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        write_radix3_payload(
            self.image,
            image.root_dma,
            image.data_runs,
            scratch,
            image.sink,
        )?;
        write_boot_signature(self.signature, image.sink)?;
        image
            .sink
            .write(GspPayloadBuffer::Bootloader, 0, self.bootloader.image)?;
        write_radix3_payload(
            self.ucodes,
            ucodes.root_dma,
            ucodes.data_runs,
            scratch,
            ucodes.sink,
        )?;
        let queues = Queues::new(QUEUE_BYTES);
        let queue_dma = config.init_queues(&queues)?;
        self.write_rmargs(rmargs, config, &queues, queue_dma, ucodes.root_dma)
            .map_err(|_| NvStatus::INVALID_ARGUMENT)
    }

    /// Stock discrete-GPU cold boot, default silicon queues, no optional
    /// profiler. bindataArgs.size is the file length.
    fn write_rmargs(
        &self,
        dest: &mut [u8],
        config: &ColdBoot,
        queues: &Queues,
        queue_dma: u64,
        ucodes_root_dma: u64,
    ) -> Result<()> {
        let args = dest.get_mut(..RMARGS_BYTES).ok_or(Error::Truncated)?;
        zero(args);
        wr32(args, 0, u32::from_le_bytes(*b"GSP "))?;
        wr16(args, 4, RMARGS_BYTES as u16)?;
        wr64(args, 8, u64::from(config.stack_in_dmem) << 1)?;
        // MESSAGE_QUEUE_INIT_ARGUMENTS. Alignment fields are log2 values.
        wr64(args, 24, queue_dma)?;
        wr64(args, 32, queues.cmdq)?;
        wr64(args, 40, queues.msgq)?;
        wr32(args, 48, 24)?; // non-CC MCTP/NVDM element header
        wr32(args, 52, GSP_PAGE as u32)?;
        wr32(args, 56, 16 * GSP_PAGE as u32)?;
        wr32(args, 60, 4)?;
        wr32(args, 64, 12)?;
        wr32(args, 68, queues.ptes as u32)?;
        wr32(args, 100, config.gpu_instance)?;
        if let Some(address) = config.rm_state_monitor {
            wr64(args, 136, address)?;
            wr64(args, 144, GSP_PAGE)?;
        }
        wr64(args, 152, ucodes_root_dma)?;
        wr64(args, 160, self.ucodes.len() as u64)
    }
}

impl ColdBoot<'_> {
    /// NVIDIA msgqTxCreate v2. The status header belongs to GSP. Head and tail
    /// counters live in device registers and have no fields in this header.
    fn init_queues(&mut self, queues: &Queues) -> core::result::Result<u64, NvStatus> {
        if self.queue_memory.len() as u64 != queues.total_bytes() {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        let available =
            checked_page_run_bytes(self.queue_pages).ok_or(NvStatus::INVALID_ARGUMENT)?;
        if available < queues.total_bytes() {
            return Err(NvStatus::INVALID_ARGUMENT);
        }
        zero(self.queue_memory);
        let (table, command) = self.queue_memory.split_at_mut(queues.cmdq as usize);
        for (page, pte) in table
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .take(queues.ptes as usize)
            .enumerate()
        {
            let addr = page_run_address(self.queue_pages, page as u64)
                .ok_or(NvStatus::INVALID_ARGUMENT)?;
            pte.copy_from_slice(&addr.to_le_bytes());
        }
        command[..2].copy_from_slice(&2u16.to_le_bytes()); // versionMajor, versionMinor is zero
        command[4..8].copy_from_slice(&(QUEUE_BYTES as u32).to_le_bytes());
        command[8..12].copy_from_slice(&(GSP_PAGE as u32).to_le_bytes());
        command[12..16].copy_from_slice(&queues.count.to_le_bytes());
        command[16..20].copy_from_slice(&(GSP_PAGE as u32).to_le_bytes()); // entryOff
        page_run_address(self.queue_pages, 0).ok_or(NvStatus::INVALID_ARGUMENT)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn msgq_v2_checks_backing_pages_before_writing() {
        let layout = Queues::new(QUEUE_BYTES);
        let mut mem = vec![0xa5; layout.total_bytes() as usize];
        for bad in [
            PageRun::new(0x4001, layout.total_bytes()),
            PageRun::new(0x4000, layout.total_bytes() - 1),
            PageRun::new(0x4000, layout.total_bytes() - GSP_PAGE),
            PageRun::new(u64::MAX - 4095, layout.total_bytes()),
        ] {
            let mut boot = ColdBoot {
                queue_memory: &mut mem,
                queue_pages: &[bad],
                gpu_instance: 0,
                stack_in_dmem: false,
                rm_state_monitor: None,
            };
            assert_eq!(boot.init_queues(&layout), Err(NvStatus::INVALID_ARGUMENT));
            assert!(mem.iter().all(|&v| v == 0xa5));
        }
    }

    #[test]
    fn a_failed_microcode_write_never_publishes_rmargs() {
        struct Sink {
            fail: bool,
        }
        impl GspPayloadSink for Sink {
            fn write(
                &mut self,
                _: GspPayloadBuffer,
                _: u64,
                _: &[u8],
            ) -> core::result::Result<(), NvStatus> {
                if self.fail {
                    Err(NvStatus::INSUFFICIENT_RESOURCES)
                } else {
                    Ok(())
                }
            }
        }
        let firmware = Firmware {
            image: &[42],
            ucodes: &[17],
            signature: &[0; 256],
            bootloader: bootloader_for(GspFirmwareChipFamily::Ga10x).unwrap(),
        };
        let runs = [PageRun::new(0x10000, GSP_PAGE)];
        let mut args = [0xa5; RMARGS_BYTES];
        let rc = firmware.stage(
            Radix3Target {
                root_dma: 0x100000,
                data_runs: &runs,
                sink: &mut Sink { fail: false },
            },
            Radix3Target {
                root_dma: 0x200000,
                data_runs: &[PageRun::new(0x20000, GSP_PAGE)],
                sink: &mut Sink { fail: true },
            },
            &mut ColdBoot {
                queue_memory: &mut [],
                queue_pages: &[],
                gpu_instance: 0,
                stack_in_dmem: false,
                rm_state_monitor: None,
            },
            &mut [0; 4096],
            &mut args,
        );
        assert_eq!(rc, Err(NvStatus::INSUFFICIENT_RESOURCES));
        assert_eq!(args, [0xa5; RMARGS_BYTES]);
    }
}
