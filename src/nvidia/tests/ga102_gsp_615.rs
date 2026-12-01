// SPDX-License-Identifier: MIT
use nv_rs_abi::NvStatus;
use nv_rs_core::gpu::{
    ga10x_gsp::firmware_615::{ColdBoot, Firmware, Radix3Target, RMARGS_BYTES},
    gsp_boot::{GspRadix3Layout, PageRun},
    gsp_transport::{GspPayloadBuffer, GspPayloadSink},
};
use std::{env, fs, path::PathBuf};

const PAGE: usize = 4096;
const RUN: usize = 2 * 1024 * 1024;

struct Buffer {
    tables: Vec<u8>,
    data: Vec<u8>,
    signature: Vec<u8>,
    bootloader: Vec<u8>,
}

impl Buffer {
    fn new(len: usize) -> Self {
        let layout = GspRadix3Layout::compute(len as u64).unwrap();
        Self {
            tables: vec![0xa5; layout.pt_bytes as usize],
            data: vec![0xa5; layout.num_pages as usize * PAGE],
            signature: Vec::new(),
            bootloader: Vec::new(),
        }
    }

    // Nonadjacent simulated DMA runs make a linear physical mapping fail this test.
    fn runs(&self, base: u64) -> Vec<PageRun> {
        self.data
            .chunks(RUN)
            .enumerate()
            .map(|(i, chunk)| PageRun::new(base + (2 * RUN * i) as u64, chunk.len() as u64))
            .collect()
    }

    fn verify(&self, root: u64, base: u64, original: &[u8]) {
        let entry = |addr, index: usize| {
            let at = (addr - root) as usize + 8 * index;
            u64::from_le_bytes(self.tables[at..at + 8].try_into().unwrap())
        };
        for (i, chunk) in original.chunks(PAGE).enumerate() {
            let level1 = entry(root, i >> 18);
            let level2 = entry(level1, (i >> 9) & 511);
            let leaf = entry(level2, i & 511);
            let off = i * PAGE;
            assert_eq!(leaf, base + ((off / RUN) * 2 * RUN + off % RUN) as u64);
            assert_eq!(
                &self.data[off..off + chunk.len()],
                chunk,
                "payload page {i}"
            );
        }
        assert!(self.data[original.len()..].iter().all(|&b| b == 0));
    }
}

impl GspPayloadSink for Buffer {
    fn write(&mut self, target: GspPayloadBuffer, off: u64, bytes: &[u8]) -> Result<(), NvStatus> {
        let off = usize::try_from(off).map_err(|_| NvStatus::INVALID_ARGUMENT)?;
        let end = off
            .checked_add(bytes.len())
            .ok_or(NvStatus::INVALID_ARGUMENT)?;
        let buf = match target {
            GspPayloadBuffer::Radix3 => &mut self.tables,
            GspPayloadBuffer::Radix3Data => &mut self.data,
            GspPayloadBuffer::Signature => &mut self.signature,
            GspPayloadBuffer::Bootloader => &mut self.bootloader,
            GspPayloadBuffer::CrashReport => return Err(NvStatus::INVALID_ARGUMENT),
        };
        if matches!(
            target,
            GspPayloadBuffer::Signature | GspPayloadBuffer::Bootloader
        ) {
            buf.resize(end.max(buf.len()), 0xa5);
        }
        buf.get_mut(off..end)
            .ok_or(NvStatus::INVALID_ARGUMENT)?
            .copy_from_slice(bytes);
        Ok(())
    }
}

#[test]
#[ignore = "requires the stock 615.71.09 firmware files and C header oracle; use make check-gsp-615"]
fn stage_installed_firmware() {
    let dir = PathBuf::from(env::var_os("NV_RS_GSP_615_FIRMWARE_DIR").unwrap());
    let elf = fs::read(dir.join("gsp_ga10x.bin")).unwrap();
    let mut ucodes = fs::read(dir.join("ucodes_ga10x.bin")).unwrap();
    assert!(Firmware::parse(&elf, &ucodes[..ucodes.len() - 1]).is_err());
    ucodes[16] ^= 1;
    assert!(Firmware::parse(&elf, &ucodes).is_err());
    ucodes[16] ^= 1;
    let fw = Firmware::parse(&elf, &ucodes).unwrap();

    let mut image = Buffer::new(fw.image.len());
    let mut external = Buffer::new(ucodes.len());
    let image_root = 0x1100000000;
    let external_root = 0x1500000000;
    let image_base = 0x1200000000;
    let external_base = 0x1600000000;
    let image_runs = image.runs(image_base);
    let external_runs = external.runs(external_base);
    let mut queue_memory = vec![0xa5; 129 * PAGE];
    let queue_pages = [
        PageRun::new(0x1a00000000, PAGE as u64),
        PageRun::new(0x1b00000000, (128 * PAGE) as u64),
    ];
    let mut config = ColdBoot {
        queue_memory: &mut queue_memory,
        queue_pages: &queue_pages,
        gpu_instance: 3,
        stack_in_dmem: true,
    };
    let mut args = [0xa5; RMARGS_BYTES + 8];
    fw.stage(
        Radix3Target {
            root_dma: image_root,
            data_runs: &image_runs,
            sink: &mut image,
        },
        Radix3Target {
            root_dma: external_root,
            data_runs: &external_runs,
            sink: &mut external,
        },
        &mut config,
        &mut [0xa5; PAGE],
        &mut args,
    )
    .unwrap();

    let oracle = fs::read(env::var_os("NV_RS_GSP_615_ORACLE").unwrap()).unwrap();
    let header_end = RMARGS_BYTES + 32;
    let (loader_fields, loader_image) = oracle[header_end..].split_at(16);
    for (expected, field) in loader_fields.chunks_exact(4).zip([
        fw.bootloader.version,
        fw.bootloader.code_offset,
        fw.bootloader.data_offset,
        fw.bootloader.manifest_offset,
    ]) {
        assert_eq!(u32::from_le_bytes(expected.try_into().unwrap()), field);
    }
    assert_eq!(image.bootloader.as_slice(), loader_image);
    assert_eq!(args[..RMARGS_BYTES], oracle[..RMARGS_BYTES]);
    assert_eq!(
        queue_memory[PAGE..PAGE + 32],
        oracle[RMARGS_BYTES..header_end]
    );
    for (i, entry) in queue_memory[..129 * 8].chunks_exact(8).enumerate() {
        let expected = if i == 0 {
            queue_pages[0].dma
        } else {
            queue_pages[1].dma + ((i - 1) * PAGE) as u64
        };
        assert_eq!(u64::from_le_bytes(entry.try_into().unwrap()), expected);
    }
    assert!(queue_memory[129 * 8..PAGE].iter().all(|&b| b == 0));
    assert!(queue_memory[PAGE + 32..].iter().all(|&b| b == 0));
    assert_eq!(args[RMARGS_BYTES..], [0xa5; 8]);
    image.verify(image_root, image_base, fw.image);
    external.verify(external_root, external_base, &ucodes);
    assert_eq!(image.signature, fw.signature);
    println!("GA102 615.71.09: {} firmware bytes, {} external microcode bytes, {} signature bytes, {} bootloader bytes, {} stock RMARGS bytes and a 32-byte MSGQ v2 header",
             fw.image.len(), ucodes.len(), image.signature.len(), image.bootloader.len(), RMARGS_BYTES);
}
