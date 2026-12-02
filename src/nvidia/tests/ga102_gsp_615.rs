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
        rm_state_monitor: Some(0x1900000000),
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
    for (expected, field) in loader_fields.as_chunks::<4>().0.iter().zip([
        fw.bootloader.version,
        fw.bootloader.code_offset,
        fw.bootloader.data_offset,
        fw.bootloader.manifest_offset,
    ]) {
        assert_eq!(u32::from_le_bytes(*expected), field);
    }
    assert_eq!(image.bootloader.as_slice(), loader_image);
    assert_eq!(args[..RMARGS_BYTES], oracle[..RMARGS_BYTES]);
    assert_eq!(
        queue_memory[PAGE..PAGE + 32],
        oracle[RMARGS_BYTES..header_end]
    );
    for (i, entry) in queue_memory[..129 * 8]
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
    {
        let expected = if i == 0 {
            queue_pages[0].dma
        } else {
            queue_pages[1].dma + ((i - 1) * PAGE) as u64
        };
        assert_eq!(u64::from_le_bytes(*entry), expected);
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

use nv_rs_core::gpu::ga10x_gsp::{
    dma_615::{BootBuffers, CoherentDma},
    msgq_615::{CommandQueue, QueueRegisters},
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
};

#[derive(Default)]
struct TestDma {
    // A gap between allocations forces the DMA writer to honor every page table entry.
    memory: BTreeMap<u64, RefCell<Vec<u8>>>,
    next: u64,
    operations: Cell<usize>,
    fail_at: usize,
}

impl TestDma {
    fn operation(&self) -> Result<(), i32> {
        let n = self.operations.get() + 1;
        self.operations.set(n);
        if n == self.fail_at {
            Err(-12)
        } else {
            Ok(())
        }
    }

    fn address_bytes(&self, addr: u64, bytes: usize) -> Vec<u8> {
        let (base, buf) = self.memory.range(..=addr).next_back().unwrap();
        let offset = (addr - base) as usize;
        buf.borrow()[offset..offset + bytes].to_vec()
    }

    fn pte(&self, table: u64, entry: usize) -> u64 {
        u64::from_le_bytes(
            self.address_bytes(table + 8 * entry as u64, 8)
                .try_into()
                .unwrap(),
        )
    }

    fn check_image(&self, root: u64, payload: &[u8]) {
        for (i, chunk) in payload.chunks(PAGE).enumerate() {
            let middle = self.pte(root, i >> 18);
            let bottom = self.pte(middle, (i >> 9) & 511);
            let data = self.address_bytes(self.pte(bottom, i & 511), PAGE);
            assert_eq!(&data[..chunk.len()], chunk);
            assert!(data[chunk.len()..].iter().all(|b| *b == 0));
        }
    }
}

impl CoherentDma for TestDma {
    type Buffer = u64;
    fn allocate(&mut self, slot: &mut u64, bytes: u64) -> Result<u64, i32> {
        self.operation()?;
        assert_eq!(*slot, 0);
        self.next += 2 * RUN as u64;
        *slot = self.next;
        // For failure injection the allocation ledger alone is sufficient.
        let len = if self.fail_at == 0 {
            bytes.next_multiple_of(PAGE as u64) as usize
        } else {
            0
        };
        self.memory.insert(*slot, RefCell::new(vec![0; len]));
        Ok(*slot)
    }
    fn write(&self, slot: &u64, off: u64, data: &[u8]) -> Result<(), i32> {
        self.operation()?;
        let mut buf = self.memory[slot].borrow_mut();
        if !buf.is_empty() {
            buf[off as usize..off as usize + data.len()].copy_from_slice(data);
        }
        Ok(())
    }
    fn read(&mut self, slot: &u64, off: u64, bytes: &mut [u8]) -> Result<(), i32> {
        self.operation()?;
        bytes
            .copy_from_slice(&self.memory[slot].borrow()[off as usize..off as usize + bytes.len()]);
        Ok(())
    }
    fn fence(&self, slot: &u64) -> Result<(), i32> {
        assert!(self.memory.contains_key(slot));
        self.operation()
    }
    fn release(&mut self, slot: &mut u64) {
        if *slot != 0 {
            assert!(self.memory.remove(slot).is_some());
            *slot = 0;
        }
    }
}

#[test]
#[ignore = "requires the stock firmware; use make check-gsp-615"]
fn stage_first_open_dma() {
    let dir = PathBuf::from(env::var_os("NV_RS_GSP_615_FIRMWARE_DIR").unwrap());
    let elf = fs::read(dir.join("gsp_ga10x.bin")).unwrap();
    let ucodes = fs::read(dir.join("ucodes_ga10x.bin")).unwrap();
    let fw = Firmware::parse(&elf, &ucodes).unwrap();
    let mut dma = TestDma::default();
    let mut b = BootBuffers::default();
    let mut queue = vec![0xa5; 129 * PAGE];
    let mut scratch = [0xa5; PAGE + RMARGS_BYTES];
    let addr = b
        .prepare(&mut dma, &fw, 3, &mut queue, &mut scratch)
        .unwrap();
    assert_eq!(
        b.prepare(&mut dma, &fw, 3, &mut queue, &mut scratch),
        Err(-16)
    );
    dma.check_image(addr.image_radix3, fw.image);
    dma.check_image(addr.ucodes_radix3, fw.ucodes);
    assert_eq!(
        dma.address_bytes(addr.loader, fw.bootloader.image.len()),
        fw.bootloader.image
    );
    assert_eq!(
        dma.address_bytes(addr.signature, fw.signature.len()),
        fw.signature
    );
    assert_eq!(dma.address_bytes(addr.queue, queue.len()), queue);
    let oracle = fs::read(env::var_os("NV_RS_GSP_615_ORACLE").unwrap()).unwrap();
    let mut args = oracle[..RMARGS_BYTES].to_vec();
    args[24..32].copy_from_slice(&addr.queue.to_le_bytes());
    // The monitor is a separate, zeroed DMA allocation named in RMARGS.
    let monitor = dma.pte(addr.rmargs, 136 / 8);
    assert_eq!(dma.memory[&monitor].borrow().as_slice(), &[0; PAGE]);
    args[136..144].copy_from_slice(&monitor.to_le_bytes());
    args[152..160].copy_from_slice(&addr.ucodes_radix3.to_le_bytes());
    assert_eq!(dma.address_bytes(addr.rmargs, args.len()), args);
    let allocations = dma.memory.len();
    let ops = dma.operations.get();
    // Simulated peer. Use the real mapped queue code to cross the last slot in
    // both directions. Only the device writes the status header and status head.
    let mut regs = Registers::default();
    let mut tx = CommandQueue::create(&mut b.queues(&mut dma, &mut regs).unwrap()).unwrap();
    assert!(b
        .queues(&mut dma, &mut regs)
        .unwrap()
        .link_status(&mut tx)
        .is_err());
    let msg_base = PAGE + 0x40000;
    dma.write(&addr.queue, msg_base as u64, &queue[PAGE..PAGE + 32])
        .unwrap();
    let mut rx = b
        .queues(&mut dma, &mut regs)
        .unwrap()
        .link_status(&mut tx)
        .unwrap();
    for _ in 0..62 {
        b.queues(&mut dma, &mut regs)
            .unwrap()
            .try_send(&mut tx, &queue[..PAGE])
            .unwrap();
    }
    regs.cmd_tail = 62;
    let mut element = vec![0xee; PAGE * 2];
    element[..PAGE].fill(0x17);
    // The first call stages page 0 and fails copying page 1. Retry must still
    // target slot 62 and slot 0, and publish both with one write of head=64.
    tx.free_slots(&mut regs).unwrap();
    dma.fail_at = dma.operations.get() + 2;
    assert_eq!(
        b.queues(&mut dma, &mut regs)
            .unwrap()
            .try_send(&mut tx, &element),
        Err(-12)
    );
    assert_eq!(regs.cmd_head, 62);
    dma.fail_at = 0;
    b.queues(&mut dma, &mut regs)
        .unwrap()
        .try_send(&mut tx, &element)
        .unwrap();
    assert_eq!(regs.cmd_head, 64);
    let last_slot = PAGE * 63;
    assert_eq!(
        dma.address_bytes(addr.queue + (PAGE + last_slot) as u64, PAGE),
        &element[..PAGE]
    );
    assert_eq!(
        dma.address_bytes(addr.queue + (2 * PAGE) as u64, PAGE),
        &element[PAGE..]
    );
    regs.msg_head = 62;
    rx.consume(&mut b.queues(&mut dma, &mut regs).unwrap(), 62)
        .unwrap();
    dma.write(&addr.queue, (msg_base + last_slot) as u64, &element[..PAGE])
        .unwrap();
    dma.write(&addr.queue, (msg_base + PAGE) as u64, &element[PAGE..])
        .unwrap();
    regs.msg_head = 64;
    let mut read = vec![0; PAGE * 2];
    let mut mapped = b.queues(&mut dma, &mut regs).unwrap();
    for (n, page) in read.chunks_mut(PAGE).enumerate() {
        mapped.peek_status(&mut rx, n as u32, page).unwrap();
    }
    rx.consume(&mut mapped, 2).unwrap();
    assert_eq!(
        b.queues(&mut dma, &mut regs).unwrap().counters().unwrap(),
        [64, 62, 64, 64]
    );
    assert_eq!(regs.msg_tail, 64);
    assert_eq!(read, element);
    // A simulated peer publishes a two-page correlated response. Leave the
    // consumer alone for an unrelated command, partial DMA or malformed KV.
    use nv_rs_core::gpu::{ga10x_gsp::boot_615, gsp_rpc};
    let slot = msg_base + 2 * PAGE; // counter 64 modulo 63
    let mut response = vec![0u8; 2 * PAGE];
    boot_615::init_request(&mut response[..PAGE], &host_info(), 7).unwrap();
    let size = PAGE as u32;
    response[4..8].copy_from_slice(&(64 + size).to_le_bytes());
    response[16..20].copy_from_slice(&(40 + size).to_le_bytes());
    gsp_rpc::GmcApiHeader::response(gsp_rpc::gmcapi_cmd::GSP_INIT, size, 7, 0)
        .encode(&mut response[24..64])
        .unwrap();
    response[64..].fill(0);
    dma.write(&addr.queue, slot as u64, &response).unwrap();
    regs.msg_head = 65;
    assert_eq!(
        b.queues(&mut dma, &mut regs)
            .unwrap()
            .try_init_reply(&mut rx, &mut read, 8),
        Err(-95)
    );
    assert_eq!(
        b.queues(&mut dma, &mut regs)
            .unwrap()
            .try_init_reply(&mut rx, &mut read, 7),
        Err(-11)
    );
    regs.msg_head = 66;
    let bad_count = (u64::from(u32::MAX) << 32) | (5u64 << 28);
    dma.write(&addr.queue, (slot + 64) as u64, &bad_count.to_le_bytes())
        .unwrap();
    assert_eq!(
        b.queues(&mut dma, &mut regs)
            .unwrap()
            .try_init_reply(&mut rx, &mut read, 7),
        Err(-71)
    );
    assert_eq!(regs.msg_tail, 64);
    dma.write(&addr.queue, (slot + 64) as u64, &0u64.to_le_bytes())
        .unwrap();
    let reply = b
        .queues(&mut dma, &mut regs)
        .unwrap()
        .try_init_reply(&mut rx, &mut read, 7)
        .unwrap();
    assert_eq!((reply.param, reply.size, regs.msg_tail), (0, size, 66));
    b.release(&mut dma);
    assert!(dma.memory.is_empty());
    for failure in 1..=ops {
        dma.fail_at = failure;
        dma.operations.set(0);
        let result = b.prepare(&mut dma, &fw, 3, &mut queue, &mut scratch);
        if failure == allocations {
            // The final allocation is the optional monitor. Its absent PA and size
            // must both be cleared, even when reusing the previous RMARGS scratch.
            result.unwrap();
            assert_eq!(&scratch[PAGE + 136..PAGE + 152], &[0; 16]);
            b.release(&mut dma);
        } else {
            assert_eq!(result, Err(-12), "operation {failure}");
        }
        assert!(
            dma.memory.is_empty(),
            "leaked allocation at operation {failure}"
        );
    }
    println!("GA102 first-open DMA: {allocations} allocations, both firmware page tables walked, all {ops} allocation/write/fence failure positions unwound");
}

#[derive(Default)]
struct Registers {
    cmd_head: u32,
    cmd_tail: u32,
    msg_head: u32,
    msg_tail: u32,
    fences: usize,
}
impl QueueRegisters for Registers {
    fn read_acquire(&mut self, register: u32) -> Result<u32, i32> {
        match register {
            0x110c00 => Ok(self.cmd_head),
            0x110c84 => Ok(self.msg_tail),
            0x110c04 => Ok(self.cmd_tail),
            0x110c80 => Ok(self.msg_head),
            _ => panic!("read {register:x}"),
        }
    }
    fn write_release(&mut self, register: u32, counter: u32) -> Result<(), i32> {
        match register {
            0x110c00 => self.cmd_head = counter,
            0x110c84 => self.msg_tail = counter,
            _ => panic!("write {register:x}"),
        }
        Ok(())
    }
    fn full_fence(&mut self) -> Result<(), i32> {
        self.fences += 1;
        Ok(())
    }
}

impl nv_rs_core::gpu::registers::RegisterIo for Registers {
    fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
        self.read_acquire(reg)
            .map_err(|_| NvStatus::INVALID_ARGUMENT)
    }
    fn write32(&mut self, reg: u32, val: u32) -> Result<(), NvStatus> {
        self.write_release(reg, val)
            .map_err(|_| NvStatus::INVALID_ARGUMENT)
    }
}

#[test]
#[ignore = "requires the tagged C queue library; use make check-gsp-615"]
fn compare_register_queue_with_stock() {
    let mut regs = Registers::default();
    let mut tx = CommandQueue::create(&mut regs).unwrap();
    assert_eq!(regs.fences, 1);
    let mut rx = None;
    let oracle = fs::read(env::var_os("NV_RS_GSP_615_ORACLE").unwrap()).unwrap();
    let mut header = oracle[RMARGS_BYTES..RMARGS_BYTES + 32].to_vec();
    let mut requests = String::new();
    let mut results = String::new();
    // Link retry, exact ring full, split packet wrapping, impossible peer counter,
    // register reset with a cached full queue, then several laps in each direction.
    let mut actions = vec![
        ('L', 0),
        ('L', 2),
        ('L', 2),
        ('W', 62),
        ('W', 63),
        ('S', 64),
        ('S', 63),
        ('F', 0),
        ('T', 61),
        ('F', 0),
        ('W', 1),
        ('S', 61),
        ('T', 10000),
        ('F', 0),
        ('T', 0),
        ('F', 0),
        ('H', 63),
        ('A', 0),
        ('R', 62),
        ('C', 64),
        ('C', 62),
        ('H', 125),
        ('A', 0),
        ('R', 1),
        ('H', 600),
        ('A', 0),
        ('H', 0),
        ('A', 0),
        ('R', 0),
    ];
    let (mut head, mut tail) = (124u32, 62u32);
    for n in 1..=90u32 {
        let pages = n % 16 + 1;
        actions.extend([('T', head), ('F', 0), ('W', pages - 1), ('S', pages)]);
        head += pages;
        tail += pages;
        actions.extend([('H', tail), ('A', 0), ('R', pages - 1), ('C', pages)]);
    }
    for (op, n) in actions {
        let value: i64 = match op {
            'L' => {
                header[..2].copy_from_slice(&(n as u16).to_le_bytes());
                match tx.link_status(&mut regs, &header) {
                    Ok(queue) => {
                        rx = Some(queue);
                        1
                    }
                    Err(_) => 0,
                }
            }
            'T' => {
                regs.cmd_tail = n;
                0
            }
            'H' => {
                regs.msg_head = n;
                0
            }
            'F' => tx.free_slots(&mut regs).unwrap() as i64,
            'A' => rx.as_mut().unwrap().available(&mut regs).unwrap() as i64,
            'W' => tx.slot(&mut regs, n).unwrap().map_or(-1, |x| x as i64),
            'R' => rx
                .as_mut()
                .unwrap()
                .slot(&mut regs, n)
                .unwrap()
                .map_or(-1, |x| x as i64),
            'S' => tx.submit(&mut regs, n).is_ok() as i64,
            'C' => rx.as_mut().unwrap().consume(&mut regs, n).is_ok() as i64,
            _ => unreachable!(),
        };
        requests.push_str(&format!("{op} {n}\n"));
        results.push_str(&format!("{value} {} {}\n", regs.cmd_head, regs.msg_tail));
    }
    let mut reference = Command::new(env::var_os("NV_RS_GSP_615_MSGQ").unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    reference
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let output = reference.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), results);
    println!(
        "MSGQ v2: {} operations matched NVIDIA msgq.c",
        results.lines().count()
    );
}

fn host_info() -> nv_rs_core::gpu::ga10x_gsp::SystemInfo {
    nv_rs_core::gpu::ga10x_gsp::SystemInfo {
        bar0: 1 << 32,
        bar1: 2 << 32,
        bar3: 3 << 32,
        io: 0,
        bdf: 0x900001202,
        max_user_va: 1 << 47,
        vendor: 0x10de,
        device: 0x2204,
        subsystem_vendor: 0x10de,
        subsystem_device: 0x1234,
        revision: 0xa1,
        host_page_size: 4096,
        pci_config_mirror_base: 0x88000,
        pci_config_mirror_size: 0x1000,
        ..Default::default()
    }
}

#[test]
#[ignore = "requires the 615 firmware and tagged C reference; use make check-gsp-615"]
fn compare_boot_handoff_with_stock() {
    use nv_rs_core::gpu::ga10x_gsp::{boot_615, dma_615::BootAddresses, fb_layout};
    let dir = PathBuf::from(env::var_os("NV_RS_GSP_615_FIRMWARE_DIR").unwrap());
    let image = fs::read(dir.join("gsp_ga10x.bin")).unwrap();
    let ucodes = fs::read(dir.join("ucodes_ga10x.bin")).unwrap();
    let fw = Firmware::parse(&image, &ucodes).unwrap();
    let oracle = fs::read(env::var_os("NV_RS_GSP_615_HANDOFF").unwrap()).unwrap();
    let dma = BootAddresses {
        image_radix3: 0x1100000000,
        loader: 0x1200000000,
        signature: 0x1300000000,
        queue: 0x1400000000,
        rmargs: 0x1500000000,
        ucodes_radix3: 0x1600000000,
    };
    let mut page = [0xa5; PAGE];
    // Default 1 MiB VGA workspace, then the RTX 3090's observed 128 KiB workspace.
    // Its raw MMU lock words were 0x00100000 / 0x05cffff0.
    for (i, (vga_reg, expected_base)) in [(0, 0x5_fff0_0000), (8, 0x5_fffe_0000)]
        .into_iter()
        .enumerate()
    {
        let layout = fb_layout(24 * 1024, vga_reg).unwrap();
        assert_eq!(layout.vga_addr, expected_base);
        let frts = boot_615::write_wpr(&mut page, &layout, &fw, &dma).unwrap();
        let reference = &oracle[i * 256..(i + 1) * 256];
        assert_eq!(&page[..256], reference);
        assert_eq!(
            frts,
            u64::from_le_bytes(reference[0x98..0xa0].try_into().unwrap())
        );
    }
    let logs = core::array::from_fn(|i| 0x1800000000 + (i as u64) * 65536);
    boot_615::write_libos(&mut page, &logs, 0x1800080000).unwrap();
    assert_eq!(&page[..], &oracle[512..512 + PAGE]);
    boot_615::init_request(&mut page, &host_info(), 0x100000002).unwrap();
    let (ring, tail) = oracle[512 + PAGE..].split_at(16 * 8);
    let (registers, command) = tail.split_at(16);
    let fields = core::array::from_fn(|i| {
        u32::from_le_bytes(registers[4 * i..4 * i + 4].try_into().unwrap())
    });
    check_flush_target(fields);
    assert_eq!(&page[..command.len()], command);
    assert!(page[command.len()..].iter().all(|b| *b == 0));

    use nv_rs_core::gpu::ga10x_gsp::{log_615, rd32, rd64};
    let (put, mut tail) = log_615::snapshot(
        ring.len() as u64,
        &mut page,
        |off| Ok(rd32(ring, off as usize).unwrap()),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(put, (1 << 32) + 3);
    for (ts, metadata, args) in [
        (
            300,
            0x0206_1234_5678_9abc,
            &[0xffff_ffff_0000_0001, 0, 7, 0x40][..],
        ),
        (200, 0x0207_0000_0000_0030, &[1, 2, 3, 4, 5][..]),
        (100, 0x0202_0000_0000_0018, &[][..]),
    ] {
        let record = log_615::pop_record(&mut tail).unwrap();
        assert_eq!((record.timestamp, record.metadata), (ts, metadata));
        assert_eq!(record.args.len(), args.len() * 8);
        for (word, &expected) in record.args.as_chunks::<8>().0.iter().zip(args) {
            assert_eq!(rd64(word, 0).unwrap(), expected);
        }
    }
    assert!(tail.is_empty());
}

// Each element is a register access. Dropped writes and inaccessible MMIO must
// fail both initial publication and revocation before the page can be reused.
fn check_flush_target([high, low, high_value, low_value]: [u32; 4]) {
    use nv_rs_core::gpu::{ga10x_gsp::boot_615::set_flush_target, registers::RegisterIo};
    use std::collections::VecDeque;

    struct Io(VecDeque<(u32, bool, u32)>, Option<usize>);
    impl Io {
        fn access(&mut self, reg: u32, write: Option<u32>) -> Result<u32, NvStatus> {
            let (expected, is_write, value) = self.0.pop_front().unwrap();
            assert_eq!((reg, write.is_some()), (expected, is_write));
            if let Some(v) = write {
                assert_eq!(v, value);
            }
            if self.1 == Some(self.0.len()) {
                return Err(NvStatus(0xffff));
            }
            Ok(value)
        }
    }
    impl RegisterIo for Io {
        fn read32(&mut self, reg: u32) -> Result<u32, NvStatus> {
            self.access(reg, None)
        }
        fn write32(&mut self, reg: u32, value: u32) -> Result<(), NvStatus> {
            self.access(reg, Some(value)).map(|_| ())
        }
    }
    for (target, old, hi, lo) in [
        (Some(0x53ab_cdef_1000), 0xa5000000, high_value, low_value),
        (None, high_value, 0xa5000000, 0),
    ] {
        let trace = [
            (high, false, old),
            (high, true, hi),
            (low, true, lo),
            (high, false, hi),
            (low, false, lo),
        ];
        let mut good = Io(trace.into(), None);
        set_flush_target(&mut good, target, |h, l| assert_eq!((h, l), (hi, lo))).unwrap();
        assert!(good.0.is_empty());
        for fault in 0..trace.len() {
            assert_eq!(
                set_flush_target(&mut Io(trace.into(), Some(fault)), target, |_, _| {}),
                Err(NvStatus(0xffff))
            );
        }
        for index in [3, 4] {
            let mut stale = trace;
            stale[index].2 ^= 1;
            assert!(set_flush_target(&mut Io(stale.into(), None), target, |_, _| {}).is_err());
        }
    }
    for addr in [0, 1, 1 << 47] {
        assert!(set_flush_target(&mut Io(VecDeque::new(), None), Some(addr), |_, _| {}).is_err());
    }
}

#[test]
fn init_reply_requires_matching_firmware_frame() {
    use nv_rs_core::gpu::{ga10x_gsp::boot_615, gsp_rpc};
    let mut page = [0; PAGE];
    boot_615::init_request(&mut page, &host_info(), 9).unwrap();
    assert!(boot_615::reply_pages(&page, 9).is_err());
    let status = 0x56;
    page[4..8].copy_from_slice(&64u32.to_le_bytes());
    page[16..20].copy_from_slice(&40u32.to_le_bytes());
    gsp_rpc::GmcApiHeader::response(gsp_rpc::gmcapi_cmd::GSP_INIT, 0, 9, status)
        .encode(&mut page[24..64])
        .unwrap();
    let (pages, reply) = boot_615::reply_pages(&page, 9).unwrap();
    assert_eq!((pages, reply.param), (1, status));
    assert!(boot_615::reply_pages(&page[..63], 9).is_err());
    assert!(boot_615::reply_pages(&page, 10).is_err());
    page[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(boot_615::reply_pages(&page, 9).is_err());
    boot_615::suspend_request(&mut page, 10).unwrap();
    let suspend = gsp_rpc::GmcApiHeader::decode(&page[24..64]).unwrap();
    assert_eq!(
        suspend,
        gsp_rpc::GmcApiHeader::request(gsp_rpc::gmcapi_cmd::GSP_SUSPEND, 8, 10, 0)
    );
    assert!(page[64..].iter().all(|b| *b == 0));
}
