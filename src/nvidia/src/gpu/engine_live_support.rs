//! Test support: the oracle target/gpu-stage/original-engine-live.txt
//! (tools/check_gpu_engine_live_binary.py) and the byte image of the engine
//! states, by object and offset as the original lays them out.
extern crate std;
use super::{
    engine_bodies::States,
    engine_set::{tests::hex, tests::slot_named, Slot},
};
use std::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

/// Bytes of an object that changed: `old` and `new` have the same length.
#[derive(Clone, Debug)]
pub struct Change {
    pub object: String,
    pub offset: u32,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

/// A callee of a body, with what it left behind.
#[derive(Clone, Debug)]
pub struct Call {
    pub name: String,
    pub args: Vec<String>,
    pub result: String,
    pub outs: Vec<u64>,
    pub mem: Vec<Change>,
}

impl Call {
    /// Argument `index` as a number.
    pub fn arg(&self, index: usize) -> u64 {
        u64::from_str_radix(&self.args[index], 16)
            .unwrap_or_else(|_| panic!("{} argument {index}: {}", self.name, self.args[index]))
    }
    /// The result as a number.
    pub fn value(&self) -> u64 {
        u64::from_str_radix(&self.result, 16)
            .unwrap_or_else(|_| panic!("{} result {}", self.name, self.result))
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    Read { offset: u32, value: u32 },
    Write { offset: u32, value: u32 },
    Call(Call),
    Registry { key: String, status: u32 },
}

/// One callback the original ran as its own code.
#[derive(Clone, Debug)]
pub struct Block {
    pub descriptor: u32,
    pub slot: Slot,
    pub wrapper: u32,
    pub body: u32,
    pub locked: bool,
    pub events: Vec<Event>,
    /// Every change in file order; `true` marks one the body made itself,
    /// `false` one a callee made.
    pub changes: Vec<(bool, Change)>,
    pub transcript: String,
    pub status: u32,
}

#[derive(Default)]
pub struct Live {
    /// (object, offset) -> bytes at construction.
    pub construct: Vec<(String, u32, Vec<u8>)>,
    /// (object, offset) -> pointer at construction: `null`, `+<offset>`
    /// into the same object, or `outside`.
    pub construct_pointers: Vec<(String, u32, String)>,
    /// Fields of other engines' objects; `None` when the object is absent.
    pub foreign: BTreeMap<String, Option<Vec<u8>>>,
    /// GPU child offset -> pointer set.
    pub pointers: BTreeMap<u16, bool>,
    pub absent: Vec<u32>,
    pub default_present: BTreeMap<u32, bool>,
    pub observed: BTreeMap<u32, bool>,
    pub blocks: Vec<Block>,
    /// The `callback` lines of the whole walk.
    pub callbacks: Vec<String>,
    /// (pass symbol, status).
    pub passes: Vec<(u32, u32)>,
}

fn bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "hex bytes {text}");
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

fn place(text: &str) -> (String, u32) {
    let (object, offset) = text
        .split_once('+')
        .unwrap_or_else(|| panic!("place {text}"));
    (object.to_string(), hex(offset))
}

fn change(fields: &[&str]) -> Change {
    let (object, offset) = place(fields[0]);
    let change = Change {
        object,
        offset,
        old: bytes(fields[1]),
        new: bytes(fields[2]),
    };
    assert_eq!(change.old.len(), change.new.len());
    change
}

pub fn load() -> Live {
    let path = std::env::var_os("NV_RS_ENGINE_LIVE_ORACLE").expect("generate the live oracle");
    let text = std::fs::read_to_string(path).unwrap();
    let mut live = Live::default();
    let mut block: Option<Block> = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let rest = &fields[1..];
        match (fields[0], block.as_mut()) {
            ("construct", _) if rest[0] == "pointers" => {
                for item in &rest[1..] {
                    let (offset, set) = item.split_once('=').unwrap();
                    live.pointers.insert(hex(offset) as u16, set == "1");
                }
            }
            ("construct", _) if !rest[0].contains('+') => {
                live.foreign.insert(
                    rest[0].to_string(),
                    (rest[1] != "absent").then(|| bytes(rest[1])),
                );
            }
            ("construct", _) => {
                let (object, offset) = place(rest[0]);
                live.construct.push((object, offset, bytes(rest[1])));
            }
            ("construct-pointer", _) => {
                let (object, offset) = place(rest[0]);
                live.construct_pointers
                    .push((object, offset, rest[1].to_string()));
            }
            ("absent", _) => {
                live.absent = rest
                    .iter()
                    .filter(|item| **item != "-")
                    .map(|item| hex(item))
                    .collect();
            }
            ("default-present", _) => {
                for item in &rest[1..] {
                    let (descriptor, answer) = item.split_once('=').unwrap();
                    live.default_present
                        .insert(hex(descriptor), hex(answer) != 0);
                }
            }
            ("observe", _) => {
                assert_eq!(rest[1], "IsPresent", "{line}");
                live.observed.insert(hex(rest[0]), hex(rest[3]) != 0);
            }
            ("live", None) => {
                block = Some(Block {
                    descriptor: hex(rest[0]),
                    slot: slot_named(rest[1]),
                    wrapper: rest[2].parse().unwrap(),
                    body: rest[3].parse().unwrap(),
                    locked: rest[4] == "1",
                    events: Vec::new(),
                    changes: Vec::new(),
                    transcript: String::new(),
                    status: 0,
                });
            }
            ("r", Some(block)) => block.events.push(Event::Read {
                offset: hex(rest[0]),
                value: hex(rest[1]),
            }),
            ("w", Some(block)) => block.events.push(Event::Write {
                offset: hex(rest[0]),
                value: hex(rest[1]),
            }),
            ("call", Some(block)) => {
                let equals = rest.iter().position(|item| *item == "=").expect(line);
                block.events.push(Event::Call(Call {
                    name: rest[0].to_string(),
                    args: rest[1..equals]
                        .iter()
                        .map(|item| item.to_string())
                        .collect(),
                    result: rest[equals + 1].to_string(),
                    outs: Vec::new(),
                    mem: Vec::new(),
                }));
            }
            ("registry", Some(block)) => block.events.push(Event::Registry {
                key: rest[0].to_string(),
                status: hex(rest[2]),
            }),
            ("out", Some(block)) => match block.events.last_mut() {
                Some(Event::Call(call)) if call.name == rest[0] => {
                    call.outs.push(u64::from_str_radix(rest[1], 16).unwrap());
                }
                _ => panic!("{line} follows no call"),
            },
            // A register access inside a callee is the callee's.
            ("in", Some(_)) => {}
            ("mem", Some(block)) => {
                let change = change(&rest[1..]);
                if rest[0] == "body" {
                    block.changes.push((true, change));
                } else {
                    match block.events.last_mut() {
                        Some(Event::Call(call)) => call.mem.push(change.clone()),
                        _ => panic!("{line} follows no call"),
                    }
                    block.changes.push((false, change));
                }
            }
            ("transcript", Some(block)) => block.transcript = rest.join(" "),
            ("status", Some(_)) => {
                let mut done = block.take().unwrap();
                done.status = hex(rest[0]);
                live.blocks.push(done);
            }
            ("pass-status", None) => live.passes.push((rest[0].parse().unwrap(), hex(rest[1]))),
            ("callback", None) => live.callbacks.push(line.to_string()),
            (kind, Some(_)) => panic!("line kind {kind} inside a live block"),
            _ => {}
        }
    }
    assert!(block.is_none() && !live.blocks.is_empty());
    live
}

pub type Image = BTreeMap<(&'static str, u32), u8>;

fn put(image: &mut Image, object: &'static str, offset: u32, bytes: &[u8]) {
    for (index, byte) in bytes.iter().enumerate() {
        let previous = image.insert((object, offset + index as u32), *byte);
        assert!(previous.is_none(), "{object}+{offset:x} mapped twice");
    }
}

fn words(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// Every field of the engine states as bytes of the original objects.
/// KernelMc before its InitLocked is the zeroed object.
pub fn image(states: &States) -> Image {
    let mut image = Image::new();
    let mc = &states.mc;
    for (offset, value) in [
        (0x1b8, mc.mc_1b8),
        (0x1b9, mc.mc_1b9),
        (0x1bb, mc.mc_1bb),
        (0x1c4, mc.mc_1c4),
        (0x1c5, mc.mc_1c5),
        (0x1c6, mc.mc_1c6),
        (0x1c7, mc.mc_1c7),
    ] {
        put(&mut image, "OBJMC", offset, &[value]);
    }
    put(&mut image, "GPU", 0x98d, &[mc.gpu_98d]);
    put(&mut image, "GPU", 0x99c, &[mc.gpu_99c]);
    put(&mut image, "GPU", 0x99e, &[mc.gpu_99e]);
    put(&mut image, "Perf", 0x337, &[mc.gpu_2068_337]);
    let (skip, latency) = states
        .kernel_mc
        .map_or((false, 0), |state| (state.skip_108, state.latency_10c));
    put(&mut image, "KernelMc", 0x108, &[u8::from(skip)]);
    put(&mut image, "KernelMc", 0x10c, &latency.to_le_bytes());
    let intr = &states.intr;
    put(&mut image, "Intr", 0x3f0, &[intr.intr_3f0]);
    put(&mut image, "Intr", 0x3f5, &[intr.intr_3f5]);
    put(&mut image, "Intr", 0x3f6, &[intr.intr_3f6]);
    put(&mut image, "Intr", 0x448, &intr.intr_448.to_le_bytes());
    put(&mut image, "Intr", 0x450, &states.intr_services);
    put(&mut image, "Intr", 0x1518, &words(&intr.intr_1518));
    put(&mut image, "Intr", 0x1540, &words(&intr.intr_1540));
    put(&mut image, "Intr", 0x1608, &words(&intr.intr_1608));
    put(&mut image, "Intr", 0x1640, &[intr.intr_1640]);
    put(&mut image, "Intr", 0x1668, &intr.intr_1668.to_le_bytes());
    put(&mut image, "Intr", 0x1670, &intr.intr_1670.to_le_bytes());
    put(&mut image, "Intr", 0x1678, &intr.intr_1678.to_le_bytes());
    put(&mut image, "Intr", 0x1684, &intr.intr_1684.to_le_bytes());
    put(&mut image, "Intr", 0x1688, &words(&intr.intr_1688));
    put(&mut image, "Intr", 0x16b8, &intr.intr_16b8.to_le_bytes());
    put(&mut image, "Intr", 0x16c8, &intr.intr_16c8.to_le_bytes());
    put(&mut image, "Intr", 0x16cc, &[intr.intr_16cc]);
    put(&mut image, "GPU", 0xdec, &intr.gpu_dec.to_le_bytes());
    put(
        &mut image,
        "KernelGmmu",
        0x4a0,
        &intr.gmmu_4a0.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJTMR",
        0x2518,
        &states.timer.busy().to_le_bytes(),
    );
    let bus = &states.bus;
    put(&mut image, "OBJBUS", 0x460, &[bus.bus_460]);
    put(&mut image, "OBJBUS", 0x461, &[bus.bus_461]);
    put(&mut image, "OBJBUS", 0x467, &[bus.bus_467]);
    put(&mut image, "OBJBUS", 0x469, &[bus.bus_469]);
    put(&mut image, "OBJBUS", 0x5e4, &bus.bus_5e4.to_le_bytes());
    put(&mut image, "OBJBUS", 0x5e8, &[bus.bus_5e8]);
    put(&mut image, "OBJBUS", 0x5f0, &[bus.bus_5f0]);
    put(&mut image, "OBJBUS", 0x664, &bus.bus_664.to_le_bytes());
    put(&mut image, "OBJBUS", 0x668, &bus.bus_668.to_le_bytes());
    put(&mut image, "GPU", 0x4dd8, &bus.gpu_4dd8.to_le_bytes());
    put(
        &mut image,
        "MemorySystem",
        0x4384,
        &bus.gpu_1ec0_4384.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJHDACODEC",
        0x218,
        &states.hdacodec_218.to_le_bytes(),
    );
    put(
        &mut image,
        "VirtMemAllocator",
        0x120,
        &states.vma_120.to_le_bytes(),
    );
    put(&mut image, "GCX", 0x1f8, &[states.gcx_1f8]);
    put(&mut image, "GCX", 0x1fb, &[states.gcx_1fb]);
    const OBJCE_NAMES: [&str; 9] = [
        "OBJCE[0]", "OBJCE[1]", "OBJCE[2]", "OBJCE[3]", "OBJCE[4]", "OBJCE[5]", "OBJCE[6]",
        "OBJCE[7]", "OBJCE[8]",
    ];
    for (i, name) in OBJCE_NAMES.iter().enumerate() {
        put(&mut image, name, 0x485, &[states.objce_485[i]]);
        put(&mut image, name, 0x489, &[states.objce_489[i]]);
    }
    put(
        &mut image,
        "OBJBSP[0]",
        0x448,
        &states.objbsp_448.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJHWPM",
        0x82c,
        &states.objhwpm_82c.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelMemorySystem",
        0x290,
        &states.kmemsys_290.to_le_bytes(),
    );
    put(&mut image, "GraphicsManager", 0x650, &[states.gmgr_650]);
    put(&mut image, "Therm", 0x708e, &[states.therm_708e]);
    put(&mut image, "MemorySystem", 0x8cb5, &[states.memsys_8cb5]);
    put(
        &mut image,
        "MemorySystem",
        0x8bfc,
        &states.memsys_8bfc.to_le_bytes(),
    );
    put(&mut image, "MemorySystem", 0x8c11, &[states.memsys_8c11]);
    put(&mut image, "MemorySystem", 0x8c15, &[states.memsys_8c15]);
    put(
        &mut image,
        "MemorySystem",
        0x13e8,
        &states.memsys_13e8.to_le_bytes(),
    );
    put(
        &mut image,
        "MemorySystem",
        0x3f58,
        &states.memsys_3f58.to_le_bytes(),
    );
    put(&mut image, "MemorySystem", 0x8cf1, &[states.memsys_8cf1]);
    put(&mut image, "MemorySystem", 0x8c48, &[states.memsys_8c48]);
    put(&mut image, "Fan", 0x14c, &states.fan_14c.to_le_bytes());
    put(&mut image, "Fan", 0x154, &states.fan_154.to_le_bytes());
    let fan_178_bytes: Vec<u8> = states
        .fan_178
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    put(&mut image, "Fan", 0x178, &fan_178_bytes);
    put(&mut image, "Lpwr", 0x1208, &states.lpwr_1208.to_le_bytes());
    put(&mut image, "OBJINFOROM", 0x1f80, &[states.inforom_1f80]);
    put(
        &mut image,
        "KernelGraphics[0]",
        0x1e0,
        &states.kgr_1e0.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJBSP[0]",
        0x4b8,
        &states.objbsp_4b8.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJMSENC[0]",
        0x308,
        &states.objmsenc_308[0].to_le_bytes(),
    );
    put(
        &mut image,
        "OBJMSENC[1]",
        0x308,
        &states.objmsenc_308[1].to_le_bytes(),
    );
    put(
        &mut image,
        "OBJMSENC[2]",
        0x308,
        &states.objmsenc_308[2].to_le_bytes(),
    );
    put(&mut image, "KernelCE[0]", 0x24c, &[states.kce0_24c]);
    put(
        &mut image,
        "KernelCE[0]",
        0x238,
        &states.kce0_238.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJUVM",
        0x230,
        &states.objuvm_230.to_le_bytes(),
    );
    put(
        &mut image,
        "OBJUVM",
        0x218,
        &states.objuvm_218.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x118,
        &states.khwpm_118.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x11c,
        &states.khwpm_11c.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x124,
        &states.khwpm_124.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x130,
        &states.khwpm_130.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x138,
        &states.khwpm_138.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x140,
        &states.khwpm_140.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelHwpm",
        0x148,
        &states.khwpm_148.to_le_bytes(),
    );
    for (i, ptr) in states.objhwpm_8a0.iter().enumerate() {
        put(
            &mut image,
            "OBJHWPM",
            0x8a0 + (i as u32) * 8,
            &ptr.to_le_bytes(),
        );
    }
    put(
        &mut image,
        "Nvlink",
        0xc70,
        &states.nvlink_c70.to_le_bytes(),
    );
    put(
        &mut image,
        "Nvlink",
        0xc88,
        &states.nvlink_c88.to_le_bytes(),
    );
    put(
        &mut image,
        "Nvlink",
        0xc90,
        &states.nvlink_c90.to_le_bytes(),
    );
    put(
        &mut image,
        "Nvlink",
        0x30700,
        &states.nvlink_30700.to_le_bytes(),
    );
    put(
        &mut image,
        "Nvlink",
        0x30740,
        &states.nvlink_30740.to_le_bytes(),
    );
    for (i, flag) in states.nvlink_link_d30.iter().enumerate() {
        put(&mut image, "Nvlink", 0xd30 + (i as u32) * 0x14d8, &[*flag]);
    }
    put(&mut image, "OBJBIF", 0xa54, &states.objbif_a54);
    put(&mut image, "OBJBIF", 0xbcb, &[states.objbif_bcb]);
    put(
        &mut image,
        "KernelMemorySystem",
        0x298,
        &states.kmemsys_298.to_le_bytes(),
    );
    put(
        &mut image,
        "MemoryManager",
        0x460,
        &states.memmgr_460.to_le_bytes(),
    );
    put(
        &mut image,
        "MemoryManager",
        0xbc0,
        &states.memmgr_bc0.to_le_bytes(),
    );
    put(
        &mut image,
        "MemoryManager",
        0xcfc,
        &states.memmgr_cfc.to_le_bytes(),
    );
    put(
        &mut image,
        "KernelGmmu",
        0x490,
        &states.kgmmu_490.to_le_bytes(),
    );
    put(&mut image, "OBJLSFM", 0x194, &states.lsfm_194.to_le_bytes());
    put(&mut image, "Perf", 0x35d, &[states.perf_35d]);
    put(&mut image, "Perf", 0x35f, &[states.perf_35f]);
    put(&mut image, "Perf", 0x1b64, &states.perf_1b64.to_le_bytes());
    for (i, word) in states.perf_8e0c8.iter().enumerate() {
        put(
            &mut image,
            "Perf",
            0x8e0c8 + (i as u32) * 4,
            &word.to_le_bytes(),
        );
    }
    put(
        &mut image,
        "Perf",
        0x8e0e4,
        &states.perf_8e0e4.to_le_bytes(),
    );
    put(
        &mut image,
        "Perf",
        0x8f210,
        &states.perf_8f210.to_le_bytes(),
    );
    put(
        &mut image,
        "Perf",
        0x881ec,
        &states.perf_881ec.to_le_bytes(),
    );
    let tl = &states.therm_load;
    put(&mut image, "Therm", 0x348, &[tl.therm_348]);
    put(&mut image, "Therm", 0x34b, &[tl.therm_34b]);
    put(&mut image, "Therm", 0x34c, &[tl.therm_34c]);
    put(&mut image, "Therm", 0x648, &[tl.therm_648]);
    put(&mut image, "Therm", 0x6eb0, &tl.therm_6eb0.to_le_bytes());
    put(&mut image, "Therm", 0x6eb4, &tl.therm_6eb4.to_le_bytes());
    put(&mut image, "Therm", 0x6ebc, &tl.therm_6ebc.to_le_bytes());
    put(&mut image, "Therm", 0x6ec0, &tl.therm_6ec0.to_le_bytes());
    put(&mut image, "Therm", 0x6ec4, &tl.therm_6ec4.to_le_bytes());
    put(&mut image, "Therm", 0x6ecc, &tl.therm_6ecc.to_le_bytes());
    put(&mut image, "Therm", 0x705c, &tl.therm_705c.to_le_bytes());
    put(&mut image, "Therm", 0x7064, &tl.therm_7064.to_le_bytes());
    put(&mut image, "Therm", 0x708c, &[tl.therm_708c]);
    put(&mut image, "Therm", 0x708d, &[tl.therm_708d]);
    put(&mut image, "Therm", 0x7114, &tl.therm_7114.to_le_bytes());
    put(&mut image, "Therm", 0x7124, &tl.therm_7124.to_le_bytes());
    put(&mut image, "Therm", 0x7180, &tl.therm_7180.to_le_bytes());
    put(&mut image, "Therm", 0x7788, &tl.therm_7788.to_le_bytes());
    put(
        &mut image,
        "Graphics[0]",
        0x1589,
        &states.gr_1589.to_le_bytes(),
    );
    put(
        &mut image,
        "Graphics[0]",
        0x1604,
        &states.gr_1604.to_le_bytes(),
    );
    put(
        &mut image,
        "Graphics[0]",
        0x1620,
        &states.gr_1620.to_le_bytes(),
    );
    put(
        &mut image,
        "Graphics[0]",
        0x162c,
        &states.gr_162c.to_le_bytes(),
    );
    image
}

/// Stores one byte a callee of the original left in a field of the image.
/// Returns false for a byte outside the image; a byte of the image this
/// function cannot store is a defect of the comparison and panics.
pub fn poke(states: &mut States, object: &str, offset: u32, value: u8) -> bool {
    match (object, offset) {
        ("Intr", 0x448..=0x44b) => {
            let mut word = states.intr.intr_448.to_le_bytes();
            word[(offset - 0x448) as usize] = value;
            states.intr.intr_448 = u32::from_le_bytes(word);
            true
        }
        ("Intr", 0x450..=0x1517) => {
            states.intr_services[(offset - 0x450) as usize] = value;
            true
        }
        ("MemorySystem", 0x4384..=0x4387) => {
            let mut word = states.bus.gpu_1ec0_4384.to_le_bytes();
            word[(offset - 0x4384) as usize] = value;
            states.bus.gpu_1ec0_4384 = u32::from_le_bytes(word);
            true
        }
        ("MemorySystem", 0x8cf1) => {
            states.memsys_8cf1 = value;
            true
        }
        ("Perf", 0x337) => {
            states.mc.gpu_2068_337 = value;
            true
        }
        _ => {
            let known = image(states)
                .keys()
                .any(|(name, at)| *name == object && *at == offset);
            assert!(
                !known,
                "a callee changed {object}+{offset:x}, which the image holds"
            );
            false
        }
    }
}
