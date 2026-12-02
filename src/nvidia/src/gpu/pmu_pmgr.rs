//! GV100 PMU `RM_PMU_UNIT_PMGR` (`0x18`) power monitor & hardware PMU idle-counter telemetry.
//!
//! All unit IDs, RPC function IDs, super-surface offsets, and register offsets are recovered
//! verbatim from proprietary 580.178.04 `nv-kernel.o_binary`:
//! - `RM_PMU_UNIT_PMGR = 0x18`:
//!   - `BOARDOBJ_GRP_CMD` (`func = 0`, `_nv012207rm` `0x6ab1490`)
//!   - `PMGR_LOAD` (`func = 2`, `_nv051627rm` `0x6abe2a0`, `rpc_size = 0x14`)
//!   - `PWR_MONITOR_GET_STATUS` (`func = 8`, `_nv051622rm` `0x6abe7e0`, `rpc_size = 0x294`)
//!   - Super-surface `CMD_SET` regions (GV100 `0x20_7a00`):
//!     - `PWR_DEVICE` (`classId = 0x28`, `_nv051697rm` `0x6ac4a60`): `off=0x0203b0, hdr=0x30, entry=0x150, fb=0x3240`
//!     - `PWR_CHANNEL` (`classId = 0x29`, `_nv053485rm` `0x6acb430`): `off=0x01bcf0, hdr=0xa0, entry=0x1e0, fb=0x46c0`
//!     - `PWR_EQUATION` (`classId = 0x26`, `_nv053467rm` `0x6ac44d0`): `off=0x01b0d0, hdr=0x10, entry=0x30, fb=0x0610`
//!     - `PWR_POLICY` (`classId = 0x27`, `_nv053437rm` `0x6ac3260`): `off=0x0132b0, hdr=0x20, entry=0x3f0, fb=0x7e20`
//! - Hardware GPU & Memory utilization counters (`_nv050960rm` `0x6a5c670`, `_nv050374rm` `0x6a5c190`):
//!   - `NV_PPWR_PMU_IDLE_MASK(i)  = 0x10a504 + i * 0x10`
//!   - `NV_PPWR_PMU_IDLE_COUNT(i) = 0x10a508 + i * 0x10` (read `& 0x7fff_ffff`, write `0x8000_0000` to reset)
//!   - `NV_PPWR_PMU_IDLE_CTRL(i)  = 0x10a50c + i * 0x10` (`1` = busy, `3` = always)
use crate::gpu::registers::RegisterIo;

/// `RM_PMU_UNIT_PMGR` (`0x18`).
pub const UNIT_PMGR: u8 = 0x18;
/// `RM_PMU_RPC_ID_PMGR_BOARD_OBJ_GRP_CMD`.
pub const FUNC_BOARDOBJ_GRP_CMD: u8 = 0x00;
/// `RM_PMU_RPC_ID_PMGR_LOAD` (`_nv051627rm` `0x6abe2a0`).
pub const FUNC_PMGR_LOAD: u8 = 0x02;
/// `RM_PMU_RPC_ID_PMGR_PWR_MONITOR_GET_STATUS` (`_nv051622rm` `0x6abe7e0`).
pub const FUNC_PWR_MONITOR_GET_STATUS: u8 = 0x08;

/// BOARDOBJGRP class IDs for `RM_PMU_UNIT_PMGR`.
pub const CLASS_PWR_EQUATION: u8 = 0x26;
pub const CLASS_PWR_POLICY: u8 = 0x27;
pub const CLASS_PWR_DEVICE: u8 = 0x28;
pub const CLASS_PWR_CHANNEL: u8 = 0x29;

/// GV100 super-surface offsets & sizes for `PMGR` BOARDOBJGRPs (`CMD_SET`).
pub const SS_OFF_PWR_DEVICE_SET: u32 = 0x0002_03b0;
pub const SS_SIZE_PWR_DEVICE_SET: u32 = 0x3240;
pub const PWR_DEVICE_HDR_BYTES: usize = 0x30;
pub const PWR_DEVICE_ENTRY_BYTES: usize = 0x150;

pub const SS_OFF_PWR_CHANNEL_SET: u32 = 0x0001_bcf0;
pub const SS_SIZE_PWR_CHANNEL_SET: u32 = 0x46c0;
pub const PWR_CHANNEL_HDR_BYTES: usize = 0xa0;
pub const PWR_CHANNEL_ENTRY_BYTES: usize = 0x1e0;

/// Exact RPC buffer sizes (`_nv051627rm` = `0x14`, `_nv051622rm` = `0x294`).
pub const RPC_SIZE_BOARDOBJGRP_CMD: usize = 0x14;
pub const RPC_SIZE_PMGR_LOAD: usize = 0x14;
pub const RPC_SIZE_PWR_MONITOR_GET_STATUS: usize = 0x294;
pub const PWR_MONITOR_MAX_CHANNELS: usize = 32;
pub const PWR_CHANNEL_STATUS_BYTES: usize = 20;

/// Hardware PMU idle counter registers (`_nv050960rm` `0x6a5c670`, `_nv050374rm` `0x6a5c190`).
pub const PMU_IDLE_STATUS: u32 = 0x0010_a500;
pub const PMU_IDLE_MASK_BASE: u32 = 0x0010_a504;
pub const PMU_IDLE_COUNT_BASE: u32 = 0x0010_a508;
pub const PMU_IDLE_CTRL_BASE: u32 = 0x0010_a50c;
pub const PMU_IDLE_STRIDE: u32 = 0x10;
pub const PMU_IDLE_COUNT_RESET: u32 = 0x8000_0000;
pub const PMU_IDLE_COUNT_MASK: u32 = 0x7fff_ffff;
pub const PMU_IDLE_CTRL_IDLE: u32 = 0x0000_0001;
pub const PMU_IDLE_CTRL_BUSY: u32 = 0x0000_0002;
pub const PMU_IDLE_CTRL_ALWAYS: u32 = 0x0000_0003;

/// Exact GV100 `IDLE_MASK` bits from `_nv050374rm` (`0x6a5c190`):
/// - bit 0 (`0x0000_0001`): GR / Compute busy
/// - bit 7 (`0x0000_0080`) | bit 29 (`0x2000_0000`): FB / LTC memory busy
pub const IDLE_MASK_GR: u32 = 0x0000_0001;
pub const IDLE_MASK_FB: u32 = 0x2000_0080;

/// Parsed summary of a single VBIOS `BIT 'P'` `P[10]` Power Device entry (v2.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VbiosPwrDevice {
    pub index: u8,
    pub dev_type: u8,
    pub i2c_dev_idx: u8,
    pub param0: u32,
}

/// Parsed summary of a single VBIOS `BIT 'P'` `P[15]` Power Channel entry (v2.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VbiosPwrChannel {
    pub index: u8,
    pub chan_type: u8,
    pub pwr_rail: u8,
    pub pwr_dev_idx: u8,
}

/// Decoded `PWR_MONITOR_GET_STATUS` channel reading (`20` bytes per channel in `_nv051622rm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PwrChannelReading {
    pub pwr_avg_mw: u32,
    pub volt_avg_uv: u32,
    pub curr_avg_ma: u32,
}

/// Parses active `PWR_DEVICE` entries from a VBIOS `BIT 'P'` `P[10]` table (v2.0).
pub fn parse_vbios_pwr_devices(table: &[u8], out: &mut [VbiosPwrDevice; 8]) -> usize {
    if table.len() < 4 || table[0] < 0x20 {
        return 0;
    }
    let hsz = usize::from(table[1]);
    let esz = usize::from(table[2]);
    let ecnt = usize::from(table[3]);
    if esz < 8 || hsz > table.len() {
        return 0;
    }
    let mut n = 0usize;
    for idx in 0..ecnt.min(32) {
        let off = hsz + idx * esz;
        let Some(e) = table.get(off..off + esz) else {
            break;
        };
        let dev_type = e[0];
        if dev_type == 0 || dev_type == 0xff {
            continue;
        }
        if n < out.len() {
            let param0 = u32::from_le_bytes([e[2], e[3], e[4], e[5]]);
            out[n] = VbiosPwrDevice {
                index: idx as u8,
                dev_type,
                i2c_dev_idx: e[1],
                param0,
            };
            n += 1;
        }
    }
    n
}

/// Parses active `PWR_CHANNEL` entries from a VBIOS `BIT 'P'` `P[15]` table (v2.0).
pub fn parse_vbios_pwr_channels(table: &[u8], out: &mut [VbiosPwrChannel; 16]) -> usize {
    if table.len() < 4 || table[0] < 0x20 {
        return 0;
    }
    let hsz = usize::from(table[1]);
    let esz = usize::from(table[2]);
    let ecnt = usize::from(table[3]);
    if esz < 16 || hsz > table.len() {
        return 0;
    }
    let mut n = 0usize;
    for idx in 0..ecnt.min(32) {
        let off = hsz + idx * esz;
        let Some(e) = table.get(off..off + esz) else {
            break;
        };
        let chan_type = e[0];
        if chan_type == 0 || chan_type == 0xff {
            continue;
        }
        if n < out.len() {
            out[n] = VbiosPwrChannel {
                index: idx as u8,
                chan_type,
                pwr_rail: e[1],
                pwr_dev_idx: e[14],
            };
            n += 1;
        }
    }
    n
}

/// Built-in headless idle P-state governor (`#169`, `nvidia-pstated` in-kernel).
///
/// Tracks consecutive idle 1 Hz ticks (`gpu_util_pct == 0`) and transitions `Active -> LowPower`
/// after `delay_secs`, waking back to `Active` immediately on any activity (`gpu_util_pct > 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdlePstateMode {
    Active,
    LowPower,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdlePstateGovernor {
    mode: IdlePstateMode,
    idle_secs: u32,
}

impl IdlePstateGovernor {
    pub const fn new() -> Self {
        Self {
            mode: IdlePstateMode::Active,
            idle_secs: 0,
        }
    }

    pub const fn mode(&self) -> IdlePstateMode {
        self.mode
    }

    /// Advances the governor by one 1 Hz tick; returns `Some(new_mode)` on state transitions.
    pub fn tick(
        &mut self,
        enabled: bool,
        delay_secs: u32,
        gpu_util_pct: u32,
    ) -> Option<IdlePstateMode> {
        if !enabled || gpu_util_pct > 0 {
            self.idle_secs = 0;
            if self.mode != IdlePstateMode::Active {
                self.mode = IdlePstateMode::Active;
                return Some(IdlePstateMode::Active);
            }
            return None;
        }
        let threshold = if delay_secs == 0 { 1 } else { delay_secs };
        self.idle_secs = self.idle_secs.saturating_add(1);
        if self.mode == IdlePstateMode::Active && self.idle_secs >= threshold {
            self.mode = IdlePstateMode::LowPower;
            return Some(IdlePstateMode::LowPower);
        }
        None
    }
}

impl Default for IdlePstateGovernor {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes the 12-byte `RM_PMU_BOARDOBJGRP_E32` super-header (`_nv017941rm` / `_nv017939rm`).
pub fn write_boardobjgrp_e32_header(buf: &mut [u8], class_id: u8, obj_slots: u8, obj_mask: u32) {
    if buf.len() < 12 {
        return;
    }
    buf[0] = 0x01; // RM_PMU_BOARDOBJGRP_TYPE_E32
    buf[1] = 32; // E32 slot capacity (32)
    buf[2] = class_id;
    buf[3] = 0x00;
    let slots16 = u16::from(obj_slots).to_le_bytes();
    buf[4] = slots16[0];
    buf[5] = slots16[1];
    buf[6] = 0x00; // flags (0 = full CMD_SET)
    buf[7] = 0x00;
    let mask = obj_mask.to_le_bytes();
    buf[8] = mask[0];
    buf[9] = mask[1];
    buf[10] = mask[2];
    buf[11] = mask[3];
}

/// Builds a `RM_PMU_UNIT_PMGR` `BOARDOBJ_GRP_CMD` RPC (`_nv012207rm`, `0x14` bytes).
pub fn build_boardobjgrp_set_rpc(class_id: u8) -> [u8; RPC_SIZE_BOARDOBJGRP_CMD] {
    let mut rpc = [0u8; RPC_SIZE_BOARDOBJGRP_CMD];
    rpc[0] = 0x00;
    rpc[1] = UNIT_PMGR;
    rpc[2] = FUNC_BOARDOBJ_GRP_CMD;
    rpc[0x10] = class_id;
    rpc[0x11] = 0x00; // bCopyOut = false (CMD_SET)
    rpc
}

/// Builds a `RM_PMU_RPC_ID_PMGR_LOAD` RPC (`_nv051627rm` `0x6abe2a0`, `0x14` bytes).
pub fn build_pmgr_load_rpc(patch_mask: u32) -> [u8; RPC_SIZE_PMGR_LOAD] {
    let mut rpc = [0u8; RPC_SIZE_PMGR_LOAD];
    rpc[0] = 0x00;
    rpc[1] = UNIT_PMGR;
    rpc[2] = FUNC_PMGR_LOAD;
    let b = patch_mask.to_le_bytes();
    rpc[0x10..0x14].copy_from_slice(&b);
    rpc
}

/// Initializes a `PWR_MONITOR_GET_STATUS` RPC buffer (`_nv051622rm` `0x6abe7e0`, `0x294` bytes).
///
/// Caller supplies a heap/struct-backed buffer to keep kernel stack usage well below 1,024 bytes.
pub fn init_pwr_monitor_status_rpc(
    rpc: &mut [u8; RPC_SIZE_PWR_MONITOR_GET_STATUS],
    chan_mask: u32,
) {
    let zero = core::hint::black_box(0u8);
    for b in rpc.iter_mut() {
        *b = core::hint::black_box(zero);
    }
    rpc[0] = 0x00;
    rpc[1] = UNIT_PMGR;
    rpc[2] = FUNC_PWR_MONITOR_GET_STATUS;
    let m = chan_mask.to_le_bytes();
    for j in 0..4 {
        rpc[0x10 + j] = core::hint::black_box(m[j]);
    }
}

/// Decodes channel `channel_idx` (0..32) from a completed `PWR_MONITOR_GET_STATUS` reply buffer.
pub fn parse_pwr_channel_status(
    rpc: &[u8; RPC_SIZE_PWR_MONITOR_GET_STATUS],
    channel_idx: usize,
) -> Option<PwrChannelReading> {
    if channel_idx >= PWR_MONITOR_MAX_CHANNELS {
        return None;
    }
    let off = 0x14 + channel_idx * PWR_CHANNEL_STATUS_BYTES;
    if off + 12 > rpc.len() {
        return None;
    }
    let pwr_avg_mw = u32::from_le_bytes([rpc[off], rpc[off + 1], rpc[off + 2], rpc[off + 3]]);
    let volt_avg_uv = u32::from_le_bytes([rpc[off + 4], rpc[off + 5], rpc[off + 6], rpc[off + 7]]);
    let curr_avg_ma =
        u32::from_le_bytes([rpc[off + 8], rpc[off + 9], rpc[off + 10], rpc[off + 11]]);
    Some(PwrChannelReading {
        pwr_avg_mw,
        volt_avg_uv,
        curr_avg_ma,
    })
}

/// Configures GV100 hardware PMU idle counters 0 (total), 1 (GR/compute), and 2 (FB/memory).
///
/// Matches `_nv050374rm` (`0x6a5c190`) and `_nv050960rm` (`0x6a5c670`) exactly.
pub fn init_hw_idle_counters<R: RegisterIo>(regs: &mut R) {
    // Counter 0: total reference cycles (always counting).
    let _ = regs.write32(PMU_IDLE_MASK_BASE, 0);
    let _ = regs.write32(PMU_IDLE_CTRL_BASE, PMU_IDLE_CTRL_ALWAYS);
    let _ = regs.write32(PMU_IDLE_COUNT_BASE, PMU_IDLE_COUNT_RESET);

    // Counter 1: GR / Compute busy cycles.
    let _ = regs.write32(PMU_IDLE_MASK_BASE + PMU_IDLE_STRIDE, IDLE_MASK_GR);
    let _ = regs.write32(PMU_IDLE_CTRL_BASE + PMU_IDLE_STRIDE, PMU_IDLE_CTRL_BUSY);
    let _ = regs.write32(PMU_IDLE_COUNT_BASE + PMU_IDLE_STRIDE, PMU_IDLE_COUNT_RESET);

    // Counter 2: FB / LTC memory busy cycles.
    let _ = regs.write32(PMU_IDLE_MASK_BASE + 2 * PMU_IDLE_STRIDE, IDLE_MASK_FB);
    let _ = regs.write32(PMU_IDLE_CTRL_BASE + 2 * PMU_IDLE_STRIDE, PMU_IDLE_CTRL_BUSY);
    let _ = regs.write32(
        PMU_IDLE_COUNT_BASE + 2 * PMU_IDLE_STRIDE,
        PMU_IDLE_COUNT_RESET,
    );
}

#[inline]
const fn is_bad_read(val: u32) -> bool {
    val == u32::MAX || (val & 0xfff0_0000) == 0xbad0_0000
}

/// Samples GV100 hardware PMU idle counters and resets them for the next interval.
///
/// Returns `Some((gpu_util_pct, mem_util_pct))` in `0..=100` when the total reference counter
/// has advanced (`>= 100` cycles), or `None` if counters are uninitialized/inaccessible.
pub fn sample_hw_idle_utilization<R: RegisterIo>(regs: &mut R) -> Option<(u32, u32)> {
    let raw_total = regs.read32(PMU_IDLE_COUNT_BASE).ok()?;
    let raw_gr = regs.read32(PMU_IDLE_COUNT_BASE + PMU_IDLE_STRIDE).ok()?;
    let raw_fb = regs
        .read32(PMU_IDLE_COUNT_BASE + 2 * PMU_IDLE_STRIDE)
        .ok()?;
    if is_bad_read(raw_total) || is_bad_read(raw_gr) || is_bad_read(raw_fb) {
        return None;
    }

    // Reset all three counters for the next 1 Hz window (`_nv050960rm`).
    let _ = regs.write32(PMU_IDLE_COUNT_BASE, PMU_IDLE_COUNT_RESET);
    let _ = regs.write32(PMU_IDLE_COUNT_BASE + PMU_IDLE_STRIDE, PMU_IDLE_COUNT_RESET);
    let _ = regs.write32(
        PMU_IDLE_COUNT_BASE + 2 * PMU_IDLE_STRIDE,
        PMU_IDLE_COUNT_RESET,
    );

    let total = raw_total & PMU_IDLE_COUNT_MASK;
    let denom = total / 100;
    if denom == 0 {
        return None;
    }
    let gr_pct = ((raw_gr & PMU_IDLE_COUNT_MASK) / denom).min(100);
    let fb_pct = ((raw_fb & PMU_IDLE_COUNT_MASK) / denom).min(100);
    Some((gr_pct, fb_pct))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use nv_rs_abi::NvStatus;
    use std::collections::BTreeMap;

    struct MockRegs {
        map: BTreeMap<u32, u32>,
    }

    impl RegisterIo for MockRegs {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            Ok(*self.map.get(&offset).unwrap_or(&0))
        }
        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            self.map.insert(offset, value);
            Ok(())
        }
    }

    #[test]
    fn parses_live_v100_sxm2_pwr_devices_fixture() {
        // Exact bytes from 0000:1a:00.0 PROM 0x33e04 (BIT P[10], ver=0x20, hsz=8, esz=21, ecnt=7).
        let mut tbl = [0u8; 8 + 7 * 21];
        tbl[..8].copy_from_slice(&[0x20, 0x08, 0x15, 0x07, 0, 0, 0, 0]);
        // Entry 0: type=0x01, i2c=0x00, param0=0x00000001
        tbl[8..14].copy_from_slice(&[0x01, 0x00, 0x01, 0x00, 0x00, 0x00]);
        // Entry 6: type=0x02 (BA), i2c=0x09, param0=0x0f000001
        let e6 = 8 + 6 * 21;
        tbl[e6..e6 + 6].copy_from_slice(&[0x02, 0x09, 0x01, 0x00, 0x00, 0x0f]);

        let mut out = [VbiosPwrDevice {
            index: 0,
            dev_type: 0,
            i2c_dev_idx: 0,
            param0: 0,
        }; 8];
        let n = parse_vbios_pwr_devices(&tbl, &mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0].index, 0);
        assert_eq!(out[0].dev_type, 0x01);
        assert_eq!(out[1].index, 6);
        assert_eq!(out[1].dev_type, 0x02);
    }

    #[test]
    fn parses_pwr_monitor_get_status_rpc_reply() {
        let mut rpc = [0u8; RPC_SIZE_PWR_MONITOR_GET_STATUS];
        init_pwr_monitor_status_rpc(&mut rpc, 0x81);
        assert_eq!(rpc[1], UNIT_PMGR);
        assert_eq!(rpc[2], FUNC_PWR_MONITOR_GET_STATUS);
        assert_eq!(
            u32::from_le_bytes(rpc[0x10..0x14].try_into().unwrap()),
            0x81
        );

        // Populate channel 7 (TOTAL_BOARD): 245,500 mW, 12,000,000 uV, 20,458 mA.
        let ch7 = 0x14 + 7 * PWR_CHANNEL_STATUS_BYTES;
        rpc[ch7..ch7 + 4].copy_from_slice(&245_500u32.to_le_bytes());
        rpc[ch7 + 4..ch7 + 8].copy_from_slice(&12_000_000u32.to_le_bytes());
        rpc[ch7 + 8..ch7 + 12].copy_from_slice(&20_458u32.to_le_bytes());

        let r = parse_pwr_channel_status(&rpc, 7).unwrap();
        assert_eq!(r.pwr_avg_mw, 245_500);
        assert_eq!(r.volt_avg_uv, 12_000_000);
        assert_eq!(r.curr_avg_ma, 20_458);
    }

    #[test]
    fn hw_idle_counters_compute_exact_gpu_and_mem_pct() {
        let mut regs = MockRegs {
            map: BTreeMap::new(),
        };
        init_hw_idle_counters(&mut regs);
        assert_eq!(regs.map[&PMU_IDLE_CTRL_BASE], PMU_IDLE_CTRL_ALWAYS);
        assert_eq!(
            regs.map[&(PMU_IDLE_MASK_BASE + PMU_IDLE_STRIDE)],
            IDLE_MASK_GR
        );
        assert_eq!(
            regs.map[&(PMU_IDLE_MASK_BASE + 2 * PMU_IDLE_STRIDE)],
            IDLE_MASK_FB
        );

        // Simulate 1,000,000 total cycles, 870,000 GR busy, 620,000 FB busy.
        regs.map.insert(PMU_IDLE_COUNT_BASE, 1_000_000);
        regs.map
            .insert(PMU_IDLE_COUNT_BASE + PMU_IDLE_STRIDE, 870_000);
        regs.map
            .insert(PMU_IDLE_COUNT_BASE + 2 * PMU_IDLE_STRIDE, 620_000);

        let (gpu, mem) = sample_hw_idle_utilization(&mut regs).unwrap();
        assert_eq!(gpu, 87);
        assert_eq!(mem, 62);
        // Verify all three counters were reset with bit 31.
        assert_eq!(regs.map[&PMU_IDLE_COUNT_BASE], PMU_IDLE_COUNT_RESET);
        assert_eq!(
            regs.map[&(PMU_IDLE_COUNT_BASE + PMU_IDLE_STRIDE)],
            PMU_IDLE_COUNT_RESET
        );
        assert_eq!(
            regs.map[&(PMU_IDLE_COUNT_BASE + 2 * PMU_IDLE_STRIDE)],
            PMU_IDLE_COUNT_RESET
        );
    }

    #[test]
    fn idle_pstate_governor_steps_down_after_delay_and_wakes_immediately() {
        let mut gov = IdlePstateGovernor::new();
        assert_eq!(gov.mode(), IdlePstateMode::Active);
        assert_eq!(gov.tick(false, 2, 0), None);
        assert_eq!(gov.tick(true, 3, 0), None);
        assert_eq!(gov.tick(true, 3, 0), None);
        assert_eq!(gov.tick(true, 3, 0), Some(IdlePstateMode::LowPower));
        assert_eq!(gov.mode(), IdlePstateMode::LowPower);
        // Any activity wakes immediately back to Active.
        assert_eq!(gov.tick(true, 3, 1), Some(IdlePstateMode::Active));
        assert_eq!(gov.mode(), IdlePstateMode::Active);
    }
}
