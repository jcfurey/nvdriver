//! Physical Display / KMS / DRM (`NVDisplay` + `0x402c` I2C/EDID + vblank IRQ).
//!
//! Provides hardware EDID 1.4 parsing over `NV40_I2C` (`0x402c`) DDC address `0x50`,
//! `NVDisplay` head vblank interrupt arming/acknowledgment, and core/window channel
//! flip commit helpers for physical monitor output on Turing–Blackwell–Volta.

use crate::gpu::registers::RegisterIo;
use nv_rs_abi::NvStatus;

/// Standard DDC2B I2C 7-bit address for monitor EDID EEPROM.
pub const DDC_EDID_I2C_ADDR: u8 = 0x50;
/// Standard EDID 1.4 base block length.
pub const EDID_BLOCK_BYTES: usize = 128;

/// `NVDisplay` head timing event status & enable registers (`head = 0..4`).
pub const NV_PDISP_FE_EVT_STAT_HEAD_TIMING_BASE: u32 = 0x0061_1800;
pub const NV_PDISP_FE_EVT_EN_HEAD_TIMING_BASE: u32 = 0x0061_1a00;
pub const HEAD_TIMING_LAST_DATA_BIT: u32 = 1 << 0; // vblank / end-of-active-scanout
pub const HEAD_TIMING_RG_LINE_A_BIT: u32 = 1 << 1;

/// `NVDisplay` Core channel pushbuffer PUT/GET registers (`_nv040100rm`: `0x0068_0000`).
pub const NV_PDISP_CORE_PUT: u32 = 0x0068_0000;
pub const NV_PDISP_CORE_GET: u32 = 0x0068_0004;
/// Legacy EVO (Maxwell/Pascal) Core channel pushbuffer PUT/GET (`_nv040098rm`: `0x0064_0000`).
pub const NV_PDISP_EVO_CORE_PUT: u32 = 0x0064_0000;
pub const NV_PDISP_EVO_CORE_GET: u32 = 0x0064_0004;

/// Decoded preferred display mode from a verified 128-byte EDID 1.4 block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdidMode {
    pub manufacturer_id: u16,
    pub product_code: u16,
    pub pixel_clock_khz: u32,
    pub hactive: u16,
    pub hblank: u16,
    pub vactive: u16,
    pub vblank: u16,
    pub refresh_hz: u16,
}

/// Verifies EDID 1.4 header (`00 ff ff ff ff ff ff 00`) and 8-bit checksum, then
/// decodes the first Detailed Timing Descriptor (DTD) at bytes `54..72`.
pub fn parse_edid_preferred_mode(edid: &[u8; EDID_BLOCK_BYTES]) -> Result<EdidMode, NvStatus> {
    const HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    if edid[0..8] != HEADER {
        return Err(NvStatus(0x25)); // NV_ERR_INVALID_DATA
    }
    let mut sum = 0u8;
    let mut i = 0usize;
    while i < EDID_BLOCK_BYTES {
        sum = sum.wrapping_add(edid[i]);
        i += 1;
    }
    if sum != 0 {
        return Err(NvStatus(0x25));
    }

    let manufacturer_id = u16::from_be_bytes([edid[8], edid[9]]);
    let product_code = u16::from_le_bytes([edid[10], edid[11]]);

    // Detailed Timing Descriptor #1 at offset 54.
    let pclk_10khz = u16::from_le_bytes([edid[54], edid[55]]) as u32;
    if pclk_10khz == 0 {
        return Err(NvStatus(0x25));
    }
    let pixel_clock_khz = pclk_10khz * 10;
    let hactive = (edid[56] as u16) | (((edid[58] as u16) & 0xf0) << 4);
    let hblank = (edid[57] as u16) | (((edid[58] as u16) & 0x0f) << 8);
    let vactive = (edid[59] as u16) | (((edid[61] as u16) & 0xf0) << 4);
    let vblank = (edid[60] as u16) | (((edid[61] as u16) & 0x0f) << 8);
    if hactive == 0 || vactive == 0 {
        return Err(NvStatus(0x25)); // NV_ERR_INVALID_DATA
    }

    let htotal = u64::from(hactive) + u64::from(hblank);
    let vtotal = u64::from(vactive) + u64::from(vblank);
    let pixels_per_frame = htotal.saturating_mul(vtotal);
    if pixels_per_frame == 0 {
        return Err(NvStatus(0x25)); // NV_ERR_INVALID_DATA
    }
    let refresh_hz = (u64::from(pixel_clock_khz)
        .saturating_mul(1000)
        .saturating_add(pixels_per_frame / 2)
        / pixels_per_frame)
        .min(u64::from(u16::MAX)) as u16;

    Ok(EdidMode {
        manufacturer_id,
        product_code,
        pixel_clock_khz,
        hactive,
        hblank,
        vactive,
        vblank,
        refresh_hz,
    })
}

/// Arms or disarms hardware vblank interrupts for `NVDisplay` `head` (`0..4`).
pub fn set_head_vblank_irq(
    io: &mut impl RegisterIo,
    head: u8,
    enable: bool,
) -> Result<(), NvStatus> {
    if head >= 4 {
        return Err(NvStatus(0x1f));
    }
    let reg = NV_PDISP_FE_EVT_EN_HEAD_TIMING_BASE + (head as u32) * 4;
    let cur = io.read32(reg)?;
    if cur == u32::MAX {
        return Err(NvStatus(0x0f)); // NV_ERR_GPU_IS_LOST
    }
    let next = if enable {
        cur | HEAD_TIMING_LAST_DATA_BIT
    } else {
        cur & !HEAD_TIMING_LAST_DATA_BIT
    };
    io.write32(reg, next)
}

/// Services and clears pending `NVDisplay` vblank interrupts across all 4 heads.
/// Returns a bitmask of heads that fired vblank.
pub fn service_vblank_irqs(io: &mut impl RegisterIo) -> Result<u8, NvStatus> {
    let mut fired = 0u8;
    for head in 0u8..4 {
        let stat_reg = NV_PDISP_FE_EVT_STAT_HEAD_TIMING_BASE + (head as u32) * 4;
        let stat = io.read32(stat_reg)?;
        if stat == u32::MAX {
            return Err(NvStatus(0x0f)); // NV_ERR_GPU_IS_LOST
        }
        if (stat & HEAD_TIMING_LAST_DATA_BIT) != 0 {
            io.write32(stat_reg, HEAD_TIMING_LAST_DATA_BIT)?;
            fired |= 1u8 << head;
        }
    }
    Ok(fired)
}

/// Submits a Core display channel flip by advancing `NV_PDISP_CORE_PUT`.
pub fn commit_core_flip(io: &mut impl RegisterIo, new_put: u32) -> Result<(), NvStatus> {
    if (new_put & 3) != 0 {
        return Err(NvStatus(0x1f));
    }
    io.write32(NV_PDISP_CORE_PUT, new_put)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDispRegs {
        stat: [u32; 4],
        en: [u32; 4],
        put: u32,
    }

    impl RegisterIo for MockDispRegs {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            for h in 0..4usize {
                if offset == NV_PDISP_FE_EVT_STAT_HEAD_TIMING_BASE + (h as u32) * 4 {
                    return Ok(self.stat[h]);
                }
                if offset == NV_PDISP_FE_EVT_EN_HEAD_TIMING_BASE + (h as u32) * 4 {
                    return Ok(self.en[h]);
                }
            }
            Ok(0)
        }
        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            for h in 0..4usize {
                if offset == NV_PDISP_FE_EVT_STAT_HEAD_TIMING_BASE + (h as u32) * 4 {
                    self.stat[h] &= !value;
                    return Ok(());
                }
                if offset == NV_PDISP_FE_EVT_EN_HEAD_TIMING_BASE + (h as u32) * 4 {
                    self.en[h] = value;
                    return Ok(());
                }
            }
            if offset == NV_PDISP_CORE_PUT {
                self.put = value;
            }
            Ok(())
        }
    }

    #[test]
    fn parses_1080p60_edid_and_services_vblank_irqs() {
        // Construct a valid 1920x1080@60Hz (148.5 MHz, hblank=280, vblank=45) EDID 1.4 block.
        let mut edid = [0u8; EDID_BLOCK_BYTES];
        edid[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid[54..56].copy_from_slice(&14850u16.to_le_bytes()); // 148.50 MHz
        edid[56] = (1920 & 0xff) as u8;
        edid[57] = (280 & 0xff) as u8;
        edid[58] = (((1920 >> 8) as u8) << 4) | ((280 >> 8) as u8);
        edid[59] = (1080 & 0xff) as u8;
        edid[60] = (45 & 0xff) as u8;
        edid[61] = (((1080 >> 8) as u8) << 4) | ((45 >> 8) as u8);
        let sum: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);

        let mode = parse_edid_preferred_mode(&edid).unwrap();
        assert_eq!(mode.hactive, 1920);
        assert_eq!(mode.vactive, 1080);
        assert_eq!(mode.refresh_hz, 60);

        let mut regs = MockDispRegs {
            stat: [HEAD_TIMING_LAST_DATA_BIT, 0, HEAD_TIMING_LAST_DATA_BIT, 0],
            en: [0; 4],
            put: 0,
        };
        set_head_vblank_irq(&mut regs, 0, true).unwrap();
        assert_eq!(regs.en[0], HEAD_TIMING_LAST_DATA_BIT);
        let fired = service_vblank_irqs(&mut regs).unwrap();
        assert_eq!(fired, 0b0101);
        assert_eq!(regs.stat[0], 0);
        commit_core_flip(&mut regs, 0x40).unwrap();
        assert_eq!(regs.put, 0x40);
        assert_eq!(NV_PDISP_CORE_PUT, 0x0068_0000);
        assert_eq!(NV_PDISP_EVO_CORE_PUT, 0x0064_0000);
    }

    #[test]
    fn edid_rejects_zero_active_timing_and_vblank_detects_lost_gpu() {
        let mut edid = [0u8; EDID_BLOCK_BYTES];
        edid[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid[54..56].copy_from_slice(&14850u16.to_le_bytes()); // non-zero pclk, 0x0 active
        let sum: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_edid_preferred_mode(&edid), Err(NvStatus(0x25)));

        let mut lost = MockDispRegs {
            stat: [u32::MAX; 4],
            en: [u32::MAX; 4],
            put: 0,
        };
        assert_eq!(service_vblank_irqs(&mut lost), Err(NvStatus(0x0f)));
        assert_eq!(set_head_vblank_irq(&mut lost, 0, true), Err(NvStatus(0x0f)));
    }
}
