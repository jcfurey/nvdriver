//! Pure `#![no_std]` Tegra194 `GV11B` (Volta, `PMC_BOOT_0` arch/impl `0x15b`)
//! GPCCLK DVFS policy and hwmon snapshot builder.
//!
//! The OPP table is the Xavier BPMP GPCCLK operating-point list; the power
//! ceilings follow the Xavier 10 W / 15 W / 30 W nvpmodel envelopes. No
//! registers are touched here: callers program clocks through BPMP.

use super::hwmon_telemetry::{
    HwmonSample, VALID_POWER_CAP, VALID_TEMP, VALID_TEMP_CRIT, VALID_TEMP_MAX,
};

/// Xavier BPMP GPCCLK operating points in kHz, strictly ascending.
pub const GV11B_GPCCLK_OPP_KHZ: [u32; 15] = [
    114_750, 216_750, 318_750, 420_750, 522_750, 624_750, 675_750, 726_750, 828_750, 905_250,
    1_032_750, 1_109_250, 1_198_500, 1_300_500, 1_377_000,
];

/// Lowest Xavier module power envelope in mW.
pub const GV11B_POWER_MIN_MW: u32 = 10_000;
/// Highest Xavier module power envelope in mW.
pub const GV11B_POWER_MAX_MW: u32 = 30_000;
/// Xavier GPU thermal throttle threshold in millidegrees Celsius.
pub const GV11B_TEMP_MAX_MC: i32 = 95_000;
/// Xavier GPU thermal shutdown threshold in millidegrees Celsius.
pub const GV11B_TEMP_CRIT_MC: i32 = 105_000;

/// `(power envelope upper bound mW, GPCCLK ceiling kHz)`, ascending.
const POWER_CEILINGS: [(u32, u32); 3] = [(10_000, 522_750), (15_000, 675_750), (30_000, 905_250)];

/// Returns the GPCCLK ceiling in kHz for a module power budget in mW.
pub fn max_gpcclk_for_power_mw(power_mw: u32) -> u32 {
    POWER_CEILINGS
        .iter()
        .find(|&&(mw, _)| power_mw <= mw)
        .map_or(
            GV11B_GPCCLK_OPP_KHZ[GV11B_GPCCLK_OPP_KHZ.len() - 1],
            |&(_, khz)| khz,
        )
}

/// Snaps a request to the highest OPP not above `requested_khz.min(ceiling_khz)`;
/// a target below the lowest OPP yields the lowest OPP.
pub fn snap_gpcclk_khz(requested_khz: u32, ceiling_khz: u32) -> u32 {
    let target = requested_khz.min(ceiling_khz);
    GV11B_GPCCLK_OPP_KHZ
        .iter()
        .rev()
        .copied()
        .find(|&khz| khz <= target)
        .unwrap_or(GV11B_GPCCLK_OPP_KHZ[0])
}

/// Builds a hwmon snapshot: measured fields only when present, plus the fixed
/// Xavier thresholds and the power cap clamped into the module envelope.
pub fn build_gv11b_hwmon_sample(
    gpc_khz: Option<u32>,
    emc_khz: Option<u32>,
    temp_mc: Option<i32>,
    power_cap_mw: u32,
) -> HwmonSample {
    let mut s = HwmonSample::from_optional_readings(None, None, gpc_khz, emc_khz, None, None);
    if let Some(mc) = temp_mc {
        s.temp_mc = mc;
        s.valid_mask |= VALID_TEMP;
    }
    let cap_mw = power_cap_mw.clamp(GV11B_POWER_MIN_MW, GV11B_POWER_MAX_MW);
    s.power_cap_uw = u64::from(cap_mw) * 1000;
    s.temp_max_mc = GV11B_TEMP_MAX_MC;
    s.temp_crit_mc = GV11B_TEMP_CRIT_MC;
    s.valid_mask |= VALID_TEMP_MAX | VALID_TEMP_CRIT | VALID_POWER_CAP;
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::hwmon_telemetry::{VALID_GPC_CLK, VALID_MEM_CLK, VALID_POWER};

    const FIXED: u32 = VALID_TEMP_MAX | VALID_TEMP_CRIT | VALID_POWER_CAP;

    #[test]
    fn gv11b_opp_table_strictly_ascending() {
        assert!(GV11B_GPCCLK_OPP_KHZ.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(GV11B_GPCCLK_OPP_KHZ[0], 114_750);
        assert_eq!(GV11B_GPCCLK_OPP_KHZ[14], 1_377_000);
    }

    #[test]
    fn gv11b_power_ceilings_are_opps() {
        for &(_, khz) in &POWER_CEILINGS {
            assert!(GV11B_GPCCLK_OPP_KHZ.contains(&khz));
        }
    }

    #[test]
    fn gv11b_power_ceiling_boundaries() {
        assert_eq!(max_gpcclk_for_power_mw(0), 522_750);
        assert_eq!(max_gpcclk_for_power_mw(10_000), 522_750);
        assert_eq!(max_gpcclk_for_power_mw(10_001), 675_750);
        assert_eq!(max_gpcclk_for_power_mw(15_000), 675_750);
        assert_eq!(max_gpcclk_for_power_mw(15_001), 905_250);
        assert_eq!(max_gpcclk_for_power_mw(30_000), 905_250);
        assert_eq!(max_gpcclk_for_power_mw(30_001), 1_377_000);
        assert_eq!(max_gpcclk_for_power_mw(u32::MAX), 1_377_000);
    }

    #[test]
    fn gv11b_snap_exact_and_between() {
        for &khz in &GV11B_GPCCLK_OPP_KHZ {
            assert_eq!(snap_gpcclk_khz(khz, u32::MAX), khz);
        }
        assert_eq!(snap_gpcclk_khz(700_000, u32::MAX), 675_750);
        assert_eq!(snap_gpcclk_khz(726_749, u32::MAX), 675_750);
        assert_eq!(snap_gpcclk_khz(u32::MAX, u32::MAX), 1_377_000);
    }

    #[test]
    fn gv11b_snap_respects_ceiling() {
        assert_eq!(snap_gpcclk_khz(1_377_000, 522_750), 522_750);
        assert_eq!(snap_gpcclk_khz(1_377_000, 600_000), 522_750);
        assert_eq!(
            snap_gpcclk_khz(u32::MAX, max_gpcclk_for_power_mw(15_000)),
            675_750
        );
        assert!(snap_gpcclk_khz(900_000, 800_000) <= 800_000);
    }

    #[test]
    fn gv11b_snap_clamps_below_min() {
        assert_eq!(snap_gpcclk_khz(0, u32::MAX), 114_750);
        assert_eq!(snap_gpcclk_khz(114_749, u32::MAX), 114_750);
        assert_eq!(snap_gpcclk_khz(1_000_000, 0), 114_750);
    }

    #[test]
    fn gv11b_sample_all_absent_has_only_fixed_fields() {
        let s = build_gv11b_hwmon_sample(None, None, None, 15_000);
        assert_eq!(s.valid_mask, FIXED);
        assert_eq!(s.temp_mc, 0);
        assert_eq!(s.gpc_mhz, 0);
        assert_eq!(s.mem_mhz, 0);
        assert_eq!(s.temp_max_mc, 95_000);
        assert_eq!(s.temp_crit_mc, 105_000);
        assert_eq!(s.power_cap_uw, 15_000_000);
        assert_eq!(s.valid_mask & VALID_POWER, 0);
    }

    #[test]
    fn gv11b_sample_all_present() {
        let s = build_gv11b_hwmon_sample(Some(1_377_000), Some(2_133_000), Some(48_500), 30_000);
        assert_eq!(
            s.valid_mask,
            FIXED | VALID_TEMP | VALID_GPC_CLK | VALID_MEM_CLK
        );
        assert_eq!(s.gpc_mhz, 1377);
        assert_eq!(s.mem_mhz, 2133);
        assert_eq!(s.temp_mc, 48_500);
        assert_eq!(s.power_cap_uw, 30_000_000);
    }

    #[test]
    fn gv11b_sample_partial_fields() {
        let s = build_gv11b_hwmon_sample(None, Some(1_600_000), None, 10_000);
        assert_eq!(s.valid_mask, FIXED | VALID_MEM_CLK);
        let s = build_gv11b_hwmon_sample(Some(522_750), None, Some(-5_000), 10_000);
        assert_eq!(s.valid_mask, FIXED | VALID_GPC_CLK | VALID_TEMP);
        assert_eq!(s.temp_mc, -5_000);
    }

    #[test]
    fn gv11b_sample_power_cap_clamped() {
        assert_eq!(
            build_gv11b_hwmon_sample(None, None, None, 0).power_cap_uw,
            10_000_000
        );
        assert_eq!(
            build_gv11b_hwmon_sample(None, None, None, 9_999).power_cap_uw,
            10_000_000
        );
        assert_eq!(
            build_gv11b_hwmon_sample(None, None, None, 30_001).power_cap_uw,
            30_000_000
        );
        assert_eq!(
            build_gv11b_hwmon_sample(None, None, None, u32::MAX).power_cap_uw,
            30_000_000
        );
    }
}
