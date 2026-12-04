//! NVLink-C2C Coherent Chip-to-Chip Interconnect (Grace-Hopper GH200 / Grace-Blackwell GB200).
//!
//! Implements `RmOverrideC2CLinks`, `RMFailOnC2CAbsence`, CRC/replay threshold fault
//! detection (`C2C ERROR:CRC_FAILURE_THRESHOLD_REACHED` / `REPLAY_COUNT_THRESHOLD_REACHED`),
//! and C2C CL3/CL4 low-power idle states (`RmLpwrC2cCl3IdleThresholdUs`).

use nv_rs_abi::NvStatus;

/// NVLink-C2C low-power link state (`RmLpwrC2CState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C2cPowerState {
    ActiveCl0,
    LowPowerCl3,
    DeepIdleCl4,
    Faulted,
}

/// Fault reason raised when C2C CRC or replay thresholds are exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C2cErrorKind {
    None,
    CrcFailureThresholdReached,
    ReplayCountThresholdReached,
    MiscLinkError,
    HbiLinkError,
}

/// Per-link NVLink-C2C coherent interconnect status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct C2cLinkStatus {
    pub link_idx: u8,
    pub power_state: C2cPowerState,
    pub crc_errors: u32,
    pub replay_count: u32,
    pub last_error: C2cErrorKind,
}

/// Per-GPU NVLink-C2C controller (up to 10 C2C links on GH200/GB200).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvlinkC2cController {
    pub active_link_mask: u16,
    pub fail_on_absence: bool,
    pub crc_threshold: u32,
    pub replay_threshold: u32,
    pub cl3_idle_threshold_us: u32,
    pub cl4_idle_threshold_us: u32,
    pub links: [C2cLinkStatus; 10],
}

impl Default for NvlinkC2cController {
    fn default() -> Self {
        Self::new(0)
    }
}

impl NvlinkC2cController {
    pub const fn new(active_link_mask: u16) -> Self {
        let mut links = [C2cLinkStatus {
            link_idx: 0,
            power_state: C2cPowerState::ActiveCl0,
            crc_errors: 0,
            replay_count: 0,
            last_error: C2cErrorKind::None,
        }; 10];
        let mut i = 0usize;
        while i < 10 {
            links[i].link_idx = i as u8;
            i += 1;
        }
        Self {
            active_link_mask,
            fail_on_absence: false,
            crc_threshold: 16,
            replay_threshold: 64,
            cl3_idle_threshold_us: 100,
            cl4_idle_threshold_us: 1000,
            links,
        }
    }

    /// Validates presence when `RMFailOnC2CAbsence` is configured.
    pub fn validate_presence(&self) -> NvStatus {
        if self.fail_on_absence && self.active_link_mask == 0 {
            return NvStatus(0x56); // NV_ERR_NOT_SUPPORTED
        }
        NvStatus::OK
    }

    /// Records observed C2C CRC/replay counters and checks fault thresholds.
    pub fn update_link_errors(
        &mut self,
        link_idx: u8,
        crc_errors: u32,
        replay_count: u32,
    ) -> Result<C2cErrorKind, NvStatus> {
        let idx = link_idx as usize;
        if idx >= self.links.len() {
            return Err(NvStatus(0x1f));
        }
        let link = &mut self.links[idx];
        link.crc_errors = crc_errors;
        link.replay_count = replay_count;
        if link.power_state == C2cPowerState::Faulted {
            // Preserve the latched fault reason until explicit fault recovery.
            return Ok(link.last_error);
        }
        let err = if self.crc_threshold > 0 && crc_errors >= self.crc_threshold {
            link.power_state = C2cPowerState::Faulted;
            link.last_error = C2cErrorKind::CrcFailureThresholdReached;
            C2cErrorKind::CrcFailureThresholdReached
        } else if self.replay_threshold > 0 && replay_count >= self.replay_threshold {
            link.power_state = C2cPowerState::Faulted;
            link.last_error = C2cErrorKind::ReplayCountThresholdReached;
            C2cErrorKind::ReplayCountThresholdReached
        } else {
            link.last_error = C2cErrorKind::None;
            C2cErrorKind::None
        };
        Ok(err)
    }

    /// Clears a latched C2C link fault after hardware recovery, returning the link to `ActiveCl0`.
    pub fn clear_link_fault(&mut self, link_idx: u8) -> NvStatus {
        let idx = link_idx as usize;
        if idx >= self.links.len() {
            return NvStatus(0x1f);
        }
        let link = &mut self.links[idx];
        link.power_state = C2cPowerState::ActiveCl0;
        link.last_error = C2cErrorKind::None;
        link.crc_errors = 0;
        link.replay_count = 0;
        NvStatus::OK
    }

    /// Evaluates CL3/CL4 low-power entry for an idle C2C link.
    pub fn evaluate_idle_power(
        &mut self,
        link_idx: u8,
        idle_us: u32,
    ) -> Result<C2cPowerState, NvStatus> {
        let idx = link_idx as usize;
        if idx >= self.links.len() {
            return Err(NvStatus(0x1f));
        }
        let link = &mut self.links[idx];
        if link.power_state == C2cPowerState::Faulted {
            return Ok(C2cPowerState::Faulted);
        }
        link.power_state = if idle_us >= self.cl4_idle_threshold_us {
            C2cPowerState::DeepIdleCl4
        } else if idle_us >= self.cl3_idle_threshold_us {
            C2cPowerState::LowPowerCl3
        } else {
            C2cPowerState::ActiveCl0
        };
        Ok(link.power_state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c2c_monitors_crc_replay_thresholds_and_cl3_cl4_idle() {
        let mut c2c = NvlinkC2cController::new(0x03ff);
        assert_eq!(c2c.validate_presence(), NvStatus::OK);
        assert_eq!(
            c2c.evaluate_idle_power(0, 200).unwrap(),
            C2cPowerState::LowPowerCl3
        );
        assert_eq!(
            c2c.evaluate_idle_power(0, 2000).unwrap(),
            C2cPowerState::DeepIdleCl4
        );
        assert_eq!(
            c2c.update_link_errors(0, 16, 0).unwrap(),
            C2cErrorKind::CrcFailureThresholdReached
        );
        assert_eq!(c2c.links[0].power_state, C2cPowerState::Faulted);

        // Latched fault reason persists until explicit clear_link_fault, even if another
        // threshold is crossed while faulted.
        assert_eq!(
            c2c.update_link_errors(0, 0, 0).unwrap(),
            C2cErrorKind::CrcFailureThresholdReached
        );
        assert_eq!(
            c2c.update_link_errors(0, 0, 64).unwrap(),
            C2cErrorKind::CrcFailureThresholdReached
        );
        assert_eq!(c2c.clear_link_fault(0), NvStatus::OK);
        assert_eq!(c2c.links[0].power_state, C2cPowerState::ActiveCl0);
        assert_eq!(c2c.links[0].last_error, C2cErrorKind::None);

        // Zero threshold disables faulting on zero errors.
        c2c.crc_threshold = 0;
        c2c.replay_threshold = 0;
        assert_eq!(c2c.update_link_errors(0, 0, 0).unwrap(), C2cErrorKind::None);
    }
}
