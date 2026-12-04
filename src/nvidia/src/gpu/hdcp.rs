//! HDCP 1.x / 2.2 Content Protection Offload (`SEC2` / `DPU`).
//!
//! Implements `RMSkipHdcp22Init`, `RmSec2HdcpOffload`, `RmDpuHdcpOffload`,
//! `RMHdcpSetKeys`, and HDCP 1.4/2.2 per-head authentication state tracking.

use nv_rs_abi::NvStatus;

/// HDCP protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpVersion {
    None,
    Hdcp1x,
    Hdcp22,
}

/// Offload Falcon target (`RmSec2HdcpOffload` / `RmDpuHdcpOffload`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpOffloadTarget {
    Sec2,
    Dpu,
}

/// Per-head HDCP authentication session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdcpHeadSession {
    pub version: HdcpVersion,
    pub authenticated: bool,
    pub encryption_enabled: bool,
    pub bksv: [u8; 5],
}

/// Per-GPU HDCP 1.x/2.2 controller (4 display heads).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdcpController {
    pub skip_hdcp22_init: bool,
    pub offload_target: HdcpOffloadTarget,
    pub keys_decrypted: bool,
    pub heads: [HdcpHeadSession; 4],
}

impl Default for HdcpController {
    fn default() -> Self {
        Self::new()
    }
}

impl HdcpController {
    pub const fn new() -> Self {
        Self {
            skip_hdcp22_init: false,
            offload_target: HdcpOffloadTarget::Sec2,
            keys_decrypted: false,
            heads: [HdcpHeadSession {
                version: HdcpVersion::None,
                authenticated: false,
                encryption_enabled: false,
                bksv: [0; 5],
            }; 4],
        }
    }

    /// Marks HDCP keyglob decrypted by `SEC2`/`DPU` (`secHdcp2xKeyDecrypt_v01_00`).
    pub fn load_decrypted_keys(&mut self, key_valid: bool) -> NvStatus {
        if !key_valid {
            return NvStatus(0x25); // NV_ERR_INVALID_DATA
        }
        self.keys_decrypted = true;
        NvStatus::OK
    }

    /// Authenticates `head` (`0..4`) with `version` and sink `bksv` (must have 20 set bits for HDCP 1.x).
    pub fn authenticate_head(&mut self, head: u8, version: HdcpVersion, bksv: [u8; 5]) -> NvStatus {
        let idx = head as usize;
        if idx >= self.heads.len() {
            return NvStatus(0x40);
        }
        if version == HdcpVersion::None {
            return NvStatus(0x1f); // NV_ERR_INVALID_ARGUMENT
        }
        if !self.keys_decrypted {
            return NvStatus(0x40);
        }
        if version == HdcpVersion::Hdcp22 && self.skip_hdcp22_init {
            return NvStatus(0x56);
        }
        if version == HdcpVersion::Hdcp1x {
            let ones: u32 = bksv.iter().map(|b| b.count_ones()).sum();
            if ones != 20 {
                return NvStatus(0x25); // Invalid HDCP 1.x KSV
            }
        }
        self.heads[idx] = HdcpHeadSession {
            version,
            authenticated: true,
            encryption_enabled: true,
            bksv,
        };
        NvStatus::OK
    }

    /// Disables HDCP encryption on `head`.
    pub fn disable_head(&mut self, head: u8) {
        if (head as usize) < self.heads.len() {
            self.heads[head as usize] = HdcpHeadSession {
                version: HdcpVersion::None,
                authenticated: false,
                encryption_enabled: false,
                bksv: [0; 5],
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdcp_validates_keys_ksv_and_version_policy() {
        let mut hdcp = HdcpController::new();
        assert_eq!(
            hdcp.authenticate_head(0, HdcpVersion::Hdcp22, [0; 5]),
            NvStatus(0x40)
        );
        assert_eq!(
            hdcp.authenticate_head(0, HdcpVersion::None, [0; 5]),
            NvStatus(0x1f)
        );
        assert_eq!(
            hdcp.authenticate_head(4, HdcpVersion::None, [0; 5]),
            NvStatus(0x40)
        );
        assert_eq!(hdcp.load_decrypted_keys(true), NvStatus::OK);

        // Valid HDCP 1.x KSV has exactly 20 set bits: [0x0f, 0x0f, 0x0f, 0x0f, 0x0f]
        assert_eq!(
            hdcp.authenticate_head(0, HdcpVersion::Hdcp1x, [0x0f; 5]),
            NvStatus::OK
        );
        assert!(hdcp.heads[0].encryption_enabled);
        assert_eq!(
            hdcp.authenticate_head(1, HdcpVersion::Hdcp1x, [0xff; 5]),
            NvStatus(0x25)
        );
        assert_eq!(
            hdcp.authenticate_head(1, HdcpVersion::None, [0; 5]),
            NvStatus(0x1f)
        );
        assert!(!hdcp.heads[1].authenticated);
    }
}
