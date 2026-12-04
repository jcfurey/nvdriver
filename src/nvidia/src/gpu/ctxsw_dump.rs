//! FECS Context-Switch Timeout Debug Dump (`RmCtxswTimeoutDebugDump`).
//!
//! Captures `NV_PGRAPH_STATUS`, `NV_PGRAPH_ACTIVITY0..4`, `NV_PGRAPH_PRI_FECS_CTXSW_STATUS_1`,
//! and `FECS_CTXSW_MAILBOX(0..3)` when a GR context switch times out, enabling deterministic
//! field root-causing of GPU hangs.

use crate::gpu::registers::RegisterIo;
use nv_rs_abi::NvStatus;

pub const NV_PGRAPH_STATUS: u32 = 0x0040_0700;
pub const NV_PGRAPH_ACTIVITY0: u32 = 0x0040_0380;
pub const NV_PGRAPH_ACTIVITY1: u32 = 0x0040_0384;
pub const NV_PGRAPH_ACTIVITY2: u32 = 0x0040_0388;
pub const NV_PGRAPH_ACTIVITY4: u32 = 0x0040_0390;
pub const NV_PGRAPH_PRI_FECS_CTXSW_STATUS_1: u32 = 0x0040_9400;
pub const NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_0: u32 = 0x0040_9800;
pub const NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_1: u32 = 0x0040_9804;
pub const NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_2: u32 = 0x0040_9808;
pub const NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_3: u32 = 0x0040_980c;

/// Snapshot captured on a FECS context-switch timeout (`RmCtxswTimeoutDebugDump`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtxswTimeoutSnapshot {
    pub pgraph_status: u32,
    pub activity: [u32; 4],
    pub fecs_ctxsw_status_1: u32,
    pub fecs_mailbox: [u32; 4],
}

impl CtxswTimeoutSnapshot {
    /// Captures all key PGRAPH/FECS debug registers from hardware.
    pub fn capture(io: &mut impl RegisterIo) -> Result<Self, NvStatus> {
        Ok(Self {
            pgraph_status: io.read32(NV_PGRAPH_STATUS)?,
            activity: [
                io.read32(NV_PGRAPH_ACTIVITY0)?,
                io.read32(NV_PGRAPH_ACTIVITY1)?,
                io.read32(NV_PGRAPH_ACTIVITY2)?,
                io.read32(NV_PGRAPH_ACTIVITY4)?,
            ],
            fecs_ctxsw_status_1: io.read32(NV_PGRAPH_PRI_FECS_CTXSW_STATUS_1)?,
            fecs_mailbox: [
                io.read32(NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_0)?,
                io.read32(NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_1)?,
                io.read32(NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_2)?,
                io.read32(NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_3)?,
            ],
        })
    }

    /// Returns true if the GPU appears fallen off the PCIe bus (`0xffff_ffff` reads).
    pub const fn is_gpu_lost(&self) -> bool {
        self.pgraph_status == 0xffff_ffff || self.fecs_ctxsw_status_1 == 0xffff_ffff
    }

    /// Returns true if PGRAPH reports busy/stalled state (`NV_PGRAPH_STATUS != 0` and not bus-lost).
    pub const fn is_pgraph_busy(&self) -> bool {
        self.pgraph_status != 0 && !self.is_gpu_lost()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDumpRegs;

    impl RegisterIo for MockDumpRegs {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            match offset {
                NV_PGRAPH_STATUS => Ok(0x0000_0001),
                NV_PGRAPH_PRI_FECS_CTXSW_STATUS_1 => Ok(0x0000_0042),
                NV_PGRAPH_PRI_FECS_CTXSW_MAILBOX_0 => Ok(0xdead_0001),
                _ => Ok(0),
            }
        }
        fn write32(&mut self, _offset: u32, _value: u32) -> Result<(), NvStatus> {
            Ok(())
        }
    }

    #[test]
    fn captures_pgraph_and_fecs_ctxsw_timeout_snapshot() {
        let mut regs = MockDumpRegs;
        let snap = CtxswTimeoutSnapshot::capture(&mut regs).unwrap();
        assert!(snap.is_pgraph_busy());
        assert!(!snap.is_gpu_lost());
        assert_eq!(snap.fecs_ctxsw_status_1, 0x42);
        assert_eq!(snap.fecs_mailbox[0], 0xdead_0001);

        let lost = CtxswTimeoutSnapshot {
            pgraph_status: 0xffff_ffff,
            activity: [0xffff_ffff; 4],
            fecs_ctxsw_status_1: 0xffff_ffff,
            fecs_mailbox: [0xffff_ffff; 4],
        };
        assert!(lost.is_gpu_lost());
        assert!(!lost.is_pgraph_busy());
    }
}
