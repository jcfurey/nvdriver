//! RC Watchdog & MINION/GSP Hang Detector (`RmRcWatchdog`, `RmWatchDogInterval`, `RmWatchDogTimeOut`).
//!
//! Monitors periodic channel heartbeat progress and MINION/GSP RISC-V watchdog timers
//! so hung kernels or stalled firmware trigger surgical Xid 8 / RC recovery before
//! wedging healthy workloads on the GPU.

/// Watchdog timeout verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogVerdict {
    Healthy,
    WarnStall { stalled_ms: u32 },
    TriggerXid8Rc { chid: u32, stalled_ms: u32 },
    MinionTimeout,
}

/// Per-GPU RC & MINION watchdog timer state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RcWatchdog {
    pub enabled: bool,
    pub armed: bool,
    pub interval_ms: u32,
    pub timeout_ms: u32,
    pub last_heartbeat_ms: u64,
    pub last_completed_seq: u32,
    pub active_chid: u32,
    pub minion_timeout_count: u32,
    pub rc_triggers: u32,
}

impl Default for RcWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl RcWatchdog {
    pub const fn new() -> Self {
        Self {
            enabled: true,
            armed: false,
            interval_ms: 1000, // RmWatchDogInterval = 1s
            timeout_ms: 8000,  // RmWatchDogTimeOut = 8s
            last_heartbeat_ms: 0,
            last_completed_seq: 0,
            active_chid: 0,
            minion_timeout_count: 0,
            rc_triggers: 0,
        }
    }

    /// Evaluates channel progress at `now_ms` for `chid` with observed semaphore `completed_seq`.
    pub fn poll_channel(
        &mut self,
        now_ms: u64,
        chid: u32,
        completed_seq: u32,
        work_pending: bool,
    ) -> WatchdogVerdict {
        if !self.enabled || !work_pending || self.timeout_ms == 0 {
            self.armed = false;
            self.last_heartbeat_ms = now_ms;
            self.last_completed_seq = completed_seq;
            self.active_chid = chid;
            return WatchdogVerdict::Healthy;
        }
        if !self.armed || completed_seq != self.last_completed_seq || chid != self.active_chid {
            self.armed = true;
            self.last_heartbeat_ms = now_ms;
            self.last_completed_seq = completed_seq;
            self.active_chid = chid;
            return WatchdogVerdict::Healthy;
        }
        let stalled_ms = now_ms
            .saturating_sub(self.last_heartbeat_ms)
            .min(u32::MAX as u64) as u32;
        if stalled_ms >= self.timeout_ms {
            self.rc_triggers = self.rc_triggers.saturating_add(1);
            self.last_heartbeat_ms = now_ms;
            WatchdogVerdict::TriggerXid8Rc { chid, stalled_ms }
        } else if stalled_ms >= self.timeout_ms / 2 {
            WatchdogVerdict::WarnStall { stalled_ms }
        } else {
            WatchdogVerdict::Healthy
        }
    }

    /// Records a MINION/GSP Falcon watchdog timeout event (`"MINION Watchdog timer ran out"`).
    pub fn report_minion_timeout(&mut self) -> WatchdogVerdict {
        self.minion_timeout_count = self.minion_timeout_count.saturating_add(1);
        WatchdogVerdict::MinionTimeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_detects_hung_channel_and_triggers_xid8_rc() {
        let mut wd = RcWatchdog::new();
        assert_eq!(wd.poll_channel(1000, 7, 1, true), WatchdogVerdict::Healthy);
        assert_eq!(
            wd.poll_channel(5500, 7, 1, true),
            WatchdogVerdict::WarnStall { stalled_ms: 4500 }
        );
        assert_eq!(
            wd.poll_channel(9500, 7, 1, true),
            WatchdogVerdict::TriggerXid8Rc {
                chid: 7,
                stalled_ms: 8500
            }
        );
        assert_eq!(wd.rc_triggers, 1);
        assert_eq!(wd.report_minion_timeout(), WatchdogVerdict::MinionTimeout);
        assert_eq!(wd.minion_timeout_count, 1);
    }

    #[test]
    fn first_poll_on_channel_zero_at_high_uptime_does_not_spuriously_trigger() {
        let mut wd = RcWatchdog::new();
        assert_eq!(
            wd.poll_channel(60_000, 0, 0, true),
            WatchdogVerdict::Healthy
        );
        assert_eq!(wd.rc_triggers, 0);
        assert_eq!(
            wd.poll_channel(64_000, 0, 0, true),
            WatchdogVerdict::WarnStall { stalled_ms: 4000 }
        );
        // Zero timeout disables triggering rather than firing every poll.
        wd.timeout_ms = 0;
        assert_eq!(
            wd.poll_channel(70_000, 0, 0, true),
            WatchdogVerdict::Healthy
        );
    }
}
