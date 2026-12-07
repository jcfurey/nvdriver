//! Selected GV100 PF-monolithic OBJTMR time read (_nv059597/609/606).
//! Requires the actual initialized timer owner and physical register-access
//! ownership. A stable timestamp is not GPU readiness or an interrupt service.
use super::{bringup::ExecutedStatus, registers::RegisterIo, RuntimeVariant};
use core::num::NonZeroU32;
use nv_rs_abi::NvStatus;

pub const TIME_LO: u32 = 0x9400;
pub const TIME_HI: u32 = 0x9410;
pub const USER_TIME_LO: u32 = 0x810080;
pub const USER_TIME_HI: u32 = 0x810084;
pub mod alarm;
pub mod construct;
pub mod delay;
pub mod event;
pub mod init;
pub mod interrupt;
pub mod load;

/// Snapshot/fields belong to a locked timer/GPU owner, not userspace input.
pub struct State {
    pub runtime: RuntimeVariant,
    pub usermode_enabled_96c: bool,
    pub retry_times_2510: u32,
    pub error_count_2514: u32,
}

pub trait Io: RegisterIo {
    fn bad_low_diagnostic(&mut self, low: u32);
    /// Original _nv059598 warning before falling back to the full time reader.
    fn unstable_low_diagnostic(&mut self, low: u32);
    /// Execute the selected timer object's actual +168 method. No default.
    fn state_init_locked(&mut self, state: &mut State) -> Result<ExecutedStatus, NvStatus>;
    /// Execute the actual +178 method with original flags=0. No default.
    fn state_load(&mut self, state: &mut State, flags: u32) -> Result<ExecutedStatus, NvStatus>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    Stable(u64),
    /// Original returns zero after executing both reset methods, even when
    /// their actual statuses fail. Keep this distinct from a stable zero time.
    RecoveryExecuted {
        init_status: NvStatus,
        load_status: NvStatus,
    },
}
impl Sample {
    /// Original value, including original zero following executed recovery.
    pub const fn original_value(self) -> u64 {
        match self {
            Self::Stable(value) => value,
            Self::RecoveryExecuted { .. } => 0,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable(NvStatus),
    /// Caller safety bound, never an original elapsed-time status or sample.
    SafetyLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowSample {
    Direct(u32),
    Fallback(Sample),
}
impl LowSample {
    pub const fn original_value(self) -> u32 {
        match self {
            Self::Direct(value) => value,
            Self::Fallback(sample) => sample.original_value() as u32,
        }
    }
}

/// Selected _nv059598. Invalid low words invoke the actual full timer reader,
/// including its recovery policy; they are never silently masked into a time.
pub fn read_time_lo_ns<I: Io>(
    io: &mut I,
    state: &mut State,
    register_read_limit: NonZeroU32,
) -> Result<LowSample, Error> {
    if state.runtime != RuntimeVariant::PfMonolithic {
        return Err(Error::Unavailable(NvStatus::NOT_SUPPORTED));
    }
    let offset = if state.usermode_enabled_96c {
        USER_TIME_LO
    } else {
        TIME_LO
    };
    let low = io.read32(offset).map_err(Error::Unavailable)?;
    if low & 31 == 0 {
        return Ok(LowSample::Direct(low));
    }
    io.unstable_low_diagnostic(low);
    let remaining = NonZeroU32::new(register_read_limit.get() - 1).ok_or(Error::SafetyLimit)?;
    read_time_ns(io, state, remaining).map(LowSample::Fallback)
}

/// Read HI, retry LO until its low five bits are zero, then reread HI. A HI
/// rollover repeats the whole sequence. The caller bound counts register reads
/// and independently prevents bad policy or hardware from spinning forever.
/// With the owning lock held, retry policy and mode stay stable during reads;
/// actual recovery callbacks may update that state explicitly.
pub fn read_time_ns<I: Io>(
    io: &mut I,
    state: &mut State,
    register_read_limit: NonZeroU32,
) -> Result<Sample, Error> {
    if state.runtime != RuntimeVariant::PfMonolithic {
        return Err(Error::Unavailable(NvStatus::NOT_SUPPORTED));
    }
    let (lo_register, hi_register) = if state.usermode_enabled_96c {
        (USER_TIME_LO, USER_TIME_HI)
    } else {
        (TIME_LO, TIME_HI)
    };
    let mut remaining = register_read_limit.get();
    let mut read = |offset| {
        if remaining == 0 {
            return Err(Error::SafetyLimit);
        }
        remaining -= 1;
        io.read32(offset).map_err(Error::Unavailable)
    };
    // R12D starts at zero but retains the last low across rollover retries.
    let mut low = 0;
    loop {
        let high = read(hi_register)?;
        let mut retries = 0;
        while retries < state.retry_times_2510 {
            low = read(lo_register)?;
            if low & 31 == 0 {
                break;
            }
            retries += 1;
        }
        if retries == state.retry_times_2510 {
            io.bad_low_diagnostic(low);
            state.error_count_2514 = state.error_count_2514.wrapping_add(1);
            let init_status = io
                .state_init_locked(state)
                .map_err(Error::Unavailable)?
                .status();
            let load_status = io
                .state_load(state, 0)
                .map_err(Error::Unavailable)?
                .status();
            return Ok(Sample::RecoveryExecuted {
                init_status,
                load_status,
            });
        }
        if read(hi_register)? == high {
            return Ok(Sample::Stable((u64::from(high) << 32) | u64::from(low)));
        }
    }
}

#[cfg(test)]
#[path = "timer_tests.rs"]
mod tests;
