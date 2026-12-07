//! OBJTMR ConstructEngine `_nv059547rm` and the callback-pool initialiser
//! `_nv049710rm` it calls, as stores into the zeroed OBJTMR object.
//!
//! Evidence: reports/objtmr-construct-rea/ (disassembly of both functions
//! and their callees on nv-kernel.o_binary 580.178.04, and the fields the
//! original leaves in the object it constructs in emulation).
//!
//! The constructor, in instruction order:
//!
//! 1. byte +251c = 0;
//! 2. +2500 = the spinlock `_nv052744rm(_nv052691rm())` returns (the global
//!    allocator, then a lock allocation and `os_alloc_spinlock`). It is
//!    stored before the test, so a failed creation leaves +2500 null; the
//!    constructor then prints `_nv047869rm(0xe75cd9b, 0x41 << 16)` and
//!    returns 0x1a with nothing else stored;
//! 3. the alarm list heads +250 and +258 = null, the free-list head +260 =
//!    &OBJTMR+268, and 96 entries of 0x50 bytes from +268: per entry +48 =
//!    the next entry (null for the last), +30 = 0, +20 = 1;
//! 4. `_nv049710rm`: +2068 = 0, the free-list head +2070 = &OBJTMR+2078,
//!    36 entries of 0x20 bytes from +2078, per entry +18 = the next entry
//!    (null for the last). When byte +24b is set it creates the event
//!    stored at +24f8 (`_nv059559rm(OBJTMR, OBJTMR+24f8, callback, 0, 1)`),
//!    printing and asserting on failure. `_nv049710rm` returns that status
//!    (zero when +24b is clear); the constructor discards it;
//! 5. eight bytes +2510 = 3 (the retry count +2510 = 3 and the error count
//!    +2514 = 0 of `timer::State`), eight bytes +2520 = 0, status 0.
use nv_rs_abi::NvStatus;

/// First entry of the alarm-event pool and its free-list head.
pub const ALARM_POOL: u32 = 0x268;
pub const ALARM_FREE_HEAD: u32 = 0x260;
pub const ALARM_ENTRY_BYTES: u32 = 0x50;
pub const ALARM_ENTRIES: u32 = 96;
/// First entry of the callback pool `_nv049710rm` links, and its head.
pub const CALLBACK_POOL: u32 = 0x2078;
pub const CALLBACK_FREE_HEAD: u32 = 0x2070;
pub const CALLBACK_ENTRY_BYTES: u32 = 0x20;
pub const CALLBACK_ENTRIES: u32 = 36;
/// OBJTMR+2510 after construction (`timer::State::retry_times_2510`).
pub const RETRY_TIMES: u32 = 3;
/// Line of both diagnostics (`0x41 << 16` in the original's second
/// argument).
pub const DIAGNOSTIC_LINE: u32 = 0x41;

pub trait ConstructServices {
    /// `_nv052744rm(_nv052691rm())`: whether a spinlock was created.
    fn timer_lock_create(&mut self) -> Result<bool, NvStatus>;
    /// `_nv047869rm(0xe75cd9b, 0x41 << 16)`: the lock was not created.
    fn timer_lock_unavailable(&mut self);
    /// `_nv059559rm(OBJTMR, OBJTMR+24f8, .text+0x74bc0, 0, 1)`, reached only
    /// when OBJTMR+24b is set.
    fn timer_event_create_24f8(&mut self) -> Result<NvStatus, NvStatus>;
    /// `_nv047869rm(0xe6e1714, 0x41 << 16 | 0x1000, status)` then
    /// `_nv046747rm(status, 0x41)`: the event creation failed.
    fn timer_event_create_failed(&mut self, status: NvStatus);
}

/// A field the constructor stores, as the bytes of the original object
/// would show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Byte(u8),
    /// Eight bytes; a null pointer is `Quad(0)`.
    Quad(u64),
    /// A pointer to OBJTMR+offset.
    Object(u32),
    /// The spinlock `_nv052744rm` returned, outside the object.
    Lock,
}

/// What the constructor did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constructed {
    /// A spinlock was created. When not, only +251c and +2500 are stored.
    pub lock: bool,
    /// OBJTMR+24b as the property binder left it; zero on GV100 [E].
    pub tmr_24b: bool,
    /// Executed status of the +24f8 event creation when `tmr_24b`.
    pub event_24f8: Option<NvStatus>,
}

/// `_nv059547rm` on an object whose byte +24b is `tmr_24b`. The outer `Err`
/// is an unavailable service.
pub fn construct_engine<S: ConstructServices>(
    services: &mut S,
    tmr_24b: bool,
) -> Result<(Constructed, NvStatus), NvStatus> {
    let lock = services.timer_lock_create()?;
    let mut constructed = Constructed {
        lock,
        tmr_24b,
        event_24f8: None,
    };
    if !lock {
        services.timer_lock_unavailable();
        return Ok((constructed, NvStatus::INSUFFICIENT_RESOURCES));
    }
    // _nv049710rm; its status is discarded by the constructor.
    if tmr_24b {
        // An unavailable service here returns with the lock created and
        // not released: this host model has no destructor, and the caller
        // drops the whole construction on the outer `Err`.
        let status = services.timer_event_create_24f8()?;
        if status != NvStatus::OK {
            services.timer_event_create_failed(status);
        }
        constructed.event_24f8 = Some(status);
    }
    Ok((constructed, NvStatus::OK))
}

impl Constructed {
    /// Every store of the constructor and of `_nv049710rm`, in instruction
    /// order, as (OBJTMR offset, value). The +24f8 event is written by
    /// `_nv059559rm`, not here, and is not listed.
    pub fn for_each_store(&self, mut store: impl FnMut(u32, Value)) {
        store(0x251c, Value::Byte(0));
        if !self.lock {
            store(0x2500, Value::Quad(0));
            return;
        }
        store(0x2500, Value::Lock);
        store(0x250, Value::Quad(0));
        store(0x258, Value::Quad(0));
        store(ALARM_FREE_HEAD, Value::Object(ALARM_POOL));
        for index in 0..ALARM_ENTRIES {
            let entry = ALARM_POOL + index * ALARM_ENTRY_BYTES;
            store(
                entry + 0x48,
                if index + 1 < ALARM_ENTRIES {
                    Value::Object(entry + ALARM_ENTRY_BYTES)
                } else {
                    Value::Quad(0)
                },
            );
            store(entry + 0x30, Value::Byte(0));
            store(entry + 0x20, Value::Byte(1));
        }
        store(0x2068, Value::Quad(0));
        store(CALLBACK_FREE_HEAD, Value::Object(CALLBACK_POOL));
        for index in 0..CALLBACK_ENTRIES {
            let entry = CALLBACK_POOL + index * CALLBACK_ENTRY_BYTES;
            store(
                entry + 0x18,
                if index + 1 < CALLBACK_ENTRIES {
                    Value::Object(entry + CALLBACK_ENTRY_BYTES)
                } else {
                    Value::Quad(0)
                },
            );
        }
        store(0x2510, Value::Quad(u64::from(RETRY_TIMES)));
        store(0x2520, Value::Quad(0));
    }

    /// OBJTMR+2510, the retry count of the time read, after construction.
    pub const fn retry_times_2510(&self) -> u32 {
        if self.lock {
            RETRY_TIMES
        } else {
            0
        }
    }
}

#[cfg(test)]
#[path = "construct_tests.rs"]
mod tests;
