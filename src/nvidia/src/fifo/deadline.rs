//! Legacy GV100 PF FIFO timeslice deadlines. Storage is provisioned by the
//! FIFO owner before publication. Queue operations allocate nothing in IRQ.
use nv_rs_abi::NvStatus;

const MAX_GROUPS: usize = 4096;
const KEY_GRANULARITY: usize = 256;

#[derive(Clone, Copy)]
struct Slot {
    key: u64,
    position: u16,
    in_flight: u16,
}

/// An indexed min-heap whose external key and uniqueness follow the original
/// ordered tree. Slot positions are one-based; zero means no queued entry.
/// The zero representation is inert and permits in-place kernel allocation.
#[repr(C)]
pub struct Queue {
    slots: [Slot; MAX_GROUPS],
    heap: [u16; MAX_GROUPS],
    capacity: u16,
    len: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Capacity,
    Group,
    DuplicateKey,
    State,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub group: u16,
    pub key: u64,
}

impl Queue {
    pub const EMPTY: Self = Self {
        slots: [Slot {
            key: 0,
            position: 0,
            in_flight: 0,
        }; MAX_GROUPS],
        heap: [0; MAX_GROUPS],
        capacity: 0,
        len: 0,
    };

    pub fn initialize(&mut self, groups: u16) -> Result<(), Error> {
        if self.capacity != 0 {
            return Err(Error::State);
        }
        if groups == 0 || usize::from(groups) > MAX_GROUPS {
            return Err(Error::Capacity);
        }
        self.capacity = groups;
        Ok(())
    }

    /// The caller serializes group generation and cancellation across reuse.
    pub fn schedule(&mut self, group: u16, now: u64, interval: u32) -> Result<(), Error> {
        self.cancel(group)?;
        let key = schedule_key(group, now, interval);
        // Equal keys must have equal low bytes, so only aliasing group IDs
        // can collide. This bounds the uniqueness check to 16 slots on GV100.
        for other in (usize::from(group) % KEY_GRANULARITY..usize::from(self.capacity))
            .step_by(KEY_GRANULARITY)
        {
            let slot = self.slots[other];
            if slot.position != 0 && slot.key == key {
                return Err(Error::DuplicateKey);
            }
        }
        let position = usize::from(self.len);
        self.len += 1;
        self.slots[usize::from(group)].key = key;
        self.put(position, group);
        self.sift_up(position);
        Ok(())
    }

    pub fn cancel(&mut self, group: u16) -> Result<bool, Error> {
        if group >= self.capacity {
            return Err(Error::Group);
        }
        let slot = &mut self.slots[usize::from(group)];
        if slot.position == 0 {
            return Ok(false);
        }
        let position = usize::from(slot.position - 1);
        slot.position = 0;
        self.len -= 1;
        let last = usize::from(self.len);
        if position < last {
            self.put(position, self.heap[last]);
            let parent = position.saturating_sub(1) / 2;
            if position != 0 && self.key(position) < self.key(parent) {
                self.sift_up(position);
            } else {
                self.sift_down(position);
            }
        }
        Ok(true)
    }

    pub fn head(&self) -> Option<Entry> {
        (self.len != 0).then(|| Entry {
            group: self.heap[0],
            key: self.key(0),
        })
    }

    pub fn expiry_in_flight(&self, group: u16) -> Result<bool, Error> {
        if group >= self.capacity {
            return Err(Error::Group);
        }
        Ok(self.slots[usize::from(group)].in_flight != 0)
    }

    fn claim_expiry(&mut self, group: u16) -> Result<(), Error> {
        let slot = &mut self.slots[usize::from(group)];
        slot.in_flight = slot.in_flight.checked_add(1).ok_or(Error::State)?;
        self.cancel(group)?;
        Ok(())
    }

    fn finish_expiry(&mut self, group: u16) {
        self.slots[usize::from(group)].in_flight -= 1;
    }

    fn put(&mut self, position: usize, group: u16) {
        self.heap[position] = group;
        self.slots[usize::from(group)].position = (position + 1) as u16;
    }

    fn key(&self, position: usize) -> u64 {
        self.slots[usize::from(self.heap[position])].key
    }

    fn swap(&mut self, first: usize, second: usize) {
        let group = self.heap[first];
        self.put(first, self.heap[second]);
        self.put(second, group);
    }

    fn sift_up(&mut self, mut position: usize) {
        while position != 0 {
            let parent = (position - 1) / 2;
            if self.key(parent) <= self.key(position) {
                return;
            }
            self.swap(position, parent);
            position = parent;
        }
    }

    fn sift_down(&mut self, mut position: usize) {
        loop {
            let left = position * 2 + 1;
            if left >= usize::from(self.len) {
                return;
            }
            let right = left + 1;
            let child = if right < usize::from(self.len) && self.key(right) < self.key(left) {
                right
            } else {
                left
            };
            if self.key(position) <= self.key(child) {
                return;
            }
            self.swap(position, child);
            position = child;
        }
    }
}

/// _nv015999rm uses wrapping addition at both steps. The complete ID
/// participates in the key, including IDs above 255.
fn schedule_key(group: u16, now: u64, interval: u32) -> u64 {
    (now.wrapping_add(u64::from(interval)) & !255).wrapping_add(u64::from(group))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Program {
    Alarm(u64),
    Countdown { delta: u32, alternate: bool },
}

#[derive(Clone, Copy)]
pub struct Mode {
    pub fifo_countdown: bool,
    pub timer_alternate: bool,
}

pub fn select_program(now: u64, key: u64, mode: Mode) -> Program {
    let target = now.saturating_add(10_000).max(key);
    if mode.fifo_countdown || mode.timer_alternate {
        Program::Countdown {
            delta: (target as u32).wrapping_sub(now as u32),
            alternate: mode.timer_alternate,
        }
    } else {
        Program::Alarm(target)
    }
}

pub trait Timer {
    fn sample(&mut self) -> Result<u64, NvStatus>;
    fn program(&mut self, program: Program) -> Result<(), NvStatus>;
}

pub trait Owner {
    type Timer: Timer;

    /// Hold the actual FIFO IRQ lock around the supplied initialized
    /// queue and the current timer operations for this FIFO.
    fn with_lock<R>(&mut self, operation: impl FnOnce(&mut Queue, &mut Self::Timer) -> R) -> R;

    /// Called after unlocking. A missing group aborts service. Dispatch
    /// implementations log individual expiry failures before continuing.
    fn expire(&mut self, group: u16) -> Result<(), NvStatus>;
}

/// _nv016000rm samples again with the FIFO lock held. An empty queue does
/// not sample PTIMER or program an alarm.
pub fn rearm(owner: &mut impl Owner, mode: Mode) -> Result<(), NvStatus> {
    owner.with_lock(|queue, timer| rearm_locked(queue, timer, mode))
}

/// Caller holds the FIFO lock across the queue read and timer operations.
pub fn rearm_locked(queue: &Queue, timer: &mut impl Timer, mode: Mode) -> Result<(), NvStatus> {
    if queue.capacity == 0 {
        return Err(NvStatus(0x40));
    }
    if let Some(entry) = queue.head() {
        let now = timer.sample()?;
        timer.program(select_program(now, entry.key, mode))?;
    }
    Ok(())
}

/// _nv015998rm samples the clock for each head. Expiry can enqueue additional
/// work, so re-read the queue after dispatch. Stop on a missing owner; a
/// future deadline goes through a separate, fresh rearm lock interval.
pub fn service(owner: &mut impl Owner, mode: Mode) -> Result<(), NvStatus> {
    let mut completed = None;
    loop {
        let expired = owner.with_lock(|queue, timer| -> Result<Option<Entry>, NvStatus> {
            if let Some(group) = completed.take() {
                queue.finish_expiry(group);
            }
            if queue.capacity == 0 {
                return Err(NvStatus(0x40));
            }
            let Some(entry) = queue.head() else {
                return Ok(None);
            };
            if entry.key > timer.sample()? {
                return Ok(None);
            }
            queue.claim_expiry(entry.group).map_err(|source| {
                crate::note::mapped(
                    "src/nvidia/src/fifo/deadline.rs:267",
                    NvStatus(0x40),
                    source,
                )
            })?;
            Ok(Some(entry))
        })?;
        let Some(entry) = expired else {
            return rearm(owner, mode);
        };
        if let Err(status) = owner.expire(entry.group) {
            owner.with_lock(|queue, _| queue.finish_expiry(entry.group));
            return Err(status);
        }
        completed = Some(entry.group);
    }
}

#[cfg(test)]
#[path = "deadline_tests.rs"]
mod tests;
