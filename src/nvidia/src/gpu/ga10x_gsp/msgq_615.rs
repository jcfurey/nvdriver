//! Non-CC RM queue 0, 615.71.09. Head and tail registers carry monotonic
//! u32 counters. Only the backing-store slot is reduced modulo the entry count.
use super::firmware_615::QUEUE_BYTES;
use super::{rd16, rd32, Queues, GSP_PAGE};
use crate::gpu::gsp_rpc::{
    NV_PGSP_CMDQ_TAIL_0, NV_PGSP_MSGQ_TAIL_0, NV_PGSP_QUEUE_HEAD_0, NV_PGSP_QUEUE_TAIL_0,
};

/// A register read acquires subsequent DMA loads; a write releases earlier
/// coherent memory accesses. Command creation also needs a full fence after
/// resetting the command head (msgqTxCreate).
pub trait QueueRegisters {
    fn read_acquire(&mut self, register: u32) -> Result<u32, i32>;
    fn write_release(&mut self, register: u32, counter: u32) -> Result<(), i32>;
    fn full_fence(&mut self) -> Result<(), i32>;
}

pub struct CommandQueue {
    written: u32,
    consumed: u32,
    free: u32,
    status_linked: bool,
}

impl CommandQueue {
    /// The caller has already populated the shared command header and PTEs.
    pub fn create(regs: &mut impl QueueRegisters) -> Result<Self, i32> {
        regs.write_release(NV_PGSP_QUEUE_HEAD_0, 0)?;
        regs.full_fence()?;
        Ok(Self {
            written: 0,
            consumed: 0,
            status_linked: false,
            free: Queues::new(QUEUE_BYTES).count,
        })
    }

    pub fn free_slots(&mut self, regs: &mut impl QueueRegisters) -> Result<u32, i32> {
        let count = Queues::new(QUEUE_BYTES).count;
        let read = regs.read_acquire(NV_PGSP_CMDQ_TAIL_0)?;
        if self.written.wrapping_sub(read) <= count {
            self.consumed = read;
        } else if read == 0 && self.written.wrapping_sub(self.consumed) == count {
            self.consumed = self.written;
        }
        self.free = count - self.written.wrapping_sub(self.consumed);
        Ok(self.free)
    }

    /// Offset in the shared allocation for the nth not-yet-submitted page.
    pub fn slot(&mut self, regs: &mut impl QueueRegisters, n: u32) -> Result<Option<u64>, i32> {
        if n >= self.free && n >= self.free_slots(regs)? {
            return Ok(None);
        }
        let q = Queues::new(QUEUE_BYTES);
        Ok(Some(q.cmdq_entry(self.written.wrapping_add(n) % q.count)))
    }

    /// Call only after filling all n pages. A single release publishes them.
    pub fn submit(&mut self, regs: &mut impl QueueRegisters, n: u32) -> Result<(), i32> {
        if n > self.free && n > self.free_slots(regs)? {
            return Err(-11);
        }
        let head = self.written.wrapping_add(n);
        regs.write_release(NV_PGSP_QUEUE_HEAD_0, head)?;
        self.written = head;
        self.free -= n;
        Ok(())
    }

    /// The peer owns its header. A not-yet-populated header can be retried.
    pub fn link_status(
        &mut self,
        regs: &mut impl QueueRegisters,
        header: &[u8],
    ) -> Result<StatusQueue, i32> {
        if self.status_linked {
            return Err(-16);
        }
        let offset = rd32(header, 16).map_err(|_| -22)? as u64;
        let count = rd32(header, 12).map_err(|_| -22)?;
        if header.len() < 32
            || rd16(header, 0).map_err(|_| -22)? != 2
            || u64::from(rd32(header, 4).map_err(|_| -22)?) != QUEUE_BYTES
            || u64::from(rd32(header, 8).map_err(|_| -22)?) != GSP_PAGE
            || offset + GSP_PAGE > QUEUE_BYTES
            || count != ((QUEUE_BYTES - offset) / GSP_PAGE) as u32
        {
            return Err(-22);
        }
        regs.write_release(NV_PGSP_MSGQ_TAIL_0, 0)?;
        self.status_linked = true;
        Ok(StatusQueue {
            read: 0,
            written: 0,
            available: 0,
            count,
            entries: Queues::new(QUEUE_BYTES).msgq + offset,
        })
    }
}

pub struct StatusQueue {
    read: u32,
    written: u32,
    available: u32,
    count: u32,
    entries: u64,
}

impl StatusQueue {
    pub fn available(&mut self, regs: &mut impl QueueRegisters) -> Result<u32, i32> {
        let written = regs.read_acquire(NV_PGSP_QUEUE_TAIL_0)?;
        if written.wrapping_sub(self.read) <= self.count {
            self.written = written;
        } else if written == 0 && self.written.wrapping_sub(self.read) == self.count {
            self.written = self.read;
        }
        self.available = self.written.wrapping_sub(self.read);
        Ok(self.available)
    }

    pub fn slot(&mut self, regs: &mut impl QueueRegisters, n: u32) -> Result<Option<u64>, i32> {
        if n >= self.available && n >= self.available(regs)? {
            return Ok(None);
        }
        Ok(Some(
            self.entries + u64::from(self.read.wrapping_add(n) % self.count) * GSP_PAGE,
        ))
    }

    pub fn consume(&mut self, regs: &mut impl QueueRegisters, n: u32) -> Result<(), i32> {
        if n > self.available && n > self.available(regs)? {
            return Err(-11);
        }
        let tail = self.read.wrapping_add(n);
        regs.write_release(NV_PGSP_MSGQ_TAIL_0, tail)?;
        self.read = tail;
        self.available -= n;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Regs {
        head: u32,
        tail: u32,
    }
    impl QueueRegisters for Regs {
        fn read_acquire(&mut self, reg: u32) -> Result<u32, i32> {
            match reg {
                NV_PGSP_CMDQ_TAIL_0 => Ok(self.tail),
                NV_PGSP_QUEUE_TAIL_0 => Ok(self.head),
                _ => Err(-22),
            }
        }
        fn write_release(&mut self, reg: u32, counter: u32) -> Result<(), i32> {
            match reg {
                NV_PGSP_QUEUE_HEAD_0 => self.head = counter,
                NV_PGSP_MSGQ_TAIL_0 => self.tail = counter,
                _ => return Err(-22),
            }
            Ok(())
        }
        fn full_fence(&mut self) -> Result<(), i32> {
            Ok(())
        }
    }

    #[test]
    fn queue_counters_cross_u32_max() {
        let q = Queues::new(QUEUE_BYTES);
        let start = u32::MAX - 1;
        let mut regs = Regs {
            head: start,
            tail: start,
        };
        let mut tx = CommandQueue {
            written: start,
            consumed: start,
            free: q.count,
            status_linked: true,
        };
        assert_eq!(tx.slot(&mut regs, 2), Ok(Some(q.cmdq_entry(0))));
        tx.submit(&mut regs, 4).unwrap();
        assert_eq!(regs.head, 2);
        assert_eq!(tx.free_slots(&mut regs), Ok(q.count - 4));
        let mut rx = StatusQueue {
            read: start,
            written: start,
            available: 0,
            count: q.count,
            entries: q.msgq_entry(0),
        };
        assert_eq!(rx.available(&mut regs), Ok(4));
        assert_eq!(rx.slot(&mut regs, 2), Ok(Some(q.msgq_entry(0))));
        rx.consume(&mut regs, 4).unwrap();
        assert_eq!(regs.tail, 2);
        assert_eq!(tx.free_slots(&mut regs), Ok(q.count));
        assert_eq!(rx.available(&mut regs), Ok(0));
    }
}
