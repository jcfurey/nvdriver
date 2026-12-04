//! Offline software model of GSP-RM's side of the page-ring transport, with fault injection
//! (test only).
//!
//! `LegacyGsp` plays the firmware side of `send_rpc*` / `recv_rpc*` / `wait_for_rm_init_done`
//! (0x30-byte element, XOR checksum): it consumes what the driver publishes in the command ring,
//! checks each element's checksum and sequence, and writes scripted replies into the status ring
//! behind its own head/tail registers. Real firmware behaviour is NOT modelled; see
//! docs/OFFLINE_TESTING.md.
//!
//! The element is the 580.178.04 one (`GSP_MSG_QUEUE_ELEMENT`, message_queue_priv.h:43-51:
//! checksum +0x20, seqNum +0x24, elemCount +0x28, RPC header +0x30), packed and checked with
//! master's `gsp_rpc` codec. Stock's own checks are in `GspMsgQueueSendCommand` /
//! `GspMsgQueueReceiveStatus` (580.178.04 message_queue_cpu.c:456, :608).
extern crate std;

use super::gsp_rpc::{
    pack_message, RpcHeader, MSG_PAGE_BYTES, NV_PGSP_CMDQ_TAIL_0, NV_PGSP_MSGQ_TAIL_0,
    NV_PGSP_QUEUE_HEAD_0, NV_PGSP_QUEUE_TAIL_0,
};
use super::gsp_sequencer::SequencerHost;
use super::gsp_transport::write_ring_pages;
use super::registers::RegisterIo;
use nv_rs_abi::NvStatus;
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

pub const NV_ERR_TIMEOUT: NvStatus = NvStatus(0x65);

/// One element the driver published, as the model decoded it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub function: u32,
    pub sequence: u32,
    pub payload: Vec<u8>,
    pub pages: u32,
}

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// Firmware side of the legacy page-ring transport (`send_rpc`, 0x30-byte
/// element, XOR checksum) with its own head/tail registers.
pub struct LegacyGsp {
    pub ring_pages: u32,
    pub cmd_head: u32,
    pub cmd_tail: u32,
    pub msg_head: u32,
    pub msg_tail: u32,
    pub requests: Vec<Request>,
    pub violations: Vec<String>,
    expected_seq: Option<u32>,
}

impl LegacyGsp {
    pub fn new(ring_pages: u32) -> Self {
        Self {
            ring_pages,
            cmd_head: 0,
            cmd_tail: 0,
            msg_head: 0,
            msg_tail: 0,
            requests: Vec::new(),
            violations: Vec::new(),
            expected_seq: None,
        }
    }

    /// Consumes everything the driver published in `cmdq`, validating each element.
    pub fn process(&mut self, cmdq: &[u8]) {
        while self.cmd_tail != self.cmd_head {
            let mut first = vec![0u8; MSG_PAGE_BYTES];
            super::gsp_transport::read_ring_pages(
                cmdq,
                self.ring_pages,
                self.cmd_tail,
                1,
                &mut first,
            )
            .unwrap();
            let pages = rd32(&first, 0x28);
            if pages == 0 || pages > self.ring_pages {
                self.violations.push(format!("bad elem_count {pages}"));
                self.cmd_tail = self.cmd_head;
                return;
            }
            let mut frame = vec![0u8; pages as usize * MSG_PAGE_BYTES];
            super::gsp_transport::read_ring_pages(
                cmdq,
                self.ring_pages,
                self.cmd_tail,
                pages,
                &mut frame,
            )
            .unwrap();
            match super::gsp_rpc::unpack_message(&frame) {
                Ok((seq, rpc, payload)) => {
                    if let Some(want) = self.expected_seq {
                        if seq != want || rpc.sequence != want {
                            self.violations
                                .push(format!("sequence {seq}/{} want {want}", rpc.sequence));
                        }
                    }
                    self.expected_seq = Some(seq.wrapping_add(1));
                    self.requests.push(Request {
                        function: rpc.function,
                        sequence: rpc.sequence,
                        payload: payload.to_vec(),
                        pages,
                    });
                }
                Err(e) => self.violations.push(format!("element rejected: {e:?}")),
            }
            self.cmd_tail = (self.cmd_tail + pages) % self.ring_pages;
        }
    }

    /// Writes one reply element (`seq_num` and RPC sequence given) into `msgq`.
    pub fn reply(&mut self, msgq: &mut [u8], seq: u32, rpc: &RpcHeader, payload: &[u8]) {
        let mut frame = vec![0u8; MSG_PAGE_BYTES * 4];
        let (total, _) = pack_message(&mut frame, seq, rpc, payload).unwrap();
        self.write_raw(msgq, &frame[..total]);
    }

    pub fn write_raw(&mut self, msgq: &mut [u8], bytes: &[u8]) {
        self.msg_head = write_ring_pages(msgq, self.ring_pages, self.msg_head, bytes).unwrap();
    }
}

impl RegisterIo for LegacyGsp {
    fn read32(&mut self, off: u32) -> Result<u32, NvStatus> {
        match off {
            NV_PGSP_CMDQ_TAIL_0 => Ok(self.cmd_tail),
            NV_PGSP_QUEUE_TAIL_0 => Ok(self.msg_head),
            _ => Err(NvStatus(0x51)),
        }
    }
    fn write32(&mut self, off: u32, value: u32) -> Result<(), NvStatus> {
        match off {
            NV_PGSP_QUEUE_HEAD_0 => self.cmd_head = value,
            NV_PGSP_MSGQ_TAIL_0 => self.msg_tail = value,
            _ => return Err(NvStatus(0x51)),
        }
        Ok(())
    }
}

impl SequencerHost for LegacyGsp {
    fn delay_us(&mut self, _us: u32) {}
    fn store_reg(&mut self, _index: u32, _value: u32) -> Result<(), NvStatus> {
        Ok(())
    }
    fn core_op(&mut self, _op: u32) -> Result<(), NvStatus> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
