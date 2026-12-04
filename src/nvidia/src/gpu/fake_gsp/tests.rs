//! The statuses asserted here are what master's `gsp_transport` returns today. Three of them
//! (`0x2f`, `0x1a`, `0x25`) are master's own choices and differ from stock 580.178.04 CPU-RM;
//! each test says what stock does instead. The tests pin master's behaviour so a change to it is
//! seen; they are not evidence that it matches stock. Stock lines cite the
//! open-gpu-kernel-modules 580.178.04 sources (`src/nvidia/src/kernel/gpu/gsp/...`,
//! `src/nvidia/src/kernel/vgpu/rpc.c`).

use super::*;
use crate::gpu::gsp_rpc::{
    event, func, unpack_message, ContinuationSplitter, Error, MSG_ELEM_HEADER_BYTES,
    RPC_HEADER_BYTES,
};
use crate::gpu::gsp_transport::{
    recv_rpc, recv_rpc_reassembled, send_rpc, send_rpc_fragmented, wait_for_rm_init_done,
    RingIndices,
};

fn legacy_rpc(function: u32, seq: u32, payload: &[u8]) -> RpcHeader {
    RpcHeader {
        rpc_result: 0,
        rpc_result_private: 0,
        ..RpcHeader::request(function, payload.len() as u32, seq, 0)
    }
}

#[test]
fn legacy_ring_send_recv_wraps_and_validates_checksum_and_sequence() {
    const PAGES: u32 = 8;
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let mut cmdq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut msgq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut scratch = vec![0u8; 4 * MSG_PAGE_BYTES];
    for i in 0..40u32 {
        let payload = vec![i as u8; [16usize, 5000][(i % 2) as usize]];
        let seq = send_rpc(
            &mut gsp,
            &mut idx,
            0,
            &mut cmdq,
            &mut scratch,
            func::GSP_RM_CONTROL,
            &payload,
            0,
        )
        .unwrap();
        gsp.process(&cmdq);
        gsp.cmd_tail = gsp.cmd_head;
        gsp.reply(
            &mut msgq,
            seq,
            &legacy_rpc(func::GSP_RM_CONTROL, seq, &payload),
            &payload,
        );
        let (rseq, rpc, len) = recv_rpc(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch)
            .unwrap()
            .unwrap();
        assert_eq!((rseq, rpc.sequence, len), (seq, seq, payload.len()));
        assert!(recv_rpc(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch)
            .unwrap()
            .is_none());
    }
    assert!(gsp.violations.is_empty(), "{:?}", gsp.violations);
    assert_eq!(gsp.requests.len(), 40);
    assert_eq!(gsp.msg_tail, gsp.msg_head);
}

/// One payload byte flipped: the element and RPC headers stay valid, so only the XOR checksum over
/// +0x00..total catches it.
///
/// Master's status, not stock's: `recv_rpc` maps any `unpack_message` error to `0x2f`
/// (gsp_transport.rs:243; `NV_ERR_INVALID_LOCK_STATE` in nvstatuscodes.h:76) and returns before
/// it writes `MSGQ_TAIL` (:246). Stock `GspMsgQueueReceiveStatus` reads the element up to three
/// times (message_queue_cpu.c:615), fails with `NV_ERR_INVALID_DATA` (`0x25`, :685-688), and on
/// that failure still marks the element consumed and advances its receive counter (:734, :772-782);
/// `_kgspRpcRecvPoll` returns that status (kernel_gsp.c:2437-2455).
#[test]
fn legacy_ring_bad_checksum_is_rejected_without_consuming() {
    const PAGES: u32 = 4;
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let mut msgq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut scratch = vec![0u8; 2 * MSG_PAGE_BYTES];
    let mut frame = vec![0u8; MSG_PAGE_BYTES];
    let rpc = legacy_rpc(func::GSP_RM_CONTROL, 0, &[1; 16]);
    let (total, _) = pack_message(&mut frame, 0, &rpc, &[1; 16]).unwrap();
    frame[MSG_ELEM_HEADER_BYTES + RPC_HEADER_BYTES] ^= 0x10; // first payload byte, +0x50
    assert_eq!(
        unpack_message(&frame[..total]).unwrap_err(),
        Error::BadChecksum
    );
    gsp.write_raw(&mut msgq, &frame[..total]);
    assert_eq!(
        recv_rpc(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch).unwrap_err(),
        NvStatus(0x2f)
    );
    assert_eq!(gsp.msg_tail, 0);
}

/// Master's status, not stock's: `send_rpc` refuses at once with `0x1a`
/// (`NV_ERR_INSUFFICIENT_RESOURCES`, gsp_transport.rs:178). Stock `GspMsgQueueSendCommand` waits up
/// to 1 s for each element's space (message_queue_cpu.c:522-547, timeout at :530), then returns
/// `NV_ERR_BUSY_RETRY` (`0x03`, :549-556), and the RPC layer hands its caller `NV_ERR_GENERIC`
/// instead (rpc.c:1884, :2081, :2118).
///
/// `next_seq` staying put matches stock's queue counter, which advances only on success
/// (message_queue_cpu.c:588). Master uses `next_seq` for the RPC header's sequence too; stock takes
/// that one before it tries the queue (kernel_gsp.c:405, :411), so it has already moved.
#[test]
fn legacy_ring_full_returns_insufficient_resources() {
    const PAGES: u32 = 4;
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let mut cmdq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut scratch = vec![0u8; 4 * MSG_PAGE_BYTES];
    for _ in 0..3 {
        send_rpc(
            &mut gsp,
            &mut idx,
            0,
            &mut cmdq,
            &mut scratch,
            func::NOP,
            &[0; 8],
            0,
        )
        .unwrap();
    }
    assert_eq!(
        send_rpc(
            &mut gsp,
            &mut idx,
            0,
            &mut cmdq,
            &mut scratch,
            func::NOP,
            &[0; 8],
            0
        )
        .unwrap_err(),
        NvStatus(0x1a)
    );
    assert_eq!(idx.next_seq, 3);
}

#[test]
fn legacy_fragmented_send_and_reassembled_reply_with_faults() {
    const PAGES: u32 = 16;
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let mut cmdq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut msgq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut scratch = vec![0u8; 4 * MSG_PAGE_BYTES];
    let payload: Vec<u8> = (0..9000u32).map(|i| i as u8).collect();
    let max_rpc = RPC_HEADER_BYTES + 3000;
    let (start, packets) = send_rpc_fragmented(
        &mut gsp,
        &mut idx,
        0,
        &mut cmdq,
        &mut scratch,
        func::GSP_RM_CONTROL,
        &payload,
        0,
        max_rpc,
    )
    .unwrap();
    assert_eq!((start, packets), (0, 3));
    gsp.cmd_head = idx.tx_head;
    gsp.process(&cmdq);
    assert!(gsp.violations.is_empty(), "{:?}", gsp.violations);
    let seen: Vec<u32> = gsp.requests.iter().map(|r| r.function).collect();
    assert_eq!(
        seen,
        [
            func::GSP_RM_CONTROL,
            func::CONTINUATION_RECORD,
            func::CONTINUATION_RECORD
        ]
    );

    // Reply split into primary + continuation records, reassembled by the driver.
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let mut splitter =
        ContinuationSplitter::new(func::GSP_RM_CONTROL, &payload, 100, 0, max_rpc).unwrap();
    let mut seq = 100;
    let mut reply_pages = Vec::new();
    while let Some((hdr, chunk)) = splitter.next_chunk() {
        let hdr = RpcHeader {
            rpc_result: 0,
            rpc_result_private: 0,
            ..hdr
        };
        reply_pages.push((seq, hdr, chunk.to_vec()));
        seq += 1;
    }
    for (s, hdr, chunk) in &reply_pages {
        gsp.reply(&mut msgq, *s, hdr, chunk);
    }
    let mut out = vec![0u8; payload.len()];
    let (status, got) = recv_rpc_reassembled(
        &mut gsp,
        &mut idx,
        0,
        &mut msgq,
        &mut scratch,
        func::GSP_RM_CONTROL,
        100,
        &mut out,
    )
    .unwrap();
    assert_eq!((status, got), (NvStatus(0), payload.len()));
    assert_eq!(out, payload);

    // Skipped continuation sequence: the first CONTINUATION_RECORD's RPC header sequence is
    // skipped; the elements' own seq_num stay consecutive. Master refuses it with 0x25
    // (ContinuationAssembler::push, gsp_rpc.rs:1544-1545, mapped at gsp_transport.rs:443-444).
    // That is master's own check. For a bidirectional large RPC, stock _issueRpcLarge waits for
    // CONTINUATION_RECORD at the next sequence (rpc.c:2164-2171); a record with another RPC
    // sequence does not match (kernel_gsp.c:1814-1815), is logged as an unexpected event and
    // dropped (:1648-1658), and the wait ends in NV_ERR_TIMEOUT (0x65, :2473-2477).
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    for (i, (s, hdr, chunk)) in reply_pages.iter().enumerate() {
        let hdr = RpcHeader {
            sequence: if i == 1 { *s + 5 } else { *s },
            ..*hdr
        };
        gsp.reply(&mut msgq, *s, &hdr, chunk);
    }
    assert_eq!(
        recv_rpc_reassembled(
            &mut gsp,
            &mut idx,
            0,
            &mut msgq,
            &mut scratch,
            func::GSP_RM_CONTROL,
            100,
            &mut out
        )
        .unwrap_err(),
        NvStatus(0x25)
    );

    // Reply cut short after the primary: timeout. Same status as stock, whose wait for the next
    // CONTINUATION_RECORD times out with NV_ERR_TIMEOUT (rpc.c:2171-2187, kernel_gsp.c:2473-2477);
    // master's recv_rpc_reassembled returns it as soon as the ring is empty (gsp_transport.rs:440).
    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    gsp.reply(&mut msgq, 100, &reply_pages[0].1, &reply_pages[0].2);
    assert_eq!(
        recv_rpc_reassembled(
            &mut gsp,
            &mut idx,
            0,
            &mut msgq,
            &mut scratch,
            func::GSP_RM_CONTROL,
            100,
            &mut out
        )
        .unwrap_err(),
        NV_ERR_TIMEOUT
    );
}

/// Same statuses as stock: `kgspWaitForRmInitDone_IMPL` fails with `rpcRecvPoll`'s
/// `NV_ERR_TIMEOUT` when `GSP_INIT_DONE` never comes, and otherwise returns the event's
/// `rpc_result` (kernel_gsp.c:5266-5273). `0x57` is an arbitrary non-zero result.
#[test]
fn legacy_init_done_wait_times_out_and_reports_failure() {
    const PAGES: u32 = 4;
    let mut msgq = vec![0u8; PAGES as usize * MSG_PAGE_BYTES];
    let mut scratch = vec![0u8; 2 * MSG_PAGE_BYTES];

    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    assert_eq!(
        wait_for_rm_init_done(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch, 8).unwrap_err(),
        NV_ERR_TIMEOUT
    );

    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let hdr = legacy_rpc(event::GSP_INIT_DONE, 0, &[0; 8]);
    gsp.reply(&mut msgq, 0, &hdr, &[0; 8]);
    wait_for_rm_init_done(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch, 8).unwrap();

    let mut gsp = LegacyGsp::new(PAGES);
    let mut idx = RingIndices::new(PAGES);
    let hdr = RpcHeader {
        rpc_result: 0x57,
        ..legacy_rpc(event::GSP_INIT_DONE, 0, &[0; 8])
    };
    gsp.reply(&mut msgq, 0, &hdr, &[0; 8]);
    assert_eq!(
        wait_for_rm_init_done(&mut gsp, &mut idx, 0, &mut msgq, &mut scratch, 8).unwrap_err(),
        NvStatus(0x57)
    );
}
