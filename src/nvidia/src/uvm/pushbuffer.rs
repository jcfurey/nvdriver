//! 580.178.04 GPFIFO pushbuffer method header, Copy Engine DMA (`C3B5`–`C9B5`),
//! and Host 64-bit Semaphore (`C46F`–`CA6F`) packet encoders.
//!
//! Every subchannel ID, method offset, and `NVB06F_DMA` / `NVC3B5_LAUNCH_DMA` /
//! `NVC46F_SEM_EXECUTE` bitfield is verified bit-for-bit against C-compiled
//! 580.178.04 headers (`cla06fsubch.h`, `clb06f.h`, `clc3b5.h`, `clc46f.h`,
//! `uvm_push_macros.h`) by `tools/mock_gv100_diff.py` (`uvm_pushbuffer_and_ce_method_c_parity`).

pub const SUBCH_HOST: u32 = 0;
pub const SUBCH_3D: u32 = 0;
pub const SUBCH_COMPUTE: u32 = 1;
pub const SUBCH_COPY_ENGINE: u32 = 4;
pub const SUBCH_SW: u32 = 5;

pub const DMA_SEC_OP_INC_METHOD: u32 = 1 << 29;
pub const DMA_SEC_OP_NON_INC_METHOD: u32 = 3 << 29;
pub const DMA_SEC_OP_IMMD_DATA_METHOD: u32 = 4 << 29;
pub const DMA_SEC_OP_ONE_INC: u32 = 5 << 29;

/// `UVM_METHOD_INC(subch, address, count)` from `uvm_push_macros.h` / `clb06f.h`.
pub const fn method_inc(subch: u32, address: u32, count: u32) -> u32 {
    DMA_SEC_OP_INC_METHOD
        | ((count & 0x1fff) << 16)
        | ((subch & 0x7) << 13)
        | ((address >> 2) & 0x0fff)
}

/// `UVM_METHOD_NONINC(subch, address, count)` from `uvm_push_macros.h` / `clb06f.h`.
pub const fn method_noninc(subch: u32, address: u32, count: u32) -> u32 {
    DMA_SEC_OP_NON_INC_METHOD
        | ((count & 0x1fff) << 16)
        | ((subch & 0x7) << 13)
        | ((address >> 2) & 0x0fff)
}

/// `NVB06F_DMA_SEC_OP_IMMD_DATA_METHOD` inline immediate-data method header.
pub const fn method_immd(subch: u32, address: u32, immd_val: u32) -> u32 {
    DMA_SEC_OP_IMMD_DATA_METHOD
        | ((immd_val & 0x1fff) << 16)
        | ((subch & 0x7) << 13)
        | ((address >> 2) & 0x0fff)
}

// Copy Engine DMA methods (`clc3b5.h` / `clc5b5.h` / `clc6b5.h` / `clc8b5.h` / `clc9b5.h`).
pub const CE_LAUNCH_DMA: u32 = 0x300;
pub const CE_OFFSET_IN_UPPER: u32 = 0x400;
pub const CE_OFFSET_IN_LOWER: u32 = 0x404;
pub const CE_OFFSET_OUT_UPPER: u32 = 0x408;
pub const CE_OFFSET_OUT_LOWER: u32 = 0x40c;
pub const CE_LINE_LENGTH_IN: u32 = 0x418;
pub const CE_SET_REMAP_CONST_A: u32 = 0x700;
pub const CE_SET_REMAP_COMPONENTS: u32 = 0x708;

/// `NVC3B5_LAUNCH_DMA` flags for a pipelined single-line pitch-to-pitch memcopy with flush.
pub const CE_LAUNCH_MEMCOPY_PIPELINED: u32 = 0x0000_0185;
/// `NVC3B5_LAUNCH_DMA` flags for a pipelined pitch memset using `SET_REMAP_CONST_A`.
pub const CE_LAUNCH_MEMSET_REMAP: u32 = 0x0000_0585;

// Host GPFIFO 64-bit semaphore methods (`clc46f.h` / `clc86f.h` / `clca6f.h`).
pub const HOST_SEM_ADDR_LO: u32 = 0x5c;
pub const HOST_SEM_ADDR_HI: u32 = 0x60;
pub const HOST_SEM_PAYLOAD_LO: u32 = 0x64;
pub const HOST_SEM_PAYLOAD_HI: u32 = 0x68;
pub const HOST_SEM_EXECUTE: u32 = 0x6c;

/// `NVC46F_SEM_EXECUTE`: `OPERATION_RELEASE | RELEASE_WFI_EN | PAYLOAD_SIZE_64BIT | TIMESTAMP_DIS`.
pub const HOST_SEM_RELEASE_WFI_64BIT: u32 = 0x0110_0001;

/// Fixed-capacity `no_std` pushbuffer builder emitting 32-bit GPU command words.
pub struct PushBuffer<const N: usize> {
    words: [u32; N],
    len: usize,
}

impl<const N: usize> Default for PushBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PushBuffer<N> {
    pub const fn new() -> Self {
        Self {
            words: [0; N],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[u32] {
        &self.words[..self.len]
    }

    pub fn push_word(&mut self, word: u32) -> bool {
        if self.len >= N {
            return false;
        }
        self.words[self.len] = word;
        self.len += 1;
        true
    }

    /// Emit a contiguous pitch-to-pitch Copy Engine memcopy (`OFFSET_IN`, `OFFSET_OUT`,
    /// `LINE_LENGTH_IN`, `LAUNCH_DMA`). Returns `false` if buffer capacity is insufficient.
    pub fn push_ce_memcopy(&mut self, dst: u64, src: u64, len_bytes: u32) -> bool {
        if N.saturating_sub(self.len) < 9 {
            return false;
        }
        self.push_word(method_inc(SUBCH_COPY_ENGINE, CE_OFFSET_IN_UPPER, 4));
        self.push_word((src >> 32) as u32);
        self.push_word(src as u32);
        self.push_word((dst >> 32) as u32);
        self.push_word(dst as u32);
        self.push_word(method_inc(SUBCH_COPY_ENGINE, CE_LINE_LENGTH_IN, 1));
        self.push_word(len_bytes);
        self.push_word(method_inc(SUBCH_COPY_ENGINE, CE_LAUNCH_DMA, 1));
        self.push_word(CE_LAUNCH_MEMCOPY_PIPELINED);
        true
    }

    /// Emit a Host 64-bit WFI semaphore release (`NVC46F_SEM_ADDR_LO..SEM_EXECUTE`).
    pub fn push_host_semaphore_release64(&mut self, gpu_va: u64, payload: u64) -> bool {
        if N.saturating_sub(self.len) < 6 {
            return false;
        }
        self.push_word(method_inc(SUBCH_HOST, HOST_SEM_ADDR_LO, 5));
        self.push_word(gpu_va as u32);
        self.push_word((gpu_va >> 32) as u32);
        self.push_word(payload as u32);
        self.push_word((payload >> 32) as u32);
        self.push_word(HOST_SEM_RELEASE_WFI_64BIT);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_headers_match_580_c_headers() {
        assert_eq!(method_inc(SUBCH_COPY_ENGINE, CE_LAUNCH_DMA, 1), 0x2001_80c0);
        assert_eq!(method_noninc(SUBCH_HOST, HOST_SEM_ADDR_LO, 4), 0x6004_0017);
        assert_eq!(method_immd(SUBCH_COMPUTE, 0x0100, 0x42), 0x8042_2040);
    }

    #[test]
    fn push_ce_memcopy_and_host_semaphore_encode_exact_words() {
        let mut pb: PushBuffer<16> = PushBuffer::new();
        assert!(pb.push_ce_memcopy(0x0000_0001_2000_0000, 0x0000_0002_3000_0000, 0x1000));
        assert!(pb.push_host_semaphore_release64(0x0000_0007_0000_1000, 0x0000_0000_0000_002a));
        assert_eq!(
            pb.as_slice(),
            &[
                method_inc(SUBCH_COPY_ENGINE, CE_OFFSET_IN_UPPER, 4),
                0x2,
                0x3000_0000,
                0x1,
                0x2000_0000,
                method_inc(SUBCH_COPY_ENGINE, CE_LINE_LENGTH_IN, 1),
                0x1000,
                0x2001_80c0,
                0x0000_0185,
                method_inc(SUBCH_HOST, HOST_SEM_ADDR_LO, 5),
                0x0000_1000,
                0x7,
                0x2a,
                0x0,
                0x0110_0001,
            ]
        );
    }

    #[test]
    fn insufficient_capacity_fails_atomically_without_partial_emit() {
        let mut small_ce: PushBuffer<8> = PushBuffer::new();
        assert!(!small_ce.push_ce_memcopy(0x1000, 0x2000, 0x100));
        assert!(small_ce.as_slice().is_empty());

        let mut small_sem: PushBuffer<5> = PushBuffer::new();
        assert!(!small_sem.push_host_semaphore_release64(0x1000, 1));
        assert!(small_sem.as_slice().is_empty());
    }
}
