//! Little-endian scalar reads that zero-fill a short buffer instead of
//! panicking. This is the same contract as the original formatted readers
//! (`gpu::rom_bit::read`) and the ABI codecs' length-checked paths: malformed
//! or truncated hardware/oracle data reads as zero rather than taking the
//! driver down. Callers that must reject a short buffer check its length first.

/// Copy `N` bytes at `offset`, zero-filling any byte outside `bytes`.
pub(crate) fn array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = bytes
            .get(offset.saturating_add(index))
            .copied()
            .unwrap_or(0);
    }
    out
}

/// Read a `u16`; bytes past the end of `bytes` are zero.
pub(crate) fn u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(array(bytes, offset))
}

/// Read a `u32`; bytes past the end of `bytes` are zero.
pub(crate) fn u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(array(bytes, offset))
}

/// Read a `u64`; bytes past the end of `bytes` are zero.
pub(crate) fn u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(array(bytes, offset))
}
