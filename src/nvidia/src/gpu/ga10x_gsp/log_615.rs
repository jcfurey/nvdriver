// SPDX-License-Identifier: MIT
//! Bare-metal R615 LibOS packed log records (liblogdecode.c and libos_log.h).
use super::{rd64, Error, Result};

pub const MAX_RECORDS: usize = 4;
pub const MAX_RECORD_WORDS: usize = 2 + 20; // metadata, timestamp, up to LIBOS_LOG_MAX_ARGS
const TAIL_WORDS: usize = MAX_RECORDS * MAX_RECORD_WORDS;
const EAGAIN: i32 = -11;

fn read_put(
    read: &mut impl FnMut(u64) -> core::result::Result<u32, i32>,
) -> core::result::Result<u64, i32> {
    let high = read(4)?;
    let low = read(0)?;
    if high != read(4)? {
        return Err(EAGAIN);
    }
    Ok((u64::from(high) << 32) | u64::from(low))
}

/// Copy the newest published words into CPU-owned scratch. Offset zero holds PUT,
/// a count of u64 words. Slot one starts the ring and may wrap within a record.
/// The caller supplies coherent single-word reads and a DMA read barrier.
pub fn snapshot(
    ring_bytes: u64,
    scratch: &mut [u8],
    mut read: impl FnMut(u64) -> core::result::Result<u32, i32>,
    mut barrier: impl FnMut() -> core::result::Result<(), i32>,
) -> core::result::Result<(u64, &[u8]), i32> {
    if ring_bytes < 24 || !ring_bytes.is_multiple_of(8) || scratch.len() < TAIL_WORDS * 8 {
        return Err(-22);
    }
    let entries = ring_bytes / 8 - 1;
    for _ in 0..2 {
        let put = match read_put(&mut read) {
            Err(EAGAIN) => continue,
            other => other?,
        };
        let words = put.min(entries).min(TAIL_WORDS as u64);
        barrier()?;
        for (pos, dest) in (put - words..put).zip(scratch.as_chunks_mut::<8>().0) {
            let offset = (1 + pos % entries) * 8;
            dest[..4].copy_from_slice(&read(offset)?.to_le_bytes());
            dest[4..].copy_from_slice(&read(offset + 4)?.to_le_bytes());
        }
        barrier()?;
        match read_put(&mut read) {
            Ok(end) if end == put => return Ok((put, &scratch[..words as usize * 8])),
            Ok(_) | Err(EAGAIN) => continue,
            Err(errno) => return Err(errno),
        }
    }
    Err(EAGAIN)
}

pub struct Record<'a> {
    pub metadata: u64,
    pub timestamp: u64,
    pub args: &'a [u8],
}

/// Remove one complete timestamped record, newest first. Keep the cursor at the
/// failing footer for diagnostics if the metadata is unpacked or the tail is short.
pub fn pop_record<'a>(tail: &mut &'a [u8]) -> Result<Record<'a>> {
    let len = tail.len();
    if len < 16 || !len.is_multiple_of(8) {
        return Err(Error::Truncated);
    }
    let metadata = rd64(tail, len - 16)?;
    let words = ((metadata >> 48) & 0xff) as usize;
    if metadata >> 56 == 0 || !(2..=MAX_RECORD_WORDS).contains(&words) {
        return Err(Error::Unsupported);
    }
    let start = len.checked_sub(words * 8).ok_or(Error::Truncated)?;
    let record = Record {
        metadata,
        timestamp: rd64(tail, len - 8)?,
        args: &tail[start..len - 16],
    };
    *tail = &tail[..start];
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn retries_moving_put_and_discards_unstable_snapshots() {
        let mut scratch = [0; TAIL_WORDS * 8];
        for settle in [true, false] {
            let put = Cell::new(1);
            let barriers = Cell::new(0);
            let result = snapshot(
                4096,
                &mut scratch,
                |off| {
                    Ok(match off {
                        0 => put.get(),
                        4 => 0,
                        8 | 16 => put.get(),
                        12 | 20 => 0,
                        _ => unreachable!(),
                    })
                },
                || {
                    let next = barriers.get() + 1;
                    barriers.set(next);
                    if next == 2 || (!settle && next == 4) {
                        put.set(put.get() + 1);
                    }
                    Ok(())
                },
            );
            if settle {
                let (end, tail) = result.unwrap();
                assert_eq!(end, 2);
                assert_eq!(tail.len(), 16);
                assert_eq!((rd64(tail, 0), rd64(tail, 8)), (Ok(2), Ok(2)));
            } else {
                assert_eq!(result, Err(EAGAIN));
            }
            assert_eq!(barriers.get(), 4);
        }
    }

    #[test]
    fn handles_empty_ring_torn_cursor_and_read_errors() {
        let mut scratch = [0; TAIL_WORDS * 8];
        assert_eq!(
            snapshot(
                65536,
                &mut scratch,
                |off| {
                    assert!(off < 8);
                    Ok(0)
                },
                || Ok(())
            ),
            Ok((0, &[][..]))
        );
        let mut high = 0;
        assert_eq!(
            snapshot(
                65536,
                &mut scratch,
                |off| {
                    assert!(off < 8);
                    if off == 4 {
                        high += 1;
                    }
                    Ok(high)
                },
                || unreachable!()
            ),
            Err(EAGAIN)
        );
        assert_eq!(
            snapshot(4096, &mut scratch, |_| Err(-19), || unreachable!()),
            Err(-19)
        );
        assert_eq!(snapshot(4096, &mut scratch, |_| Ok(0), || Err(-5)), Err(-5));
    }

    #[test]
    fn bounds_a_long_running_producer_to_the_newest_words() {
        let mut scratch = [0; TAIL_WORDS * 8];
        let entries = 8191;
        let (end, tail) = snapshot(
            (entries + 1) * 8,
            &mut scratch,
            |off| {
                assert!(off < (entries + 1) * 8);
                Ok(if off < 8 {
                    u32::MAX
                } else if off.is_multiple_of(8) {
                    (off / 8) as u32
                } else {
                    0
                })
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(end, u64::MAX);
        assert_eq!(tail.len(), TAIL_WORDS * 8);
        for (word, pos) in tail
            .as_chunks::<8>()
            .0
            .iter()
            .zip(end - TAIL_WORDS as u64..end)
        {
            assert_eq!(rd64(word, 0).unwrap(), 1 + pos % entries);
        }
    }

    #[test]
    fn accepts_only_complete_packed_records() {
        let mut words = [0u8; MAX_RECORD_WORDS * 8];
        let footer = words.len() - 16;
        for (metadata, expected) in [
            (0x0002_0000_0000_0000u64, Error::Unsupported),
            (0x0201_0000_0000_0000, Error::Unsupported),
            (0x0217_0000_0000_0000, Error::Unsupported),
            (0x0216_0000_0000_0000, Error::Truncated),
        ] {
            words[footer..footer + 8].copy_from_slice(&metadata.to_le_bytes());
            let mut short = &words[8..];
            assert_eq!(pop_record(&mut short).err(), Some(expected));
            assert_eq!(short, &words[8..]);
        }
        let mut full = &words[..];
        assert_eq!(pop_record(&mut full).unwrap().args.len(), 20 * 8);
        assert!(full.is_empty());
    }
}
