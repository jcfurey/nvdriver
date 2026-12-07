extern crate std;
use super::*;
use std::{collections::BTreeMap, string::String, vec, vec::Vec};

struct Model {
    lock: bool,
    event: NvStatus,
    unavailable: bool,
    calls: Vec<String>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            lock: false,
            event: NvStatus::OK,
            unavailable: false,
            calls: Vec::new(),
        }
    }
}

impl ConstructServices for Model {
    fn timer_lock_create(&mut self) -> Result<bool, NvStatus> {
        if self.unavailable {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        self.calls.push("lock".into());
        Ok(self.lock)
    }
    fn timer_lock_unavailable(&mut self) {
        self.calls.push("print 41".into());
    }
    fn timer_event_create_24f8(&mut self) -> Result<NvStatus, NvStatus> {
        self.calls.push("event 24f8".into());
        Ok(self.event)
    }
    fn timer_event_create_failed(&mut self, status: NvStatus) {
        self.calls
            .push(std::format!("print+assert 41 {:x}", status.0));
    }
}

fn stores(built: &Constructed) -> Vec<(u32, Value)> {
    let mut all = Vec::new();
    built.for_each_store(|offset, value| all.push((offset, value)));
    all
}

/// The GV100 path (OBJTMR+24b clear): every store of _nv059547rm and
/// _nv049710rm, from the disassembly [D].
#[test]
fn the_gv100_constructor_stores_the_pools_and_the_retry_count() {
    let mut model = Model {
        lock: true,
        ..Model::default()
    };
    let (built, status) = construct_engine(&mut model, false).unwrap();
    assert_eq!(status, NvStatus::OK);
    assert_eq!(model.calls, ["lock"]);
    assert_eq!(built.retry_times_2510(), 3);
    let all = stores(&built);
    // 5 + 3 * 96 + 2 + 36 + 2 stores, no offset twice.
    assert_eq!(all.len(), 333);
    let by_offset: BTreeMap<u32, Value> = all.iter().copied().collect();
    assert_eq!(by_offset.len(), all.len());
    assert_eq!(
        &all[..5],
        [
            (0x251c, Value::Byte(0)),
            (0x2500, Value::Lock),
            (0x250, Value::Quad(0)),
            (0x258, Value::Quad(0)),
            (0x260, Value::Object(0x268)),
        ]
    );
    // Loop of _nv059547rm: first entry, the one the loop ends on, and the
    // three stores after the loop (+2060, +2048, +2038).
    // In the loop each entry stores +48, then +30, then +20; the last entry
    // is peeled after the loop in the same order.
    assert_eq!(
        &all[5..8],
        [
            (0x2b0, Value::Object(0x2b8)),
            (0x298, Value::Byte(0)),
            (0x288, Value::Byte(1)),
        ]
    );
    for index in 0..ALARM_ENTRIES {
        let entry = ALARM_POOL + index * ALARM_ENTRY_BYTES;
        let at = 5 + 3 * index as usize;
        let offsets: Vec<u32> = all[at..at + 3].iter().map(|(offset, _)| *offset).collect();
        assert_eq!(offsets, [entry + 0x48, entry + 0x30, entry + 0x20]);
    }
    assert_eq!(
        &all[290..293],
        [
            (0x2060, Value::Quad(0)),
            (0x2048, Value::Byte(0)),
            (0x2038, Value::Byte(1)),
        ]
    );
    assert_eq!(by_offset[&0x2b0], Value::Object(0x2b8));
    assert_eq!(by_offset[&0x298], Value::Byte(0));
    assert_eq!(by_offset[&0x288], Value::Byte(1));
    assert_eq!(by_offset[&0x2010], Value::Object(0x2018));
    assert_eq!(by_offset[&0x2060], Value::Quad(0));
    assert_eq!(by_offset[&0x2048], Value::Byte(0));
    assert_eq!(by_offset[&0x2038], Value::Byte(1));
    // _nv049710rm: +2068, head +2070, links to +24d8, null at +24f0.
    assert_eq!(by_offset[&0x2068], Value::Quad(0));
    assert_eq!(by_offset[&0x2070], Value::Object(0x2078));
    assert_eq!(by_offset[&0x2090], Value::Object(0x2098));
    assert_eq!(by_offset[&0x24d0], Value::Object(0x24d8));
    assert_eq!(by_offset[&0x24f0], Value::Quad(0));
    assert!(!by_offset.contains_key(&0x24f8));
    assert_eq!(
        &all[all.len() - 2..],
        [(0x2510, Value::Quad(3)), (0x2520, Value::Quad(0))]
    );
}

#[test]
fn a_missing_lock_stores_null_and_returns_insufficient_resources() {
    let mut model = Model::default();
    let (built, status) = construct_engine(&mut model, true).unwrap();
    assert_eq!(status, NvStatus::INSUFFICIENT_RESOURCES);
    // The event is never reached: the early return is before _nv049710rm.
    assert_eq!(model.calls, ["lock", "print 41"]);
    assert_eq!(built.event_24f8, None);
    assert_eq!(
        stores(&built),
        vec![(0x251c, Value::Byte(0)), (0x2500, Value::Quad(0))]
    );
    assert_eq!(built.retry_times_2510(), 0);
}

#[test]
fn the_24f8_event_status_is_reported_and_ignored() {
    for (event, calls) in [
        (NvStatus::OK, &["lock", "event 24f8"][..]),
        (
            NvStatus(0x51),
            &["lock", "event 24f8", "print+assert 41 51"][..],
        ),
    ] {
        let mut model = Model {
            lock: true,
            event,
            ..Model::default()
        };
        let (built, status) = construct_engine(&mut model, true).unwrap();
        assert_eq!(status, NvStatus::OK);
        assert_eq!(model.calls, calls);
        assert_eq!(built.event_24f8, Some(event));
        assert_eq!(stores(&built).len(), 333);
    }
}

#[test]
fn an_unavailable_service_is_the_outer_error() {
    let mut model = Model {
        unavailable: true,
        ..Model::default()
    };
    assert_eq!(
        construct_engine(&mut model, false),
        Err(NvStatus::NOT_SUPPORTED)
    );
}
