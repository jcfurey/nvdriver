//! Original580059665 StateLoad and059564 OS-relative event scheduling.
//! Required backend tokens retain actual list/event/GPU/OS-timer ownership.
use super::{interrupt::Kind, ExecutedStatus};
use core::num::{NonZeroU32, NonZeroU64};
use nv_rs_abi::NvStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    MissingOsHandle,
    StartRejected(NvStatus),
}
/// No raw/synthesized event handle or successful absent provider is accepted.
/// Event/Gpu/Handle tokens must keep their actual owners alive across callbacks.
/// The backend retains the OS timer and list membership even on partial errors;
/// releasing a temporary token cannot free a queued/running event.
pub trait OsRelative {
    type Event;
    type Gpu;
    type Handle;
    /// Actual049086/005245 timer-parent resolution; executed before handle read.
    fn resolve_timer_gpu(&mut self) -> Result<Self::Gpu, NvStatus>;
    fn os_handle(&mut self, event: &Self::Event) -> Result<Option<Self::Handle>, NvStatus>;
    /// Actual Linux049822 returns executedNV_OK after the void OS call.
    /// Linux primitive admission/lifetime failures remain outerErr; do not
    /// turn an errno into an invented executed nonzero NVstatus.
    fn start_nano_timer(
        &mut self,
        gpu: &Self::Gpu,
        handle: &Self::Handle,
        nanoseconds: NonZeroU64,
    ) -> Result<ExecutedStatus, NvStatus>;
    fn event_flags(&mut self, event: &Self::Event) -> Result<u32, NvStatus>;
    fn set_event_flags(&mut self, event: &Self::Event, flags: u32) -> Result<(), NvStatus>;
    fn diagnostic(&mut self, event: Diagnostic) -> Result<(), NvStatus>;
}
/// Original zero delay becomes1ns, not an absent timer. OR bit2 after the
/// executed call AND its failure diagnostic, rereading callback-mutated flags.
/// Executed start failure still marks queued; unavailable service never does.
pub fn schedule_os_relative<B: OsRelative>(
    backend: &mut B,
    event: &B::Event,
    delay_ns: u64,
) -> Result<ExecutedStatus, NvStatus> {
    let gpu = backend.resolve_timer_gpu()?;
    let Some(handle) = backend.os_handle(event)? else {
        backend.diagnostic(Diagnostic::MissingOsHandle)?;
        return Ok(ExecutedStatus::completed(NvStatus(0x3f)));
    };
    let delay = NonZeroU64::new(delay_ns).unwrap_or(NonZeroU64::MIN);
    let executed = backend.start_nano_timer(&gpu, &handle, delay)?;
    if executed.status() != NvStatus::OK {
        backend.diagnostic(Diagnostic::StartRejected(executed.status()))?;
    }
    let flags = backend.event_flags(event)?;
    backend.set_event_flags(event, flags | 4)?;
    Ok(executed)
}
/// Actual timer-list lock, snapshot and link ownership. Each returned token
/// pins a real node. Mutations during hardware/start callbacks must be visible
/// to the later explicit rereads below; an entry cannot be freed while pinned.
pub trait StateLoad: OsRelative {
    type Alarm;
    /// Snapshot timer258 after the initial250 predicate read, before callbacks.
    fn os_active_head(&mut self) -> Result<Option<Self::Event>, NvStatus>;
    fn alarm_active_head(&mut self) -> Result<Option<Self::Alarm>, NvStatus>;
    fn callback_kind(&mut self) -> Result<Kind, NvStatus>;
    /// Only the low byte is consumed, even if upper bits are nonzero.
    fn callback_pending(&mut self, kind: Kind) -> Result<u32, NvStatus>;
    fn alarm_deadline_ns(&mut self, event: &Self::Alarm) -> Result<u64, NvStatus>;
    /// Compose actual alarm::schedule(016384). Ignore only executed receipts;
    /// unavailable/partial failure stays Err and retains that alarm owner state.
    fn rearm_alarm(&mut self, deadline_ns: u64) -> Result<(), NvStatus>;
    /// Actual selected1a0/1f8 enable callback, with current kind reread first.
    fn enable_callback(&mut self, kind: Kind) -> Result<ExecutedStatus, NvStatus>;
    fn monotonic_ns(&mut self) -> Result<u64, NvStatus>;
    fn set_os_start_ns(&mut self, event: &Self::Event, start_ns: u64) -> Result<(), NvStatus>;
    fn os_period_ns(&mut self, event: &Self::Event) -> Result<u64, NvStatus>;
    /// Read current48 link AFTER scheduling, not a presnapshotted traversal.
    fn next_os_event(&mut self, event: &Self::Event) -> Result<Option<Self::Event>, NvStatus>;
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    pub os_events_visited: u32,
    pub ignored_os_failures: u32,
    pub last_os_status: Option<NvStatus>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureReason {
    Unavailable(NvStatus),
    SafetyLimit,
}
/// Retain current actual OS-event token on error, including a token snapshotted
/// before hardware callbacks changed the list. No automatic restart is implied.
pub struct Failure<E> {
    pub reason: FailureReason,
    pub receipt: Receipt,
    pub cursor: Option<E>,
}
/// Returns original NV_OK only after actual backend execution. The caller's
/// list bound is a safety limit, never converted to an original timeout/status.
/// Original059665 ignores flags argument, inner rearm/enable executed statuses,
/// and every059564 executed status, but not unavailable replacement services.
pub fn state_load<B: StateLoad>(
    backend: &mut B,
    _flags: u32,
    max_os_events: NonZeroU32,
) -> Result<Receipt, Failure<B::Event>> {
    let mut receipt = Receipt::default();
    let alarm_present = match backend.alarm_active_head() {
        Ok(value) => value.is_some(),
        Err(status) => {
            return Err(Failure {
                reason: FailureReason::Unavailable(status),
                receipt,
                cursor: None,
            })
        }
    };
    let mut cursor = match backend.os_active_head() {
        Ok(value) => value,
        Err(status) => {
            return Err(Failure {
                reason: FailureReason::Unavailable(status),
                receipt,
                cursor: None,
            })
        }
    };
    let hardware = (|| {
        if alarm_present {
            let kind = backend.callback_kind()?;
            if backend.callback_pending(kind)? as u8 != 0
                && let Some(head) = backend.alarm_active_head()?
            {
                let deadline = backend.alarm_deadline_ns(&head)?;
                backend.rearm_alarm(deadline)?;
            }
            // Rearm/pending may change kind. The original reloads248 here.
            let kind = backend.callback_kind()?;
            let _executed = backend.enable_callback(kind)?;
        }
        Ok::<(), NvStatus>(())
    })();
    if let Err(status) = hardware {
        return Err(Failure {
            reason: FailureReason::Unavailable(status),
            receipt,
            cursor,
        });
    }
    while let Some(event) = cursor.take() {
        if receipt.os_events_visited == max_os_events.get() {
            return Err(Failure {
                reason: FailureReason::SafetyLimit,
                receipt,
                cursor: Some(event),
            });
        }
        let result = (|| {
            let now = backend.monotonic_ns()?;
            let period = backend.os_period_ns(&event)?;
            backend.set_os_start_ns(&event, now)?;
            let executed = schedule_os_relative(backend, &event, period)?;
            receipt.os_events_visited += 1;
            receipt.last_os_status = Some(executed.status());
            if executed.status() != NvStatus::OK {
                receipt.ignored_os_failures += 1;
            }
            backend.next_os_event(&event)
        })();
        match result {
            Ok(next) => cursor = next,
            Err(status) => {
                return Err(Failure {
                    reason: FailureReason::Unavailable(status),
                    receipt,
                    cursor: Some(event),
                })
            }
        }
    }
    Ok(receipt)
}
#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;
