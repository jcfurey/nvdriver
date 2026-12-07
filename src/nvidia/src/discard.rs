//! Explicit discard of an advisory operation's status.
//!
//! Kernel MMIO writes, rollback/unwind calls and bookkeeping inserts in this
//! driver have no recovery path: the original driver's own code ignores the same
//! failures, and `#![no_std]` kernel builds have no log sink to report them to.
//! Saying so at the call site keeps a discarded status reviewable — `let _ = …`
//! hides whether the callee was fallible at all, and a future reader cannot tell
//! an intentional advisory drop from an accident.
pub(crate) fn status<_Status>(_status: _Status) {}
