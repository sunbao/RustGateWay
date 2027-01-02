//! Darwin in-process invalidation for previously verified requests.
//! Network and power changes invalidate all guards in this process, permanently.
//! No packet capture, process enumeration, or traffic inspection is involved.
use super::lifecycle_common::{Changes, Watches};
use std::io;

#[allow(unsafe_code)]
#[path = "lifecycle_macos/ffi.rs"]
mod ffi;

static CHANGES: Changes = Changes::new();

/// Keep one guard alive for a verified gateway context. A notification
/// invalidates all previously issued guards in this process, permanently.
/// Callers must discard the old request and reverify before starting fresh.
#[must_use]
pub struct ChangeGuard(Watches<ffi::Registration>);

impl ChangeGuard {
    /// Subscribe before establishing any connection or reviewing pending data.
    pub fn arm() -> io::Result<Self> {
        CHANGES.subscribe(ffi::Registration::new).map(Self)
    }

    /// False after any observed change. True is not upstream authorization:
    /// delivery of Darwin notifications is asynchronous.
    pub fn current(&self) -> bool {
        CHANGES.current(&self.0)
    }
}
