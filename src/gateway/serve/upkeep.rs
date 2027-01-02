//! The gateway owns the schedule. Neither the user nor a request can trigger
//! an edit, switch providers, select a session or confer a receiver identity.
use super::{Binding, Coverage, Duration, Instant, Ordering, Session, io};
use crate::gateway::{
    coverage::{self, Invalidation},
    recipe::Change,
};
use std::sync::{MutexGuard, TryLockError};

// A reconciliation interval is not a bound on how long direct access is safe.
// Enforcing egress during drift is a separate, still unverified system task.
const CHECK_AGAIN: Duration = Duration::from_secs(5);

pub(super) struct Maintenance {
    next: Instant,
    installed: bool,
}

impl Maintenance {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next: now,
            installed: false,
        }
    }

    pub(super) fn poll<'a, 'r: 'a>(
        &mut self,
        now: Instant,
        session: &Session,
        binding: impl FnOnce() -> io::Result<&'a Binding<'r>>,
        report: &mut dyn FnMut(&str),
    ) -> io::Result<()> {
        if !session.active() {
            session.retire();
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !session.changed.load(Ordering::Acquire) {
            // A stalled worker may never get to its callback. Expiry must
            // wake the idle view without triggering an application edit.
            match session.coverage.try_lock() {
                Ok(mut row) => session.expire_reviews(&mut row, Instant::now()),
                Err(TryLockError::WouldBlock) => (),
                Err(TryLockError::Poisoned(_)) => return Err(io::ErrorKind::Other.into()),
            }
            if now < self.next && !session.changed.load(Ordering::Acquire) {
                return Ok(());
            }
        }
        binding()
            .and_then(|binding| self.update(now, session, binding, report))
            .inspect_err(|_| session.retire())
    }

    fn update(
        &mut self,
        now: Instant,
        session: &Session,
        binding: &Binding<'_>,
        report: &mut dyn FnMut(&str),
    ) -> io::Result<()> {
        if now >= self.next {
            let still_current = || session.sources_current(binding);
            if !still_current() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let change = binding
                .reconcile_if(&session.receiver.certificate, still_current)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            if !still_current() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Losing both the application file and its journal can look like
            // an initial install. It still ends the previous proof period.
            if change == Change::Repaired || (self.installed && change == Change::Installed) {
                session
                    .coverage
                    .lock()
                    .map_err(|_| io::ErrorKind::Other)?
                    .invalidate(Invalidation::ConfigurationDrift);
                session.changed.store(true, Ordering::Release);
            }
            self.installed = true;
            if change != Change::Unchanged {
                report(change.disclosure());
            }
            self.next = now + CHECK_AGAIN;
        }
        if session.changed.load(Ordering::Acquire) {
            let row = session.refresh_evidence(binding)?;
            if !session.active() {
                // The dispatcher publishes the terminal status on exit.
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let view = coverage::render_text(std::slice::from_ref(&row));
            session.changed.store(false, Ordering::Release);
            drop(row);
            report(&view);
        }
        Ok(())
    }
}

impl Session {
    pub(super) fn expire_reviews(&self, row: &mut Coverage, now: Instant) {
        if row.expire_reviews(now) {
            self.changed.store(true, Ordering::Release);
        }
    }

    /// Use the same freshness checks for queued views and completed requests.
    /// Adapter callbacks, disk reads and caller checks stay outside the lock.
    /// Only the in-memory observation and its invalidation are committed together.
    pub(super) fn with_evidence(
        &self,
        binding: &Binding<'_>,
        owns: impl Fn() -> bool,
        record: impl FnOnce(&mut Coverage, bool),
    ) -> io::Result<(MutexGuard<'_, Coverage>, bool)> {
        let mut drift = false;
        let (mut row, owned) = loop {
            let authorized = self.active() && self.verified_grant(binding);
            // A restoration during lock contention cannot erase an observed
            // gap. Repeat the live checks, retaining only the negative result.
            drift |= authorized && !binding.published_configuration_matches();
            if !authorized || !self.snapshot.current() || !self.active() {
                self.snapshot.revoke();
            }
            // A new login may have taken over during the slow checks.
            let owned = owns();
            match self.coverage.try_lock() {
                Ok(row) => break (row, owned),
                Err(TryLockError::Poisoned(_)) => return Err(io::ErrorKind::Other.into()),
                Err(TryLockError::WouldBlock) => {
                    // Do not publish the result of checks that preceded a wait.
                    #[cfg(test)]
                    if let Some(wait) = &self.evidence_wait {
                        wait.send(()).unwrap();
                    }
                    drop(self.coverage.lock().map_err(|_| io::ErrorKind::Other)?);
                }
            }
        };
        self.expire_reviews(&mut row, Instant::now());
        record(&mut row, owned);
        let issue = if !self.active() {
            self.snapshot.revoke();
            Some(Invalidation::Unavailable)
        } else if drift {
            Some(Invalidation::ConfigurationDrift)
        } else {
            None
        };
        if let Some(issue) = issue {
            let before = row.status().issue;
            row.invalidate(issue);
            if row.status().issue != before {
                self.changed.store(true, Ordering::Release);
            }
        }
        Ok((row, owned))
    }

    pub(super) fn refresh_evidence(
        &self,
        binding: &Binding<'_>,
    ) -> io::Result<MutexGuard<'_, Coverage>> {
        self.with_evidence(binding, || false, |_, _| {})
            .map(|(row, _)| row)
    }

    pub(super) fn stopped(&self, report: &mut dyn FnMut(&str)) {
        let Ok(mut row) = self.coverage.lock() else {
            return;
        };
        row.invalidate(Invalidation::GatewayStopped);
        let view = coverage::render_text(std::slice::from_ref(&row));
        drop(row);
        report(&view);
    }
}
