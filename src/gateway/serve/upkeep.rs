//! The gateway owns the schedule. Neither the user nor a request can trigger
//! an edit, switch providers, select a session or confer a receiver identity.
use super::{Binding, Duration, Instant, Ordering, Session, io};
use crate::gateway::{
    coverage::{self, Invalidation},
    recipe::Change,
};

// A reconciliation interval is not a bound on how long direct access is safe.
// Enforcing egress during drift is a separate, still unverified system task.
const CHECK_AGAIN: Duration = Duration::from_secs(5);

pub(super) struct Maintenance {
    next: Instant,
}

impl Maintenance {
    pub(super) fn new(now: Instant) -> Self {
        Self { next: now }
    }

    pub(super) fn poll<'a, 'r: 'a>(
        &mut self,
        now: Instant,
        session: &Session,
        binding: impl FnOnce() -> io::Result<&'a Binding<'r>>,
        report: &mut dyn FnMut(&str),
    ) -> io::Result<()> {
        let valid = || {
            !session.snapshot.revoked()
                && session.admission.current()
                && session.route.target.current()
        };
        if !valid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if now >= self.next {
            let binding = binding()?;
            let pin = &session.receiver.certificate;
            binding
                .confirm_route(pin, &session.route.image, &session.route.target.authority)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            if !session.snapshot.current() || !valid() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let still_current = || valid() && session.snapshot.current() && valid();
            let change = binding
                .reconcile_if(pin, still_current)
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            if !still_current() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if change == Change::Repaired {
                session
                    .coverage
                    .lock()
                    .map_err(|_| io::ErrorKind::Other)?
                    .invalidate(Invalidation::ConfigurationDrift);
                session.changed.store(true, Ordering::Release);
            }
            if change != Change::Unchanged {
                report(change.disclosure());
            }
            self.next = now + CHECK_AGAIN;
        }
        if session.changed.swap(false, Ordering::AcqRel) {
            session.report(report, None);
        }
        Ok(())
    }
}

impl Session {
    fn report(&self, report: &mut dyn FnMut(&str), reason: Option<Invalidation>) {
        let Ok(mut row) = self.coverage.lock() else {
            return;
        };
        if let Some(issue) = reason {
            row.invalidate(issue);
        }
        let view = coverage::render_text(std::slice::from_ref(&row));
        drop(row);
        report(&view);
    }

    pub(super) fn stopped(&self, report: &mut dyn FnMut(&str)) {
        self.report(report, Some(Invalidation::GatewayStopped));
    }
}
