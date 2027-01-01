//! In-process invalidation for previously verified requests.
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

#[allow(unsafe_code)]
#[path = "lifecycle_notify.rs"]
mod ffi;

static CHANGES: Changes = Changes(AtomicUsize::new(0));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Watch {
    Power,
    Interface,
    Route,
    Address,
}

#[derive(Default)]
struct Changes(AtomicUsize);

struct Watches<H> {
    generation: usize,
    _handles: [H; 4],
}

impl Changes {
    // Saturation is permanent. Even a late callback cannot wrap back to an old
    // generation or unpoison an uncertain cancellation.
    fn notify(&self) {
        let mut n = self.0.load(Ordering::Relaxed);
        while let Some(next) = n.checked_add(1) {
            match self
                .0
                .compare_exchange_weak(n, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => n = actual,
            }
        }
    }

    fn poison(&self) {
        self.0.store(usize::MAX, Ordering::Release);
    }

    fn subscribe<H>(
        &self,
        mut register: impl FnMut(Watch) -> io::Result<H>,
    ) -> io::Result<Watches<H>> {
        let generation = self.0.load(Ordering::Acquire);
        if generation == usize::MAX {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut watch = |source| register(source).inspect_err(|_| self.notify());
        let watches = Watches {
            generation,
            _handles: [
                watch(Watch::Power)?,
                watch(Watch::Interface)?,
                watch(Watch::Route)?,
                watch(Watch::Address)?,
            ],
        };
        if self.current(&watches) {
            Ok(watches)
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    }

    fn current<H>(&self, watches: &Watches<H>) -> bool {
        self.0.load(Ordering::Acquire) == watches.generation
    }
}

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
    /// delivery of Windows notifications is asynchronous.
    pub fn current(&self) -> bool {
        CHANGES.current(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn each_guard_is_one_way_and_rearming_never_revives_old_requests() {
        let changes = Changes::default();
        let first = changes.subscribe(Ok).unwrap();
        assert!(changes.current(&first));
        changes.notify();
        assert!(!changes.current(&first));
        let next = changes.subscribe(Ok).unwrap();
        assert!(changes.current(&next));
        assert!(!changes.current(&first));
        changes.notify();
        assert!(!changes.current(&next));
    }

    struct Registration<'a>(&'a Cell<usize>);
    impl Drop for Registration<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn incomplete_registration_fails_and_releases_all_acquired_handles() {
        let changes = Changes::default();
        for (i, failed) in [Watch::Power, Watch::Interface, Watch::Route, Watch::Address]
            .into_iter()
            .enumerate()
        {
            let released = Cell::new(0);
            let prior = changes.subscribe(Ok).unwrap();
            let result = changes.subscribe(|source| {
                if source == failed {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(Registration(&released))
                }
            });
            assert!(result.is_err());
            assert_eq!(released.get(), i);
            assert!(!changes.current(&prior));
        }
    }

    #[test]
    fn event_during_registration_cannot_be_mistaken_for_a_clean_start() {
        let released = Cell::new(0);
        let changes = Changes::default();
        let result = changes.subscribe(|source| {
            if source == Watch::Address {
                changes.notify();
            }
            Ok(Registration(&released))
        });
        assert!(result.is_err());
        assert_eq!(released.get(), 4);
    }

    #[test]
    fn cancellation_failure_blocks_existing_and_future_guards() {
        let changes = Changes::default();
        let guard = changes.subscribe(Ok).unwrap();
        changes.poison();
        changes.notify();
        assert!(!changes.current(&guard));
        assert!(changes.subscribe(Ok).is_err());
    }

    #[test]
    fn late_callbacks_cannot_wrap_or_free_live_subscriptions() {
        let released = Cell::new(0);
        let changes = Changes(AtomicUsize::new(usize::MAX - 1));
        let guard = changes.subscribe(|_| Ok(Registration(&released))).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| changes.notify());
            scope.spawn(|| changes.notify());
        });
        assert!(!changes.current(&guard));
        assert!(changes.subscribe(Ok).is_err());
        assert_eq!(released.get(), 0);
        drop(guard);
        assert_eq!(released.get(), 4);
    }
}
