//! Bounded, in-memory transport for exactly one gateway and its login.
//! No payloads, credentials, file names, caller identifiers, or retry handles.
//! Sending and polling are nonblocking. Only the original receiver can clear
//! the current item. Losing its window does not consume the item.
use crate::{Event, Location, Operation, Part, Verdict};
use std::{
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notice {
    pub operation: Operation,
    pub verdict: Verdict,
    pub location: Location,
    pub part: Option<Part>,
    pub unread: bool,
}

pub const CAPACITY: usize = 64;
pub const REASONS: [Verdict; 10] = [
    Verdict::Privacy,
    Verdict::Credential,
    Verdict::SingleColumn,
    Verdict::SameRecord,
    Verdict::Document,
    Verdict::Incomplete,
    Verdict::Unavailable,
    Verdict::Cancelled,
    Verdict::UpstreamError,
    Verdict::UpstreamUnreachable,
];

pub const OPERATIONS: [Operation; 2] = [Operation::Request, Operation::FileUpload];
const CATEGORIES: usize = REASONS.len() * OPERATIONS.len();

// After the detailed queue fills, retain one count per operation and reason in this
// session, never a request or location. Consume one occurrence per notice.
// Separate counters and round-robin selection prevent a flood of one reason
// from hiding a different risk or a possibly partial delivery.
#[derive(Default)]
pub struct Status {
    overflow: [AtomicU64; CATEGORIES],
    unread: AtomicU64,
    input_closed: AtomicBool,
    retired: AtomicBool,
}

impl Status {
    pub fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    pub fn finished(&self) -> bool {
        // Acquire the final callback's release *before* inspecting unread.
        // The count can still rise while a gateway worker owns the callback.
        self.input_closed.load(Ordering::Acquire) && self.unread.load(Ordering::Acquire) == 0
    }
}

// Only the client owns the session. Dropping the gateway callback closes
// input but cannot revoke the original desktop's existing notifications.
pub struct Session {
    status: Arc<Status>,
    progress: mpsc::Receiver<()>,
}

impl Session {
    pub fn dispatcher_present(&self) -> bool {
        !matches!(
            self.progress.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        )
    }

    pub fn outstanding(&self) -> u64 {
        self.status.unread.load(Ordering::Acquire)
    }

    pub fn finish(self) -> io::Result<()> {
        // A normal card has an eight-second timer. Budget one bounded
        // opportunity shared by in-flight callbacks and outstanding cards.
        self.finish_within(Duration::from_secs(10))
    }

    pub fn finish_within(self, limit: Duration) -> io::Result<()> {
        let start = Instant::now();
        while !self.status.finished() {
            let Some(remaining) = limit.checked_sub(start.elapsed()) else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            // An older drain signal can be pending. Always recheck the count
            // and the original deadline. Never join a potentially stuck UI.
            if let Err(reason) = self.progress.recv_timeout(remaining)
                && !self.status.finished()
            {
                return Err(match reason {
                    mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe.into(),
                    mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
                });
            }
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.status.retired.store(true, Ordering::Release);
    }
}

pub struct Notices {
    tx: mpsc::SyncSender<Notice>,
    status: Arc<Status>,
    progress: Weak<mpsc::SyncSender<()>>,
}

impl Drop for Notices {
    fn drop(&mut self) {
        // The gateway shares one callback via Arc. Its final drop follows all
        // submissions, including a rejection reported after gateway shutdown.
        self.status.input_closed.store(true, Ordering::Release);
        // Never keep the progress channel alive after the desktop worker dies.
        if let Some(signal) = self.progress.upgrade() {
            let _ = signal.try_send(());
        }
    }
}

pub struct Queue {
    rx: mpsc::Receiver<Notice>,
    status: Arc<Status>,
    progress: Arc<mpsc::SyncSender<()>>,
    disconnected: bool,
    cursor: usize,
    prefer_overflow: bool,
    pending: Option<Notice>,
}

pub fn channel() -> (Notices, Queue, Session) {
    let (tx, rx) = mpsc::sync_channel(CAPACITY);
    let (signal, progress) = mpsc::sync_channel(1);
    let status = Arc::new(Status::default());
    let inbox = Queue {
        rx,
        status: status.clone(),
        progress: Arc::new(signal),
        disconnected: false,
        cursor: 0,
        prefer_overflow: false,
        pending: None,
    };
    let session = Session {
        status: status.clone(),
        progress,
    };
    let sender = Notices {
        tx,
        status,
        progress: Arc::downgrade(&inbox.progress),
    };
    (sender, inbox, session)
}

impl Notices {
    pub fn submit(&self, event: Event) {
        self.publish(Notice {
            operation: event.operation,
            verdict: event.verdict,
            location: event.location,
            part: event.part,
            unread: false,
        })
    }

    // A private post-review receipt carries a reason and operation only.
    // Never synthesize an Event or an observation for a disconnected caller.
    #[cfg(windows)]
    pub(super) fn retain_rejection(&self, operation: Operation, verdict: Verdict) {
        if verdict.status() == 403 {
            self.publish(Notice {
                operation,
                verdict,
                location: Location::Request,
                part: None,
                unread: true,
            });
        }
    }

    fn publish(&self, card: Notice) {
        let Some(index) = REASONS.iter().position(|&reason| reason == card.verdict) else {
            return;
        };
        // Reserve before publishing, so even an immediate dismissal is counted.
        if self.status.retired.load(Ordering::Acquire)
            || self
                .status
                .unread
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
                .is_err()
        {
            return;
        }
        if let Err(mpsc::TrySendError::Full(_)) = self.tx.try_send(card) {
            // The total reservation bounds the sum of all category counters.
            let operation = match card.operation {
                Operation::Request => 0,
                Operation::FileUpload => 1,
            };
            self.status.overflow[index * OPERATIONS.len() + operation]
                .fetch_add(1, Ordering::Relaxed);
        }
        // A lost renderer leaves the receiver intact. Loss of the entire
        // mailbox still fails the final drain rather than claiming delivery.
    }
}

impl Queue {
    pub fn status(&self) -> &Arc<Status> {
        &self.status
    }

    pub fn pending(&self) -> Option<Notice> {
        if self.status.retired() {
            None
        } else {
            self.pending
        }
    }

    pub fn current(&mut self) -> Option<Notice> {
        if self.pending.is_none() && !self.status.retired() {
            self.pending = self.next();
        }
        self.pending()
    }

    pub fn mark_unread(&mut self) {
        if let Some(notice) = &mut self.pending {
            notice.unread = true;
        }
    }

    pub fn acknowledge(&mut self) {
        if self.pending.take().is_some() && self.status.unread.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = self.progress.try_send(());
        }
    }

    pub fn disconnected(&self) -> bool {
        self.disconnected
    }

    fn excess(&mut self) -> Option<Notice> {
        for _ in 0..CATEGORIES {
            let index = self.cursor;
            self.cursor = (index + 1) % CATEGORIES;
            if self.status.overflow[index]
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
            {
                return Some(Notice {
                    operation: OPERATIONS[index % OPERATIONS.len()],
                    verdict: REASONS[index / OPERATIONS.len()],
                    location: Location::Request,
                    part: None,
                    unread: true,
                });
            }
        }
        None
    }

    fn next(&mut self) -> Option<Notice> {
        if self.prefer_overflow
            && let Some(card) = self.excess()
        {
            self.prefer_overflow = false;
            return Some(card);
        }
        match self.rx.try_recv() {
            Ok(card) => {
                self.prefer_overflow = true;
                return Some(card);
            }
            Err(mpsc::TryRecvError::Disconnected) => self.disconnected = true,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        self.excess()
    }
}
