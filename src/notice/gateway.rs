//! One per-login mailbox, with replaceable presentation threads.
use super::Card;
#[cfg(test)]
use super::{Event, Location, Operation, Verdict};
#[cfg(windows)]
use rustgateway::gateway::notices::Status;
use rustgateway::gateway::notices::{self, Notice, Notices, Queue, Session};
#[cfg(test)]
use rustgateway::gateway::notices::{CAPACITY, OPERATIONS, REASONS};
#[cfg(any(windows, test))]
use std::sync::Arc;
#[cfg(test)]
use std::time::Instant;
use std::{io, sync::mpsc, thread, time::Duration};

const UNREAD: &str = "本机模型入口 · 未读";

impl From<Notice> for Card {
    fn from(notice: Notice) -> Self {
        Card {
            operation: notice.operation,
            verdict: notice.verdict,
            location: notice.location,
            part: notice.part,
            source: if notice.unread {
                UNREAD
            } else {
                "本机模型入口"
            },
            times: 1,
        }
    }
}

pub(super) struct Inbox {
    pub(super) queue: Queue,
    visible: bool,
}

#[derive(Clone, Copy)]
pub(super) enum View {
    Visible,
    Dismissed,
    Lost,
}

pub(super) trait Desktop {
    fn available(&self) -> bool;
    fn show(&mut self, card: Card) -> bool;
    fn state(&mut self) -> View;
    // A prior close that this exact window verified on its original desktop.
    // Reading the receipt must not pump messages or show anything.
    fn acknowledged(&self) -> bool {
        false
    }
    fn hide(&mut self);
}

fn channel() -> (Notices, Inbox, Session) {
    let (sender, queue, session) = notices::channel();
    (
        sender,
        Inbox {
            queue,
            visible: false,
        },
        session,
    )
}

fn start_with(spawn: impl FnOnce(Inbox) -> io::Result<()>) -> io::Result<(Notices, Session)> {
    let (notices, inbox, session) = channel();
    spawn(inbox)?;
    if !session.dispatcher_present() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok((notices, session))
}

// The mailbox lives on a different thread from the fallible window loop.
// A scoped borrow prevents two renderers, a stale acknowledgment, or an HWND
// from a previous attempt from ever taking ownership of the next card.
pub(super) fn start_display(
    mut display: impl FnMut(&mut Inbox) + Send + 'static,
) -> io::Result<(Notices, Session)> {
    start_with(|mut inbox| {
        let (ready, startup) = mpsc::channel();
        thread::Builder::new()
            .name("gateway-inbox".into())
            .spawn(move || {
                let mut ready = Some(ready);
                while !inbox.queue.status().retired() && !inbox.queue.status().finished() {
                    let restartable = thread::scope(|scope| {
                        let worker = thread::Builder::new()
                            .name("gateway-notices".into())
                            .spawn_scoped(scope, || display(&mut inbox));
                        match worker {
                            Ok(worker) => {
                                if let Some(ready) = ready.take() {
                                    let _ = ready.send(Ok(()));
                                }
                                // The renderer may unwind or exit without an acknowledgment.
                                // In either case its thread must be gone before reattaching.
                                let _ = worker.join();
                                true
                            }
                            Err(error) => {
                                if let Some(ready) = ready.take() {
                                    let _ = ready.send(Err(error));
                                    return false;
                                }
                                true
                            }
                        }
                    });
                    if !restartable
                        || inbox.queue.status().retired()
                        || inbox.queue.status().finished()
                    {
                        break;
                    }
                    inbox.visible = false;
                    inbox.queue.mark_unread();
                    thread::sleep(Duration::from_millis(500));
                }
            })?;
        // Do not accept requests if the initial display thread did not start.
        startup
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
            })?
    })
}

impl Inbox {
    // At most one card can be on screen. A failed presentation or temporary
    // owner mismatch leaves it pending, even if the window has to be recreated.
    pub(super) fn poll(&mut self, ui: &mut impl Desktop) -> bool {
        if self.queue.status().retired() {
            ui.hide();
            return false;
        }
        let Some(card) = self.queue.current().map(Card::from) else {
            return !self.queue.disconnected();
        };
        // Keep queue state outside the fallible UI operation. If presentation
        // unwinds, discard the window and retry this card on a clean surface.
        let view = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self.visible && ui.acknowledged() {
                return View::Dismissed;
            }
            if !ui.available() {
                return View::Lost;
            }
            let view = if self.visible {
                ui.state()
            } else if ui.show(card) {
                View::Visible
            } else {
                return View::Lost;
            };
            if self.queue.status().retired() || !ui.available() {
                return View::Lost;
            }
            view
        }))
        .unwrap_or(View::Lost);
        // The original window may have committed its own close while pumping
        // messages, immediately before a lock or an unwind. Re-read only the
        // receipt. A broken or missing receipt leaves the item unread.
        let closed = matches!(view, View::Dismissed)
            || (self.visible
                && matches!(view, View::Lost)
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ui.acknowledged()))
                    .unwrap_or(false));
        self.visible = matches!(view, View::Visible);
        if !self.visible {
            // Commit the confirmed close or preserve the unread card before
            // touching a potentially broken display again.
            if closed {
                self.queue.acknowledge();
            } else {
                self.queue.mark_unread();
            }
            ui.hide();
        }
        true
    }
}

#[cfg(windows)]
struct LocalDesktop {
    owner: crate::win_notice::Owner,
    status: Arc<Status>,
    window: Option<crate::win_notice::Window>,
}

#[cfg(windows)]
impl Desktop for LocalDesktop {
    fn available(&self) -> bool {
        self.owner.available() && !self.status.retired()
    }

    fn show(&mut self, card: Card) -> bool {
        let Some(mut window) = crate::win_notice::Window::create() else {
            return false;
        };
        // Recheck after allocating controls, immediately before showing them.
        if !window.present_owned(card, self.owner, || self.available()) {
            return false;
        }
        self.window = Some(window);
        true
    }

    fn state(&mut self) -> View {
        crate::win_notice::pump();
        match self
            .window
            .as_ref()
            .and_then(crate::win_notice::Window::visible)
        {
            Some(true) => View::Visible,
            Some(false) => View::Dismissed,
            None => View::Lost,
        }
    }

    fn acknowledged(&self) -> bool {
        self.window
            .as_ref()
            .is_some_and(crate::win_notice::Window::acknowledged)
    }

    fn hide(&mut self) {
        self.window = None;
    }
}

#[cfg(windows)]
pub(crate) fn start_gateway() -> io::Result<(Notices, Session)> {
    let owner = crate::win_notice::Owner::capture().ok_or(io::ErrorKind::PermissionDenied)?;
    start_display(move |inbox| {
        // Never recapture the foreground owner when replacing the renderer.
        let mut ui = LocalDesktop {
            owner,
            status: inbox.queue.status().clone(),
            window: None,
        };
        while inbox.poll(&mut ui) {
            let ms = if inbox.visible {
                40
            } else if inbox.queue.pending().is_some() {
                500
            } else {
                100
            };
            thread::sleep(Duration::from_millis(ms));
        }
    })
}

#[cfg(test)]
mod tests;
