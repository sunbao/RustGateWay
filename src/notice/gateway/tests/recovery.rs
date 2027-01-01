//! No real lock, account switch, tray process or installed application.
//! The only child is this test image, with a two-byte synthetic display cue.
use super::*;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
};

const LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Login {
    user: u32,
    session: u32,
    logon: u64,
}
const ORIGINAL: Login = Login {
    user: 2,
    session: 3,
    logon: 7,
};

#[derive(Default)]
struct Controlled {
    current: Option<Login>,
    shown: Vec<(Login, Card)>,
    change_before_show: Option<Login>,
    change_after_close: bool,
    fault_after_close: bool,
    acknowledged: bool,
}

impl Controlled {
    fn close(&mut self) {
        if self.available() {
            self.acknowledged = true;
        }
    }
}

impl Desktop for Controlled {
    fn available(&self) -> bool {
        self.current == Some(ORIGINAL)
    }

    fn show(&mut self, card: Card) -> bool {
        if let Some(login) = self.change_before_show.take() {
            self.current = Some(login);
        }
        // Check the owner at the last possible point, like the native renderer.
        if !self.available() {
            return false;
        }
        self.shown.push((self.current.unwrap(), card));
        true
    }

    fn state(&mut self) -> View {
        if self.change_after_close {
            self.close();
            self.current = None;
            assert!(
                !self.fault_after_close,
                "synthetic error after verified close"
            );
        }
        if self.acknowledged {
            View::Dismissed
        } else {
            View::Visible
        }
    }

    fn hide(&mut self) {
        self.acknowledged = false;
    }

    fn acknowledged(&self) -> bool {
        self.acknowledged
    }
}

#[test]
fn a_confirmed_close_followed_by_immediate_lock_is_not_lost() {
    for (during_poll, fault) in [(false, false), (true, false), (true, true)] {
        let (sender, mut inbox, session) = channel();
        sender.submit(event(Verdict::Privacy));
        let mut ui = Controlled {
            current: Some(ORIGINAL),
            change_after_close: during_poll,
            fault_after_close: fault,
            ..Default::default()
        };
        inbox.poll(&mut ui);
        if !during_poll {
            ui.close();
            ui.current = None;
        }
        inbox.poll(&mut ui);
        assert_eq!(session.outstanding(), 0);
        ui.current = Some(ORIGINAL);
        for _ in 0..3 {
            inbox.poll(&mut ui);
        }
        assert_eq!(ui.shown.len(), 1);
        drop(sender);
        assert!(!inbox.poll(&mut ui));
        session.finish_within(LIMIT).unwrap();
    }
}

#[test]
fn a_stuck_renderer_never_blocks_submission_or_collects_cards_after_retirement() {
    let (pause, resumed) = mpsc::channel();
    let (log, result) = mpsc::channel();
    let (sender, session) = start_display(move |inbox| {
        log.send("stalled").unwrap();
        if resumed.recv_timeout(LIMIT).is_err() {
            return;
        }
        let mut ui = SyntheticDesktop::default();
        assert!(!inbox.poll(&mut ui));
        assert!(ui.cards.is_empty());
        log.send("retired").unwrap();
    })
    .unwrap();
    assert_eq!(result.recv_timeout(LIMIT).unwrap(), "stalled");
    for _ in 0..CAPACITY + 2 {
        sender.submit(event(Verdict::Document));
    }
    drop(sender);
    assert_eq!(session.outstanding(), (CAPACITY + 2) as u64);
    let start = Instant::now();
    assert_eq!(
        session
            .finish_within(Duration::from_millis(25))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    pause.send(()).unwrap();
    assert_eq!(result.recv_timeout(LIMIT).unwrap(), "retired");
    assert_eq!(
        result.recv_timeout(LIMIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
}

#[test]
fn no_other_login_can_display_or_clear_the_unread() {
    let (sender, mut inbox, session) = channel();
    sender.submit(upload_event(Verdict::Privacy));
    let other_login = Login {
        logon: 8,
        ..ORIGINAL
    };
    let mut ui = Controlled {
        current: Some(ORIGINAL),
        change_before_show: Some(other_login),
        ..Default::default()
    };
    inbox.poll(&mut ui);
    for identity in [
        Some(other_login),
        Some(Login {
            user: 8,
            ..ORIGINAL
        }),
        Some(Login {
            session: 9,
            ..ORIGINAL
        }),
        None,
    ] {
        ui.current = identity;
        ui.close();
        inbox.poll(&mut ui);
        assert_eq!(session.outstanding(), 1);
        assert!(ui.shown.is_empty());
    }
    ui.current = Some(ORIGINAL);
    inbox.poll(&mut ui);
    assert_eq!(ui.shown.len(), 1);
    assert_eq!(ui.shown[0].0, ORIGINAL);
    assert_eq!(ui.shown[0].1.source, UNREAD);
    ui.current = Some(other_login);
    ui.close();
    inbox.poll(&mut ui);
    assert_eq!(session.outstanding(), 1);
    ui.current = Some(ORIGINAL);
    inbox.poll(&mut ui);
    assert_eq!(ui.shown.len(), 2);
    assert_eq!(ui.shown[1], ui.shown[0]);
    ui.close();
    inbox.poll(&mut ui);
    drop(sender);
    assert!(!inbox.poll(&mut ui));
    session.finish_within(LIMIT).unwrap();
}

fn child_display(card: Card, exit: &str) -> Option<i32> {
    let mut command = Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let mut child = command
        .args([
            "--exact",
            "notice::gateway::tests::recovery::display_exits_with_unread_and_only_the_old_login_can_acknowledge",
        ])
        .env("RG_SYNTHETIC_DISPLAY", exit)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let operation = OPERATIONS
        .iter()
        .position(|v| *v == card.operation)
        .unwrap();
    let reason = REASONS.iter().position(|v| *v == card.verdict).unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&[operation as u8, reason as u8])
        .unwrap();
    child.wait().unwrap().code()
}

#[test]
fn display_exits_with_unread_and_only_the_old_login_can_acknowledge() {
    if let Ok(mode) = std::env::var("RG_SYNTHETIC_DISPLAY") {
        let mut cue = vec![];
        std::io::stdin().take(3).read_to_end(&mut cue).unwrap();
        assert_eq!(cue, [1, 1]); // FileUpload + Credential, nothing else.
        match mode.as_str() {
            "lost" => std::process::exit(47),
            "seen" => std::process::exit(48),
            _ => panic!("invalid display fixture"),
        }
    }
    let (next, step) = mpsc::channel();
    let (update, report) = mpsc::channel();
    let mut generation = 0;
    let (sender, session) = start_display(move |inbox| {
        generation += 1;
        let mut ui = SyntheticDesktop::default();
        update.send((generation, None, None)).unwrap();
        if step.recv_timeout(LIMIT).is_err() {
            return;
        }
        if generation == 1 {
            inbox.poll(&mut ui);
            let card = ui.cards[0];
            update
                .send((1, Some(card), child_display(card, "lost")))
                .unwrap();
            return; // Presentation worker and child both exited without an ack.
        }
        for owner in [None, Some(18), Some(19)] {
            ui.owner = owner;
            inbox.poll(&mut ui);
        }
        update.send((2, ui.cards.first().copied(), None)).unwrap();
        ui.owner = Some(17);
        inbox.poll(&mut ui);
        let prior = ui.cards[0];
        let result = child_display(prior, "seen");
        update.send((2, Some(prior), result)).unwrap();
        if result == Some(48) {
            ui.state = View::Dismissed;
            inbox.poll(&mut ui);
        }
        while inbox.poll(&mut ui) {
            ui.state = View::Dismissed;
        }
        for card in ui.cards.into_iter().skip(1) {
            update.send((2, Some(card), None)).unwrap();
        }
        update.send((2, None, Some(0))).unwrap();
    })
    .unwrap();
    assert_eq!(report.recv_timeout(LIMIT).unwrap(), (1, None, None));
    sender.submit(upload_event(Verdict::Credential));
    sender.submit(event(Verdict::Document));
    next.send(()).unwrap();
    let (first, shown, code) = report.recv_timeout(LIMIT).unwrap();
    assert_eq!((first, code), (1, Some(47)));
    assert_eq!(shown.unwrap().operation, Operation::FileUpload);
    assert_eq!(session.outstanding(), 2);
    assert_eq!(
        report
            .recv_timeout(LIMIT)
            .expect("unread lost after display exit"),
        (2, None, None)
    );
    sender.submit(event(Verdict::Incomplete));
    drop(sender);
    next.send(()).unwrap();
    assert_eq!(report.recv_timeout(LIMIT).unwrap(), (2, None, None));
    let (worker, recovered, ack) = report.recv_timeout(LIMIT).unwrap();
    assert_eq!((worker, ack), (2, Some(48)));
    assert_eq!(
        recovered,
        Some(Card {
            source: UNREAD,
            ..shown.unwrap()
        })
    );
    for expected in [Verdict::Document, Verdict::Incomplete] {
        let (worker, card, ack) = report.recv_timeout(LIMIT).unwrap();
        assert_eq!((worker, ack), (2, None));
        assert_eq!(card.unwrap().verdict, expected);
    }
    assert_eq!(report.recv_timeout(LIMIT).unwrap(), (2, None, Some(0)));
    session.finish_within(LIMIT).unwrap();
}

#[test]
#[ignore = "explicit synthetic 10-second lock and exit deadline comparison"]
fn long_lock_only_expires_when_the_entire_client_retires() {
    let (live, mut inbox, session) = channel();
    let (closing, mut stopping, exit) = channel();
    let mut ui = SyntheticDesktop {
        unlocked: false,
        ..Default::default()
    };
    for sender in [&live, &closing] {
        sender.submit(event(Verdict::Document));
        sender.submit(upload_event(Verdict::UpstreamError));
    }
    drop(closing);
    let start = Instant::now();
    let shutting_down = thread::spawn(move || exit.finish_within(Duration::from_secs(10)));
    while !shutting_down.is_finished() {
        assert!(inbox.poll(&mut ui));
        stopping.poll(&mut ui);
        assert!(ui.cards.is_empty());
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        shutting_down.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() >= Duration::from_secs(10));
    ui.unlocked = true;
    ui.owner = Some(18);
    assert!(inbox.poll(&mut ui));
    ui.owner = Some(17);
    assert!(!stopping.poll(&mut ui));
    assert!(ui.cards.is_empty());
    drop(live);
    for _ in 0..2 {
        assert!(inbox.poll(&mut ui));
        ui.state = View::Dismissed;
        assert!(inbox.poll(&mut ui));
    }
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[0].verdict, Verdict::Document);
    assert_eq!(ui.cards[1].verdict, Verdict::UpstreamError);
    assert!(!ui.cards[1].message().contains("未发送"));
    session.finish_within(LIMIT).unwrap();
    println!(
        "synthetic lock >10s, live session restored=2, retired session restored=0 (known gap)"
    );
}

struct CleanupFault {
    surface: SyntheticDesktop,
    fail: bool,
}

impl Desktop for CleanupFault {
    fn available(&self) -> bool {
        self.surface.available()
    }

    fn show(&mut self, card: Card) -> bool {
        self.surface.show(card)
    }

    fn state(&mut self) -> View {
        self.surface.state()
    }

    fn hide(&mut self) {
        self.surface.hide();
        assert!(!std::mem::take(&mut self.fail), "synthetic cleanup fault");
    }
}

#[test]
fn acknowledged_card_is_not_replayed_when_cleanup_fails() {
    let (tx, mut inbox, session) = channel();
    tx.submit(event(Verdict::SingleColumn));
    tx.submit(upload_event(Verdict::Document));
    let mut ui = CleanupFault {
        surface: SyntheticDesktop::default(),
        fail: true,
    };
    inbox.poll(&mut ui);
    ui.surface.state = View::Dismissed;
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inbox.poll(&mut ui)));
    assert_eq!(session.outstanding(), 1, "close discarded with window");
    let mut new_ui = SyntheticDesktop::default();
    assert!(inbox.poll(&mut new_ui));
    assert_eq!(new_ui.cards[0].operation, Operation::FileUpload);
    new_ui.state = View::Dismissed;
    inbox.poll(&mut new_ui);
    drop(tx);
    assert!(!inbox.poll(&mut new_ui));
    session.finish_within(LIMIT).unwrap();
}

#[test]
fn lost_window_cleanup_unwinds_without_losing_overflow_or_new_events() {
    let (ready, report) = mpsc::channel();
    let (next, actions) = mpsc::channel();
    let mut attempt = 0;
    let (tx, session) = start_display(move |inbox| {
        attempt += 1;
        ready.send((attempt, vec![])).unwrap();
        if actions.recv_timeout(LIMIT).is_err() {
            return;
        }
        if attempt == 1 {
            let mut ui = CleanupFault {
                surface: SyntheticDesktop::default(),
                fail: true,
            };
            ui.surface.unlocked = false;
            inbox.poll(&mut ui); // Synthetic panic while hiding, before any ack.
            return;
        }
        let mut ui = SyntheticDesktop::default();
        while inbox.poll(&mut ui) {
            ui.state = View::Dismissed;
        }
        ready.send((attempt, ui.cards)).unwrap();
    })
    .unwrap();
    assert_eq!(report.recv_timeout(LIMIT).unwrap(), (1, vec![]));
    for _ in 0..CAPACITY {
        tx.submit(event(Verdict::Document));
    }
    tx.submit(upload_event(Verdict::UpstreamError));
    tx.submit(event(Verdict::Credential));
    next.send(()).unwrap();
    assert_eq!(
        report.recv_timeout(LIMIT).expect("cleanup lost the worker"),
        (2, vec![])
    );
    tx.submit(event(Verdict::Incomplete));
    drop(tx);
    next.send(()).unwrap();
    let (worker, cards) = report.recv_timeout(LIMIT).unwrap();
    assert_eq!(worker, 2);
    assert_eq!(cards.len(), CAPACITY + 3);
    assert_eq!(cards[0].source, UNREAD);
    assert_eq!(
        cards
            .iter()
            .filter(|c| c.verdict == Verdict::Document)
            .count(),
        CAPACITY
    );
    for expected in [
        Verdict::UpstreamError,
        Verdict::Credential,
        Verdict::Incomplete,
    ] {
        let matches: Vec<_> = cards.iter().filter(|c| c.verdict == expected).collect();
        assert_eq!(matches.len(), 1);
        if expected == Verdict::UpstreamError {
            assert_eq!(matches[0].operation, Operation::FileUpload);
            assert!(!matches[0].message().contains("未发送"));
        }
    }
    session.finish_within(LIMIT).unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "interactive: restore an unacknowledged synthetic Windows popup on a new UI thread"]
fn a_replacement_native_window_can_only_confirm_the_original_card_once() {
    use crate::win_notice::Owner;

    let owner = Owner::capture().expect("no original interactive session");
    assert!(owner.available());
    let (step, proceed) = mpsc::channel();
    let (observed, reports) = mpsc::channel();
    let mut generation = 0;
    let (sender, session) = start_display(move |inbox| {
        generation += 1;
        assert!(generation <= 2);
        let mut ui = LocalDesktop {
            owner,
            status: inbox.queue.status().clone(),
            window: None,
        };
        if proceed.recv_timeout(LIMIT).is_err() {
            return;
        }
        assert!(inbox.poll(&mut ui));
        assert!(inbox.visible && ui.available());
        let card = Card::from(inbox.queue.pending().unwrap());
        let window = ui.window.as_ref().unwrap();
        assert_eq!(window.visible(), Some(true));
        let id = thread::current().id();
        observed.send((id, Some(card))).unwrap();
        if generation == 1 {
            // End this thread while the real card is visible, without
            // invoking either a close action or the display timer.
            return;
        }
        window.check_and_close_gateway_card(card);
        assert!(window.acknowledged());
        for _ in 0..3 {
            assert!(inbox.poll(&mut ui));
            assert!(!inbox.visible && inbox.queue.pending().is_none());
            assert!(ui.window.is_none());
        }
        observed.send((id, None)).unwrap();
        let _ = proceed.recv_timeout(LIMIT);
    })
    .unwrap();
    sender.submit(upload_event(Verdict::Privacy));
    step.send(()).unwrap();
    let (first, shown) = reports.recv_timeout(LIMIT).unwrap();
    assert_eq!(session.outstanding(), 1);
    step.send(()).unwrap();
    let (second, recovered) = reports.recv_timeout(LIMIT).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        recovered,
        Some(Card {
            source: UNREAD,
            ..shown.unwrap()
        })
    );
    assert_eq!(reports.recv_timeout(LIMIT).unwrap(), (second, None));
    assert_eq!(session.outstanding(), 0);
    drop(sender);
    step.send(()).unwrap();
    session.finish_within(LIMIT).unwrap();
}

#[cfg(windows)]
#[test]
#[ignore = "interactive: late messages from a destroyed synthetic window"]
fn old_close_and_timer_messages_do_not_acknowledge_the_next_native_card() {
    use crate::win_notice::Owner;

    let owner = Owner::capture().expect("no original interactive session");
    assert!(owner.available());
    let (sender, mut inbox, session) = channel();
    let mut ui = LocalDesktop {
        owner,
        status: inbox.queue.status().clone(),
        window: None,
    };
    sender.submit(event(Verdict::Incomplete));
    sender.submit(upload_event(Verdict::Document));
    assert!(inbox.poll(&mut ui));
    let first = ui.window.as_ref().unwrap();
    let expected = Card::from(inbox.queue.pending().unwrap());
    first.check_and_close_gateway_card(expected);
    assert!(first.acknowledged());
    first.queue_late_close_for_test();
    assert!(inbox.poll(&mut ui));
    assert!(ui.window.is_none());
    assert_eq!(session.outstanding(), 1);
    assert!(inbox.poll(&mut ui));
    for _ in 0..3 {
        assert!(inbox.poll(&mut ui));
        assert!(inbox.visible && !ui.acknowledged());
        assert_eq!(session.outstanding(), 1);
    }
    let second = Card::from(inbox.queue.pending().unwrap());
    assert_eq!(second.operation, Operation::FileUpload);
    assert_eq!(second.verdict, Verdict::Document);
    ui.window
        .as_ref()
        .unwrap()
        .check_and_close_gateway_card(second);
    assert!(inbox.poll(&mut ui));
    assert_eq!(session.outstanding(), 0);
    drop(sender);
    assert!(!inbox.poll(&mut ui));
    session.finish_within(LIMIT).unwrap();
}
