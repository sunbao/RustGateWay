use super::*;
use rustgateway::Part;
mod recovery;

fn event(verdict: Verdict) -> Event {
    Event {
        operation: Operation::Request,
        verdict,
        location: Location::Attachment(3),
        part: Some(Part::HeaderImage),
        elapsed_us: 40,
        inspection_us: 11,
    }
}

struct SyntheticDesktop {
    owner: Option<u64>,
    unlocked: bool,
    accepts: bool,
    window_works: bool,
    fault_during_show: bool,
    change_during_show: bool,
    state: View,
    cards: Vec<Card>,
    probes: std::cell::Cell<usize>,
    hides: usize,
}

impl Default for SyntheticDesktop {
    fn default() -> Self {
        Self {
            owner: Some(17),
            unlocked: true,
            accepts: true,
            window_works: true,
            fault_during_show: false,
            change_during_show: false,
            state: View::Dismissed,
            cards: Vec::new(),
            probes: std::cell::Cell::new(0),
            hides: 0,
        }
    }
}

impl Desktop for SyntheticDesktop {
    fn available(&self) -> bool {
        self.probes.set(self.probes.get() + 1);
        self.owner == Some(17) && self.unlocked && self.accepts
    }

    fn show(&mut self, card: Card) -> bool {
        assert!(!self.fault_during_show, "synthetic window failure");
        if !self.window_works {
            return false;
        }
        if self.change_during_show {
            self.owner = Some(18);
        }
        self.cards.push(card);
        self.state = View::Visible;
        true
    }

    fn state(&mut self) -> View {
        self.state
    }

    fn hide(&mut self) {
        self.hides += 1;
        self.state = View::Dismissed;
    }
}

#[test]
fn failure_to_start_the_dispatcher_stops_before_accepting_requests() {
    let result = start_with(|_| Err(io::ErrorKind::WouldBlock.into()));
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn dispatcher_lost_at_startup_is_not_reported_as_available() {
    let result = start_with(|_| Ok(()));
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
}

#[test]
fn empty_session_returns_immediately_after_the_final_sender_exits() {
    let (sender, mut inbox, session) = channel();
    sender.submit(event(Verdict::Sent));
    drop(sender);
    session.finish_within(Duration::ZERO).unwrap();
    let mut ui = SyntheticDesktop::default();
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.probes.get(), 0);
}

#[test]
fn an_idle_callback_cannot_hold_exit_open_or_deliver_after_timeout() {
    let (sender, mut inbox, session) = channel();
    let start = Instant::now();
    let result = session.finish_within(Duration::from_millis(5));
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::TimedOut));
    assert!(start.elapsed() < Duration::from_secs(2));
    sender.submit(event(Verdict::Privacy));
    let mut ui = SyntheticDesktop::default();
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.probes.get(), 0);
    assert!(ui.cards.is_empty());
}

#[test]
fn a_late_terminal_rejection_reaches_only_the_original_login_before_exit() {
    let (sender, mut inbox, session) = channel();
    let callback = Arc::new(move |e| sender.submit(e));
    let worker = callback.clone();
    drop(callback); // The gateway returned with a worker still handling a request.
    let (started, entered) = mpsc::channel();
    let (finished, outcome) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        started.send(()).unwrap();
        finished
            .send(session.finish_within(Duration::from_secs(2)))
            .unwrap();
    });
    entered.recv().unwrap();
    assert!(matches!(
        outcome.recv_timeout(Duration::from_millis(25)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));

    worker(event(Verdict::Credential));
    drop(worker);
    let mut ui = SyntheticDesktop {
        owner: Some(18),
        ..Default::default()
    };
    assert!(inbox.poll(&mut ui));
    assert!(ui.cards.is_empty());
    assert!(matches!(outcome.try_recv(), Err(mpsc::TryRecvError::Empty)));
    ui.owner = Some(17);
    assert!(inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
    assert_eq!(ui.cards[0].verdict, Verdict::Credential);
    assert_eq!(ui.cards[0].source, UNREAD);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    outcome
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    waiter.join().unwrap();
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
}

#[test]
fn several_callback_clones_must_all_finish_even_after_an_earlier_drain() {
    let (sender, mut inbox, session) = channel();
    let notify = Arc::new(move |e| sender.submit(e));
    let last = notify.clone();
    let mut ui = SyntheticDesktop::default();
    let reasons = [Verdict::Privacy, Verdict::Credential, Verdict::Incomplete];
    let workers = reasons.map(|reason| {
        let callback = notify.clone();
        std::thread::spawn(move || callback(event(reason)))
    });
    drop(notify);
    for worker in workers {
        worker.join().unwrap();
    }
    for _ in reasons {
        assert!(inbox.poll(&mut ui));
        ui.state = View::Dismissed;
        assert!(inbox.poll(&mut ui));
    }
    for reason in reasons {
        assert_eq!(
            ui.cards
                .iter()
                .filter(|card| card.verdict == reason)
                .count(),
            1
        );
    }
    let (finished, outcome) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        finished
            .send(session.finish_within(Duration::from_secs(2)))
            .unwrap();
    });
    assert!(matches!(
        outcome.recv_timeout(Duration::from_millis(25)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drop(last); // The final callback had no rejection to publish. It must wake finish.
    outcome
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    waiter.join().unwrap();
    assert!(!inbox.poll(&mut ui));
}

#[test]
fn client_shutdown_waits_only_for_original_unread_then_retires_the_inbox() {
    let (sender, mut inbox, session) = channel();
    let mut ui = SyntheticDesktop::default();
    sender.submit(event(Verdict::Privacy));
    inbox.poll(&mut ui);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui); // A previous drain must not acknowledge a later card.
    ui.unlocked = false;
    sender.submit(event(Verdict::Incomplete));
    inbox.poll(&mut ui);
    drop(sender);

    let waiting = std::thread::spawn(move || session.finish_within(Duration::from_secs(2)));
    ui.unlocked = true;
    assert!(inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[1].source, UNREAD);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    waiting.join().unwrap().unwrap();
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 2);
}

#[test]
fn a_locked_muted_or_failed_window_cannot_hold_the_process_open() {
    for (unlocked, accepts, window_works) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let (sender, mut inbox, session) = channel();
        let mut ui = SyntheticDesktop {
            unlocked,
            accepts,
            window_works,
            ..Default::default()
        };
        sender.submit(event(Verdict::Credential));
        inbox.poll(&mut ui);
        drop(sender);
        let start = Instant::now();
        let outcome = session.finish_within(Duration::from_millis(5));
        assert!(matches!(outcome, Err(e) if e.kind() == io::ErrorKind::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(2));
        ui.unlocked = true;
        ui.accepts = true;
        ui.window_works = true;
        assert!(!inbox.poll(&mut ui));
        assert!(ui.cards.is_empty());
    }
}

#[test]
fn a_dead_dispatcher_cannot_claim_delivery_or_turn_failure_into_success() {
    let (sender, inbox, session) = channel();
    drop(inbox);
    sender.submit(event(Verdict::Privacy));
    let outcome = session.finish_within(Duration::from_secs(2));
    assert!(matches!(outcome, Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
}

#[test]
fn a_previous_drain_signal_cannot_acknowledge_a_later_unread_card() {
    let (sender, mut inbox, session) = channel();
    let mut ui = SyntheticDesktop::default();
    sender.submit(event(Verdict::Privacy));
    inbox.poll(&mut ui);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    ui.owner = Some(18);
    sender.submit(event(Verdict::Credential));
    drop(sender);
    inbox.poll(&mut ui);
    let outcome = session.finish_within(Duration::from_millis(5));
    assert!(matches!(outcome, Err(e) if e.kind() == io::ErrorKind::TimedOut));
    ui.owner = Some(17);
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
    assert_eq!(ui.cards[0].verdict, Verdict::Privacy);
}

#[test]
fn concurrent_senders_leave_each_overflow_category_with_the_session() {
    let (sender, mut inbox, session) = channel();
    std::thread::scope(|scope| {
        for verdict in REASONS {
            let sender = &sender;
            scope.spawn(move || {
                for _ in 0..CAPACITY {
                    sender.submit(event(verdict));
                }
            });
        }
    });
    drop(sender);
    let mut ui = SyntheticDesktop::default();
    for _ in 0..(REASONS.len() * CAPACITY * 2) {
        assert!(inbox.poll(&mut ui));
        ui.state = View::Dismissed;
    }
    assert!(!inbox.poll(&mut ui));
    session.finish_within(Duration::ZERO).unwrap();
    for verdict in REASONS {
        assert_eq!(
            ui.cards
                .iter()
                .filter(|card| card.verdict == verdict)
                .count(),
            CAPACITY
        );
    }
}

#[test]
fn no_window_or_desktop_probe_without_a_rejected_request() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop::default();
    inbox.poll(&mut ui);
    sender.submit(event(Verdict::Sent));
    inbox.poll(&mut ui);
    assert!(ui.cards.is_empty());
    assert_eq!(ui.probes.get(), 0);
}

fn upload_event(verdict: Verdict) -> Event {
    Event {
        operation: Operation::FileUpload,
        location: Location::Attachment(1),
        ..event(verdict)
    }
}

#[test]
fn upload_context_survives_loss_and_returns_only_to_the_original_login() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop::default();
    sender.submit(upload_event(Verdict::Sent));
    assert!(inbox.poll(&mut ui));
    assert!(ui.cards.is_empty());
    sender.submit(upload_event(Verdict::Privacy));
    inbox.poll(&mut ui);
    assert_eq!(ui.cards[0].operation, Operation::FileUpload);
    ui.state = View::Lost;
    inbox.poll(&mut ui);
    ui.owner = Some(18);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 1);
    ui.owner = Some(17);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[1].source, UNREAD);
    assert_eq!(ui.cards[1].message(), ui.cards[0].message());
    assert!(ui.cards[1].message().contains("可能已送达"));
}

#[test]
fn upstream_unreachable_is_private_and_never_asks_for_a_content_edit() {
    let verdict = REASONS
        .into_iter()
        .find(|verdict| verdict.label() == "upstream_unreachable")
        .expect("missing upstream-unreachable notification category");
    let (sender, mut inbox, session) = channel();
    let mut ui = SyntheticDesktop {
        owner: Some(18),
        ..Default::default()
    };
    for operation in [Operation::Request, Operation::FileUpload] {
        sender.submit(Event {
            operation,
            location: Location::Request,
            part: None,
            ..event(verdict)
        });
    }
    drop(sender);
    inbox.poll(&mut ui);
    assert!(ui.cards.is_empty() && session.outstanding() == 2);
    ui.owner = Some(17);
    for index in 0..2 {
        inbox.poll(&mut ui);
        let card = ui.cards[index];
        let text = card.message();
        assert!(text.contains("模型服务不可达，本次未发送"));
        for forbidden in ["修改", "审查服务不可用", "命中", "已部分送达"] {
            assert!(!text.contains(forbidden));
        }
        #[cfg(windows)]
        assert!(!card.title().contains("请求已拦截"));
        assert_eq!(text.contains("本次文件上传"), index == 1);
        assert_eq!(text.contains("若此前有单独获准的上传"), index == 1);
        ui.state = View::Dismissed;
        inbox.poll(&mut ui);
    }
    assert_eq!(ui.cards.len(), 2);
    session.finish_within(Duration::ZERO).unwrap();
}

#[test]
fn overflow_preserves_both_the_operation_and_the_delivery_outcome() {
    let (sender, mut inbox, session) = channel();
    for _ in 0..CAPACITY {
        sender.submit(event(Verdict::Document));
    }
    for verdict in REASONS {
        sender.submit(upload_event(verdict));
        sender.submit(event(verdict));
    }
    drop(sender);
    let mut ui = SyntheticDesktop::default();
    for _ in 0..(CAPACITY + 2 * REASONS.len()) * 2 {
        assert!(inbox.poll(&mut ui));
        ui.state = View::Dismissed;
    }
    session.finish_within(Duration::ZERO).unwrap();
    for verdict in REASONS {
        for operation in [Operation::Request, Operation::FileUpload] {
            let mut matches = ui.cards.iter().filter(|card| {
                card.verdict == verdict && card.operation == operation && card.source == UNREAD
            });
            let card = matches.next().expect("missing overflow category");
            assert!(matches.next().is_none());
            assert_eq!(card.location, Location::Request);
            assert!(card.part.is_none());
            let text = card.message();
            assert_eq!(
                text.contains("本次文件上传"),
                operation == Operation::FileUpload
            );
            assert_eq!(text.contains("未发送"), verdict != Verdict::UpstreamError);
        }
    }
}

#[test]
fn lock_mute_and_wrong_or_unknown_owner_keep_the_original_unread() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop {
        unlocked: false,
        ..Default::default()
    };
    sender.submit(event(Verdict::Privacy));
    inbox.poll(&mut ui);
    ui.unlocked = true;
    ui.accepts = false;
    inbox.poll(&mut ui);
    ui.accepts = true;
    ui.owner = Some(18);
    inbox.poll(&mut ui);
    ui.owner = None;
    inbox.poll(&mut ui);
    assert!(ui.cards.is_empty());
    ui.owner = Some(17);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 1);
    let card = ui.cards[0];
    assert!(card.source.contains("未读"));
    assert_eq!(card.verdict, Verdict::Privacy);
    assert_eq!(card.location, Location::Attachment(3));
    assert_eq!(card.part, Some(Part::HeaderImage));
    assert!(card.message().contains("附件 3 的页眉图片"));
}

#[test]
fn presentation_fault_retains_unread_and_does_not_terminate_dispatch() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop {
        fault_during_show: true,
        ..Default::default()
    };
    sender.submit(event(Verdict::Document));
    assert!(inbox.poll(&mut ui));
    assert!(ui.cards.is_empty());
    ui.fault_during_show = false;
    sender.submit(event(Verdict::SingleColumn));
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 1);
    assert_eq!(ui.cards[0].verdict, Verdict::Document);
    assert!(ui.cards[0].source.contains("未读"));
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[1].verdict, Verdict::SingleColumn);
}

#[test]
fn unavailable_or_lost_window_is_retried_only_until_dismissal() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop {
        window_works: false,
        ..Default::default()
    };
    sender.submit(event(Verdict::Credential));
    inbox.poll(&mut ui);
    assert!(ui.cards.is_empty());
    ui.window_works = true;
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 1);
    ui.state = View::Lost;
    inbox.poll(&mut ui);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[0], ui.cards[1]);
    ui.state = View::Dismissed;
    for _ in 0..4 {
        inbox.poll(&mut ui);
    }
    assert_eq!(ui.cards.len(), 2);
}

#[test]
fn owner_change_during_or_after_display_hides_and_preserves_the_notice() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop {
        change_during_show: true,
        ..Default::default()
    };
    sender.submit(event(Verdict::Incomplete));
    inbox.poll(&mut ui);
    assert_eq!(ui.hides, 1);
    ui.owner = Some(17);
    ui.change_during_show = false;
    inbox.poll(&mut ui);
    assert!(matches!(ui.state, View::Visible));
    ui.owner = Some(18);
    inbox.poll(&mut ui);
    assert_eq!(ui.hides, 2);
    let count = ui.cards.len();
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), count);
    ui.owner = Some(17);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), count + 1);
}

#[test]
fn another_risk_never_overwrites_the_current_card() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop::default();
    sender.submit(event(Verdict::Privacy));
    sender.submit(event(Verdict::Credential));
    for _ in 0..3 {
        inbox.poll(&mut ui);
    }
    assert_eq!(ui.cards.len(), 1);
    assert_eq!(ui.cards[0].verdict, Verdict::Privacy);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[1].verdict, Verdict::Credential);
}

#[test]
fn saturated_queue_preserves_independent_verdicts_and_never_invents_zero_delivery() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop::default();
    for _ in 0..CAPACITY {
        sender.submit(event(Verdict::Privacy));
    }
    for verdict in [
        Verdict::Credential,
        Verdict::Credential,
        Verdict::UpstreamError,
        Verdict::Incomplete,
    ] {
        sender.submit(event(verdict));
    }
    drop(sender);
    for _ in 0..3 * (CAPACITY + 4) {
        inbox.poll(&mut ui);
        ui.state = View::Dismissed;
    }
    assert_eq!(ui.cards.len(), CAPACITY + 4);
    for (verdict, amount) in [
        (Verdict::Privacy, CAPACITY),
        (Verdict::Credential, 2),
        (Verdict::UpstreamError, 1),
        (Verdict::Incomplete, 1),
    ] {
        assert_eq!(
            ui.cards
                .iter()
                .filter(|card| card.verdict == verdict)
                .count(),
            amount
        );
    }
    assert!(ui.cards.iter().all(|card| card.times == 1));
    let partial = ui
        .cards
        .iter()
        .find(|card| card.verdict == Verdict::UpstreamError)
        .unwrap();
    assert!(!partial.message().contains("未发送"));
}

#[test]
fn sender_shutdown_preserves_unread_for_the_original_login_only() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop {
        owner: None,
        ..Default::default()
    };
    sender.submit(event(Verdict::Privacy));
    inbox.poll(&mut ui);
    drop(sender);
    // Neither the foreground user nor another gateway inherits the notice.
    ui.owner = Some(18);
    assert!(inbox.poll(&mut ui));
    assert!(ui.cards.is_empty());
    let (_new_sender, mut new_inbox, _new_session) = channel();
    new_inbox.poll(&mut ui);
    assert!(ui.cards.is_empty());
    ui.owner = Some(17);
    assert!(inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
    assert_eq!(ui.cards[0].source, UNREAD);
    assert_eq!(ui.cards[0].verdict, Verdict::Privacy);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    assert!(!inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
}

#[test]
fn sender_loss_during_presentation_does_not_drop_or_duplicate_a_notice() {
    let (sender, mut inbox, _session) = channel();
    let mut ui = SyntheticDesktop::default();
    sender.submit(event(Verdict::Incomplete));
    assert!(inbox.poll(&mut ui));
    drop(sender);
    assert!(inbox.poll(&mut ui));
    assert_eq!(ui.cards.len(), 1);
    ui.owner = None;
    assert!(inbox.poll(&mut ui));
    assert!(!inbox.visible);
    ui.owner = Some(18);
    inbox.poll(&mut ui);
    assert_eq!(ui.cards.len(), 1);
    ui.owner = Some(17);
    inbox.poll(&mut ui);
    assert!(inbox.visible);
    assert_eq!(ui.cards.len(), 2);
    assert_eq!(ui.cards[1].source, UNREAD);
    ui.state = View::Dismissed;
    inbox.poll(&mut ui);
    assert!(!inbox.poll(&mut ui));
}

#[cfg(windows)]
#[test]
#[ignore = "explicit interactive Windows gateway owner and dismissal check"]
fn authenticated_gateway_popup_stays_closed() {
    check_authenticated_popup(event(Verdict::Privacy));
}

#[cfg(windows)]
#[test]
#[ignore = "explicit interactive Windows upload layout and dismissal check"]
fn authenticated_upload_popup_fits_and_stays_closed() {
    check_authenticated_popup(upload_event(Verdict::SameRecord));
}

#[cfg(windows)]
fn check_authenticated_popup(rejection: Event) {
    use crate::win_notice::Owner;

    let owner = Owner::capture().expect("gateway owner unavailable");
    assert!(owner.available(), "owner desktop cannot accept notices");
    let (sender, mut inbox, _session) = channel();
    let mut ui = LocalDesktop {
        owner,
        status: inbox.queue.status().clone(),
        window: None,
    };
    assert!(inbox.poll(&mut ui));
    assert!(ui.window.is_none());

    sender.submit(rejection);
    assert!(inbox.poll(&mut ui));
    assert!(inbox.visible, "gateway presentation was refused or failed");
    assert!(inbox.poll(&mut ui)); // Pump the real window on its owning thread.
    assert!(inbox.visible && ui.available());
    let expected = Card {
        operation: rejection.operation,
        verdict: rejection.verdict,
        location: rejection.location,
        part: rejection.part,
        source: "本机模型入口",
        times: 1,
    };
    assert_eq!(inbox.queue.pending().map(Card::from), Some(expected));
    ui.window
        .as_ref()
        .expect("missing gateway window")
        .check_and_close_gateway_card(expected);

    // Keep the sender alive. A shutdown would otherwise mask a requeued card.
    for _ in 0..3 {
        assert!(inbox.poll(&mut ui));
        assert!(!inbox.visible && inbox.queue.pending().is_none() && ui.window.is_none());
    }
    drop(sender);
    assert!(!inbox.poll(&mut ui));
}
