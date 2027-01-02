//! TLS and the real per-login queue, without any operating-system desktop switch.
use super::*;
use crate::{Operation, gateway::notices};

const RISK: &str = r#"{"model":"local-test","instructions":"fixture-canary","input":"continue"}"#;
const RETRY: &str = r#"{"model":"local-test","input":"13800000001"}"#;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Until {
    Inspected,
    Replied,
    Retired,
    Unreadable,
}

#[test]
fn a_reviewed_risk_followed_by_fin_retains_only_an_original_unread() {
    let mut lab = Lab::new();
    let frame = lab.frame("/v1/responses", RISK);
    disconnect(&mut lab, &frame, Until::Inspected, Operation::Request);
}

#[test]
fn a_fin_after_observing_the_actual_403_preserves_only_a_minimal_unread() {
    let mut lab = Lab::new();
    let frame = lab.frame("/v1/responses", RISK);
    disconnect(&mut lab, &frame, Until::Replied, Operation::Request);
}

#[test]
fn a_retired_login_cannot_be_replaced_by_a_new_inbox_during_rejection() {
    let mut lab = Lab::new();
    let frame = lab.frame("/v1/responses", RISK);
    disconnect(&mut lab, &frame, Until::Retired, Operation::Request);
}

#[test]
fn fin_during_incomplete_review_is_not_a_risk_receipt() {
    let mut lab = Lab::new();
    let frame = lab.frame(
        "/v1/responses",
        r#"{"model":"local-test","input":"draft","unsupported":true}"#,
    );
    disconnect(&mut lab, &frame, Until::Unreadable, Operation::Request);
}

pub(super) fn upload_fin(lab: &mut Lab, frame: &str) {
    disconnect(lab, frame, Until::Replied, Operation::FileUpload);
}

fn disconnect(lab: &mut Lab, frame: &str, until: Until, operation: Operation) {
    let (sender, mut mailbox, client_session) = notices::channel();
    let sender = Arc::new(sender);
    let mut owner = Some(client_session);
    let (_other, mut other_inbox, other_login) = notices::channel();
    let (probe, stages) = mpsc::channel();
    let endpoint = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    endpoint.review_probe = Some(probe);
    endpoint.original_inbox = Arc::downgrade(&sender);
    thread::scope(|scope| {
        let server = scope.spawn(|| lab.operate::<NativePeer>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        let checkpoint = |expected| {
            let (stage, resume) = stages.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, expected);
            assert_eq!(owner.as_ref().unwrap().outstanding(), 0);
            assert!(lab.events.lock().unwrap().is_empty());
            lab.no_connection();
            resume
        };
        checkpoint(ReviewStage::Received).send(()).unwrap();
        let mut resume = checkpoint(ReviewStage::Inspected { accepted: false });
        if matches!(until, Until::Replied | Until::Retired) {
            resume.send(()).unwrap();
            resume = checkpoint(ReviewStage::RejectionFlushed);
            let mut status = [0; 12];
            client.read_exact(&mut status).unwrap();
            assert_eq!(&status, b"HTTP/1.1 403");
        }
        if until == Until::Retired {
            drop(owner.take());
        }
        client.sock.shutdown(std::net::Shutdown::Write).unwrap();
        resume.send(()).unwrap();
        // The client may close before the TLS shutdown record. An error is
        // not evidence of a blocked request; check the independent receiver.
        let _ = server.join().unwrap();
    });
    lab.no_connection();
    assert!(lab.events.lock().unwrap().is_empty(), "no general observer");
    assert!(
        lab.endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .is_none()
    );
    assert!(other_inbox.current().is_none());
    assert_eq!(other_login.outstanding(), 0);
    drop(sender);
    if let Some(owner) = owner {
        if until == Until::Unreadable {
            assert_eq!(owner.outstanding(), 0);
        } else {
            assert_eq!(owner.outstanding(), 1);
            assert_eq!(
                mailbox.current(),
                Some(notices::Notice {
                    operation,
                    verdict: Verdict::Document,
                    location: Location::Request,
                    part: None,
                    unread: true,
                })
            );
            mailbox.acknowledge();
        }
        assert!(mailbox.current().is_none());
        owner.finish_within(LIMIT).unwrap();
    } else {
        assert!(mailbox.status().retired());
        assert!(mailbox.current().is_none());
    }
    lab.no_connection();
}

fn call_with_inbox(lab: &Lab, sender: &notices::Notices, frame: &str) -> String {
    thread::scope(|s| {
        let gateway = s.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            lab.endpoint
                .session
                .handle::<NativePeer>(socket, &|event| sender.submit(event))
        });
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        gateway.join().unwrap().unwrap();
        assert!(!response.contains(SECRET) && !response.contains("fixture-canary"));
        response
    })
}

#[test]
fn retries_survive_an_absent_display_without_releasing_or_replaying_content() {
    let (sender, mut mailbox, owner) = notices::channel();
    let sender = Arc::new(sender);
    let mut lab = Lab::new();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .original_inbox = Arc::downgrade(&sender);
    let submit = |body| call_with_inbox(&lab, &sender, &lab.frame("/v1/responses", body));
    for (index, body) in [RISK, RISK, RETRY].into_iter().enumerate() {
        assert!(submit(body).starts_with("HTTP/1.1 403 "));
        assert_eq!(owner.outstanding(), index as u64 + 1);
        if index == 0 {
            assert!(mailbox.current().is_some());
            mailbox.mark_unread(); // The original display disappeared.
        }
        lab.no_connection();
    }
    let expected = [
        (Verdict::Document, Location::Instructions),
        (Verdict::Document, Location::Instructions),
        (Verdict::Privacy, Location::Input),
    ];
    for (index, (verdict, location)) in expected.into_iter().enumerate() {
        let item = mailbox.current().unwrap();
        assert_eq!((item.verdict, item.location), (verdict, location));
        assert_eq!(item.operation, Operation::Request);
        if index == 0 {
            assert!(item.unread);
        }
        assert_eq!(mailbox.current(), Some(item)); // viewing is not an action
        mailbox.acknowledge();
        mailbox.acknowledge(); // no lease on the next card
        assert_eq!(owner.outstanding(), 2 - index as u64);
        lab.no_connection();
    }
    for _ in 0..3 {
        assert!(mailbox.current().is_none());
        lab.no_connection();
    }
    thread::scope(|s| {
        let received = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        assert!(submit(SAFE).starts_with("HTTP/1.1 200 "));
        let request = received.join().unwrap();
        assert!(request.ends_with(SAFE));
        assert!(!request.contains("fixture-canary") && !request.contains("13800000001"));
        assert_eq!(request.matches(SECRET).count(), 1);
    });
    assert_eq!(owner.outstanding(), 0);
    assert!(mailbox.current().is_none());
    drop(sender);
    owner.finish_within(LIMIT).unwrap();
    lab.no_connection();
}

// Only the native capture sees the synthetic mismatch. Keep the real peer
// on the same loopback socket for every ordinary permission check.
#[test]
fn losing_identity_during_unread_capture_retires_only_that_connection() {
    use crate::gateway::coverage::{Function, Proof};

    static GAPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    struct CaptureGap(NativePeer);
    impl Caller for CaptureGap {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            NativePeer::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            self.0.allows(socket, image)
        }
        fn rejection_origin<'a>(
            &'a self,
            socket: &'a TcpStream,
            image: &'a Path,
        ) -> io::Result<Option<rustgateway_peer::RejectionOrigin<'a>>> {
            assert!(self.0.allows(socket, image));
            let result = self
                .0
                .rejection_origin(socket, Path::new(r"C:\fixture\unrelated-image.exe"));
            assert!(matches!(&result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
            assert!(self.0.allows(socket, image));
            GAPS.fetch_add(1, Ordering::Relaxed);
            result
        }
    }

    let mut lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Draft),
    );
    let (sender, mut mailbox, owner) = notices::channel();
    let sender = Arc::new(sender);
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .original_inbox = Arc::downgrade(&sender);
    let session = &lab.endpoint.session;
    let healthy = || {
        let (reply, received) = lab.observe_delivery(
            || lab.call_as::<NativePeer>(&lab.frame("/v1/responses", SAFE)),
            |request| {
                assert!(request.ends_with(SAFE));
                assert_eq!(request.matches(SECRET).count(), 1);
            },
        );
        assert!(reply.starts_with("HTTP/1.1 200 ") && received.is_some());
    };
    healthy();
    let old = session.coverage.lock().unwrap().latest().unwrap().clone();
    let mut stopped = true;
    for body in [SAFE, RISK] {
        let (reply, received) = lab.observe_delivery(
            || lab.call_as::<CaptureGap>(&lab.frame("/v1/responses", body)),
            |request| {
                assert!(request.ends_with(body));
                assert_eq!(request.matches(SECRET).count(), 1);
            },
        );
        let events = lab.events.lock().unwrap().len() - 1;
        println!(
            "capture gap: safe={} status={:?} events={events} unread={} upstream={received:?}",
            body == SAFE,
            reply.split_whitespace().nth(1),
            owner.outstanding(),
        );
        stopped &= reply.is_empty() && received.is_none() && events == 0;
        assert!(mailbox.current().is_none());
        assert_eq!(owner.outstanding(), 0);
    }
    assert_eq!(GAPS.load(Ordering::Relaxed), 2);
    assert!(stopped);
    assert!(!session.snapshot.revoked());
    assert!(
        session
            .coverage
            .lock()
            .unwrap()
            .confirm(&old, Proof::DeliveredOnce)
    );
    healthy();
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    drop(sender);
    owner.finish_within(LIMIT).unwrap();
}

#[test]
fn no_inbox_or_inapplicable_capture_never_substitutes_for_review() {
    let (sender, mut mailbox, owner) = notices::channel();
    let sender = Arc::new(sender);
    let mut lab = Lab::new();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .original_inbox = Arc::downgrade(&sender);

    fn check<C: Caller>(lab: &Lab) {
        let submit = |body| lab.call_as::<C>(&lab.frame("/v1/responses", body));
        assert!(submit(RISK).starts_with("HTTP/1.1 403 "));
        lab.no_connection();
        let (reply, received) = lab.observe_delivery(
            || submit(SAFE),
            |request| {
                assert!(request.ends_with(SAFE));
                assert_eq!(request.matches(SECRET).count(), 1);
            },
        );
        assert!(reply.starts_with("HTTP/1.1 200 ") && received.is_some());
    }
    check::<SyntheticCaller>(&lab);
    assert!(mailbox.current().is_none());
    drop(sender);
    assert!(lab.endpoint.session.original_inbox.upgrade().is_none());
    check::<NativePeer>(&lab);
    assert_eq!(owner.outstanding(), 0);
    owner.finish_within(LIMIT).unwrap();
}

#[test]
fn unauthenticated_or_nonmodel_requests_cannot_enqueue_a_private_receipt() {
    let (sender, mut mailbox, owner) = notices::channel();
    let sender = Arc::new(sender);
    let mut lab = Lab::new();
    let endpoint = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    endpoint.original_inbox = Arc::downgrade(&sender);
    let Admission::Isolated { token, .. } = &mut endpoint.admission else {
        unreachable!()
    };
    let key = "11111111111111111111111111111111";
    *token = Some(zeroize::Zeroizing::new(key.to_owned()));
    let frame = lab.frame("/v1/responses", RISK);
    let with_token = |key: &str| {
        frame.replace(
            "Content-Type:",
            &format!("X-RustGateway-Token: {key}\r\nContent-Type:"),
        )
    };
    for request in [
        frame.clone(),
        with_token("22222222222222222222222222222222"),
        with_token(key).replacen("/v1/responses", "/office/sync", 1),
    ] {
        assert!(call_with_inbox(&lab, &sender, &request).starts_with("HTTP/1.1 422 "));
        assert_eq!(owner.outstanding(), 0);
        assert!(mailbox.current().is_none());
        lab.no_connection();
    }
    assert!(call_with_inbox(&lab, &sender, &with_token(key)).starts_with("HTTP/1.1 403 "));
    assert_eq!(owner.outstanding(), 1);
    assert_eq!(mailbox.current().unwrap().verdict, Verdict::Document);
    mailbox.acknowledge();
    drop(sender);
    owner.finish_within(LIMIT).unwrap();
    lab.no_connection();
}
