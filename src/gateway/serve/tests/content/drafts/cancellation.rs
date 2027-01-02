//! A rejection, cancellation and lost identity can occur in the same submission.
use super::*;

mod handshake;

fn confirm_fin(client: &TcpStream, socket: TcpStream) {
    client.shutdown(std::net::Shutdown::Write).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    assert_eq!(socket.peek(&mut [0; 1]).unwrap(), 0, "FIN not observed");
}

// Separate a TCP half-close from a change of login. The gateway resumes
// only after the selected changes. No maintenance poll runs in this lab.
fn finish_review<C: Caller>(
    lab: &mut Lab,
    body: &str,
    accepted: bool,
    changed: Option<&str>,
    cancel: bool,
    review_limit: Duration,
    before_resume: impl FnOnce(),
) -> Option<u16> {
    let (probe, steps) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = Some(probe);
    let session = &lab.endpoint.session;
    let (copy, watch) = mpsc::channel();
    let status = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            copy.send(socket.try_clone().unwrap()).unwrap();
            session.handle_with_budget::<C>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + INPUT_LIMIT,
                review_limit,
            )
        });
        let mut client = connect(lab.addr(), &session.receiver).unwrap();
        let socket = watch.recv_timeout(LIMIT).unwrap();
        client
            .write_all(lab.frame("/v1/responses", body).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, ReviewStage::Received);
        resume.send(()).unwrap();
        let (stage, release) = steps.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, ReviewStage::Inspected { accepted });
        lab.no_connection();
        if let Some(name) = changed {
            let path = lab.folder.join(name);
            let mut bytes = fs::read(&path).unwrap();
            bytes.push(b' ');
            fs::write(path, bytes).unwrap();
        }
        assert!(!session.snapshot.revoked());
        if cancel {
            confirm_fin(&client.sock, socket);
        } else {
            drop(socket);
        }
        before_resume();
        release.send(()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        worker.join().unwrap().unwrap();
        assert!(!response.contains(SECRET) && !response.contains("fixture-canary"));
        if response.is_empty() {
            None
        } else {
            Some(response.split_whitespace().nth(1).unwrap().parse().unwrap())
        }
    });
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = None;
    lab.no_connection();
    status
}

fn reviewable() -> Lab {
    let lab = draft_lab(ReceiverProof::FullInput(Function::Draft));
    lab.allowed_once(SAFE);
    confirm_latest(&lab, Proof::DeliveredOnce);
    blocked(
        &lab,
        serde_json::from_str(&draft("fixture-canary")).unwrap(),
        Verdict::Document,
        Location::Input,
    );
    confirm_latest(&lab, Proof::RiskStoppedBeforeFirstByte);
    let before = lab.endpoint.session.coverage.lock().unwrap().status();
    assert_eq!(before.protection, Protection::Reviewable);
    lab
}

#[test]
fn cancellation_never_certifies_a_rejection_or_hides_a_replaced_source() {
    for changed in [Some("policy.json"), Some("gateway.json"), None] {
        for accepted in [false, true] {
            let mut lab = reviewable();
            let incomplete = SAFE.replace('}', ",\"unsupported\":true}");
            let body = if accepted { SAFE } else { &incomplete };
            let status = finish_review::<SyntheticCaller>(
                &mut lab,
                body,
                accepted,
                changed,
                true,
                REVIEW_LIMIT,
                || {},
            )
            .unwrap();
            let session = &lab.endpoint.session;
            let mut row = session.coverage.lock().unwrap();
            let latest = row.latest().unwrap().clone();
            let stable = row.confirm(&latest, Proof::StableDenial);
            let revoked = session.snapshot.revoked();
            let issue = row.status().issue;
            let protection = row.status().protection;
            let events = lab.events.lock().unwrap();
            assert_eq!(events.len(), 3);
            let verdict = events[2].verdict;
            println!(
                "FIN source={changed:?} accepted={accepted} status={status} revoked={revoked} stable={stable} protection={protection:?} upstream_bytes=0"
            );
            drop(events);
            drop(row);
            assert!(!stable);
            if changed.is_some() {
                assert!(revoked);
                assert_eq!((status, verdict), (503, Verdict::Unavailable));
                assert_eq!(issue, Some(Invalidation::Unavailable));
                assert_eq!(protection, Protection::Uncovered);
            } else {
                assert!(!revoked);
                assert_eq!((status, verdict), (409, Verdict::Cancelled));
                assert_eq!(issue, None);
                if accepted {
                    assert_eq!(protection, Protection::Reviewable);
                } else {
                    assert_eq!(protection, Protection::Pending);
                }
                lab.allowed_once(SAFE);
                lab.no_connection();
            }
        }
    }
}

fn confirm_latest(lab: &Lab, proof: Proof) {
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let receipt = row.latest().unwrap().clone();
    assert!(row.confirm(&receipt, proof));
}

#[test]
fn a_prior_risk_finding_cannot_prove_current_coverage_after_policy_replacement() {
    for cancel in [false, true] {
        for changed in [None, Some("policy.json")] {
            let mut lab = draft_lab(ReceiverProof::FullInput(Function::Draft));
            lab.allowed_once(SAFE);
            confirm_latest(&lab, Proof::DeliveredOnce);
            let body = draft("fixture-canary");
            let status = finish_review::<SyntheticCaller>(
                &mut lab,
                &body,
                false,
                changed,
                cancel,
                REVIEW_LIMIT,
                || {},
            )
            .unwrap();
            let session = &lab.endpoint.session;
            let mut row = session.coverage.lock().unwrap();
            let proved = row
                .latest()
                .cloned()
                .is_some_and(|obs| row.confirm(&obs, Proof::RiskStoppedBeforeFirstByte));
            let state = row.status();
            let events = lab.events.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!((status, events[1].verdict), (403, Verdict::Document));
            println!(
                "risk FIN={cancel} source={changed:?} status={status} proved={proved} protection={:?} upstream_bytes=0",
                state.protection
            );
            if changed.is_some() {
                assert!(!proved);
                assert!(session.snapshot.revoked());
                assert_eq!(state.issue, Some(Invalidation::Unavailable));
                assert_eq!(state.protection, Protection::Uncovered);
            } else {
                assert!(proved);
                assert_eq!(state.issue, None);
                assert_eq!(state.protection, Protection::Reviewable);
            }
        }
    }
}

// The client stays connected. Only this test changes the synthetic
// caller's identity. An old proof is not an invitation to send a reply.
#[test]
fn owner_loss_retires_stale_evidence_without_publishing_another_users_request() {
    static PRESENT: AtomicBool = AtomicBool::new(true);
    struct UntilReview(SyntheticCaller);
    impl Caller for UntilReview {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            PRESENT.load(Ordering::Acquire) && self.0.allows(socket, image)
        }
    }

    for (accepted, changed, cancel, budget) in [
        (false, Some("gateway.json"), true, REVIEW_LIMIT),
        (true, Some("policy.json"), false, REVIEW_LIMIT),
        (false, None, true, REVIEW_LIMIT),
        (false, None, false, REVIEW_LIMIT),
        (true, None, false, REVIEW_LIMIT),
        (true, None, false, Duration::ZERO),
    ] {
        let mut lab = reviewable();
        let old = lab
            .endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .unwrap()
            .clone();
        let incomplete = SAFE.replace('}', ",\"unsupported\":true}");
        let body = if accepted { SAFE } else { &incomplete };
        PRESENT.store(true, Ordering::Release);
        let response =
            finish_review::<UntilReview>(&mut lab, body, accepted, changed, cancel, budget, || {
                PRESENT.store(false, Ordering::Release)
            });
        assert!(response.is_none());
        assert_eq!(lab.events.lock().unwrap().len(), 2);
        let session = &lab.endpoint.session;
        let mut row = session.coverage.lock().unwrap();
        let can_reuse = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
        let status = row.status();
        println!(
            "owner_lost budget={budget:?} FIN={cancel} source={changed:?} accepted={accepted} prior_proof={can_reuse} protection={:?} response_bytes=0 extra_events=0 upstream_bytes=0",
            status.protection
        );
        if changed.is_some() {
            assert!(!can_reuse);
            assert!(row.latest().is_none());
            assert_eq!(status.issue, Some(Invalidation::Unavailable));
            assert_eq!(status.protection, Protection::Uncovered);
            assert!(session.snapshot.revoked());
        } else if budget.is_zero() {
            assert!(!can_reuse);
            assert!(row.latest().is_none());
            assert_eq!(status.issue, Some(Invalidation::ReviewInterrupted));
            assert_eq!(status.protection, Protection::Uncovered);
            assert!(session.snapshot.current());
            drop(row);
            lab.allowed_once(SAFE);
            let status = session.coverage.lock().unwrap().status();
            assert_eq!(status.protection, Protection::Pending);
        } else {
            assert_eq!(status.issue, None);
            assert!(!session.snapshot.revoked());
            if accepted {
                assert!(can_reuse);
                assert_eq!(status.protection, Protection::Reviewable);
                assert_eq!(json!(row.latest().unwrap())["count"], 2);
            } else {
                assert!(!can_reuse);
                assert!(row.latest().is_none());
                assert_eq!(status.protection, Protection::Pending);
            }
            drop(row);
            lab.allowed_once(SAFE);
            lab.no_connection();
        }
    }
}

#[test]
fn one_failed_owner_check_is_final_only_for_the_original_request() {
    static FAIL_NEXT: AtomicBool = AtomicBool::new(false);
    struct Intermittent(SyntheticCaller);
    impl Caller for Intermittent {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            !FAIL_NEXT.swap(false, Ordering::AcqRel) && self.0.allows(socket, image)
        }
    }
    for accepted in [true, false] {
        for changed in [None, Some("gateway.json")] {
            let mut lab = reviewable();
            let body = if accepted {
                SAFE.to_owned()
            } else {
                draft("fixture-canary")
            };
            let reply = finish_review::<Intermittent>(
                &mut lab,
                &body,
                accepted,
                changed,
                false,
                REVIEW_LIMIT,
                || FAIL_NEXT.store(true, Ordering::Release),
            );
            assert!(!FAIL_NEXT.load(Ordering::Acquire));
            let session = &lab.endpoint.session;
            let state = session.coverage.lock().unwrap().status();
            let extra = lab.events.lock().unwrap().len() - 2;
            println!(
                "one failed check: safe={accepted} changed={changed:?} reply={reply:?} extra_events={extra} protection={:?} upstream=0",
                state.protection
            );
            assert!(reply.is_none());
            assert_eq!(extra, 0);
            if changed.is_some() {
                assert_eq!(state.issue, Some(Invalidation::Unavailable));
                assert_eq!(state.protection, Protection::Uncovered);
                assert!(session.snapshot.revoked());
            } else {
                assert_eq!(state.issue, None);
                assert_eq!(state.protection, Protection::Reviewable);
                assert!(session.snapshot.current());
                lab.allowed_once(SAFE);
            }
        }
    }
}

// After rustls has consumed the ClientHello, hold back the first server
// record. The caller can disappear independently of a policy replacement.
#[test]
fn a_lost_caller_at_the_first_tls_reply_does_not_hide_a_session_change() {
    static PRESENT: AtomicBool = AtomicBool::new(true);
    struct UntilHello(SyntheticCaller);
    impl Caller for UntilHello {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            PRESENT.load(Ordering::Acquire) && self.0.allows(socket, image)
        }
    }
    for (lost, changed) in [
        (true, None),
        (false, Some("admission")),
        (false, Some("policy.json")),
        (true, Some("gateway.json")),
        (true, Some("policy.json")),
        (true, Some("admission")),
    ] {
        let mut lab = reviewable();
        let (probe, hello) = mpsc::channel();
        Arc::get_mut(&mut lab.endpoint.session).unwrap().hello_probe = Some(probe);
        let session = &lab.endpoint.session;
        let old = session.coverage.lock().unwrap().latest().unwrap().clone();
        let frame = lab.frame("/v1/responses", SAFE);
        PRESENT.store(true, Ordering::Release);
        let mut trace = identity::Trace::default();
        thread::scope(|scope| {
            let worker = scope.spawn(|| lab.operate::<UntilHello>());
            let client = scope.spawn(|| {
                identity::pinned_exchange(
                    lab.addr(),
                    &session.receiver.certificate,
                    &frame,
                    &mut trace,
                )
            });
            let resume = hello.recv_timeout(LIMIT).unwrap();
            lab.no_connection();
            assert!(!session.snapshot.revoked());
            match changed {
                Some("admission") => {
                    let Admission::Isolated { current, .. } = &session.admission else {
                        unreachable!()
                    };
                    current.store(false, Ordering::Release);
                }
                Some(file) => {
                    let path = lab.folder.join(file);
                    let mut bytes = fs::read(&path).unwrap();
                    bytes.push(b' ');
                    fs::write(path, bytes).unwrap();
                }
                None => (),
            }
            PRESENT.store(!lost, Ordering::Release);
            resume.send(()).unwrap();
            assert!(
                client
                    .join()
                    .unwrap()
                    .is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
            );
            assert!(
                worker
                    .join()
                    .unwrap()
                    .is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
            );
        });
        lab.no_connection();
        assert!(!trace.authenticated);
        assert_eq!((trace.server_bytes, trace.after_hello), (0, 0));
        assert_eq!(lab.events.lock().unwrap().len(), 2);
        let mut row = session.coverage.lock().unwrap();
        let reusable = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
        println!(
            "after hello: lost={lost} changed={changed:?} reusable={reusable} protection={:?} server_tls=0 client_after_hello=0 extra_events=0 upstream=0",
            row.status().protection
        );
        assert_eq!(reusable, changed.is_none());
        assert_eq!(session.snapshot.revoked(), changed.is_some());
        if changed.is_some() {
            assert!(row.latest().is_none());
            assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
            assert_eq!(row.status().protection, Protection::Uncovered);
        } else {
            assert_eq!(row.status().issue, None);
            assert_eq!(row.status().protection, Protection::Reviewable);
            drop(row);
            Arc::get_mut(&mut lab.endpoint.session).unwrap().hello_probe = None;
            lab.allowed_once(SAFE);
            lab.no_connection();
        }
    }
}

#[test]
fn a_confirmed_delivery_does_not_hide_policy_loss_with_a_changed_caller() {
    static PRESENT: AtomicBool = AtomicBool::new(true);
    struct Original(SyntheticCaller);
    impl Caller for Original {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            PRESENT.load(Ordering::Acquire) && self.0.allows(socket, image)
        }
    }
    use identity::DeliveryPoint::{ReplyReadAuthorized, RequestWritten};
    for (point, changed) in [
        (RequestWritten, false),
        (RequestWritten, true),
        (ReplyReadAuthorized, false),
        (ReplyReadAuthorized, true),
    ] {
        let mut lab = reviewable();
        let gate = identity::pause_delivery(&mut lab, point);
        let session = &lab.endpoint.session;
        let old = session.coverage.lock().unwrap().latest().unwrap().clone();
        let body = draft("public notes");
        let request = lab.frame("/v1/responses", &body);
        PRESENT.store(true, Ordering::Release);
        thread::scope(|scope| {
            let caller = scope.spawn(|| lab.call_as::<Original>(&request));
            let stream = identity::accept_bounded(&lab.receiver);
            // With no read permission the gateway must close on its own.
            // Only send a reply in the other case, where reading has begun
            // but the next write to the original client is still guarded.
            let mut written = None;
            let reply: &[u8] = match point {
                RequestWritten => b"",
                ReplyReadAuthorized => b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            };
            let (received, count) =
                Lab::receive_before_reply(&lab.identity, stream, reply, LIMIT, || {
                    let (bytes, resume) = gate.recv_timeout(LIMIT).unwrap();
                    drop(gate);
                    if point == RequestWritten {
                        written = Some(bytes);
                    }
                    assert!(session.snapshot.current() && !caller.is_finished());
                    if changed {
                        let path = lab.folder.join("policy.json");
                        let mut bytes = fs::read(&path).unwrap();
                        bytes.push(b' ');
                        fs::write(path, bytes).unwrap();
                    }
                    PRESENT.store(false, Ordering::Release);
                    resume.send(()).unwrap();
                })
                .unwrap();
            assert!(received.ends_with(&body) && received.matches(SECRET).count() == 1);
            assert_eq!(count, received.len());
            if let Some(bytes) = written {
                assert_eq!(bytes, count);
            }
            println!("delivery boundary={point:?} application_bytes={count}");
            assert!(caller.join().unwrap().is_empty());
        });
        lab.no_connection();
        assert_eq!(lab.events.lock().unwrap().len(), 2);
        let mut row = session.coverage.lock().unwrap();
        let reusable = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
        println!(
            "after delivery: policy_changed={changed} reusable={reusable} protection={:?} upstream=1 response_bytes=0 extra_events=0",
            row.status().protection
        );
        assert_eq!(reusable, !changed);
        assert_eq!(session.snapshot.revoked(), changed);
        if changed {
            assert!(row.latest().is_none());
            assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
            assert_eq!(row.status().protection, Protection::Uncovered);
        } else {
            assert_eq!(row.status().protection, Protection::Reviewable);
        }
    }
}

// Acknowledging a denial and certifying current coverage are distinct steps.
// Exercise the Windows owner check on both ends of our own loopback socket.
#[cfg(windows)]
#[test]
fn policy_replacement_after_the_403_retires_coverage_but_keeps_the_private_rejection() {
    private_rejection(REVIEW_LIMIT);
}

#[cfg(windows)]
#[test]
fn expired_review_retires_proof_before_the_403_and_keeps_the_original_login_informed() {
    private_rejection(Duration::ZERO);
}

#[cfg(windows)]
fn private_rejection(review_limit: Duration) {
    use crate::gateway::notices;
    let mut lab = reviewable();
    let (sender, mut mailbox, login) = notices::channel();
    let sender = Arc::new(sender);
    let (probe, steps) = mpsc::channel();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    session.review_probe = Some(probe);
    session.original_inbox = Arc::downgrade(&sender);
    let (copy, watch) = mpsc::channel();
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            copy.send(socket.try_clone().unwrap()).unwrap();
            lab.endpoint.session.handle_with_budget::<NativePeer>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + INPUT_LIMIT,
                review_limit,
            )
        });
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        let frame = lab.frame("/v1/responses", &draft("fixture-canary"));
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        for expected in [
            ReviewStage::Received,
            ReviewStage::Inspected { accepted: false },
        ] {
            let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, expected);
            resume.send(()).unwrap();
        }
        let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, ReviewStage::RejectionFlushed);
        let mut prefix = [0; 12];
        client.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 403");
        assert_eq!(login.outstanding(), 0);
        let session = &lab.endpoint.session;
        let binding = session.current_binding().unwrap();
        // A status read also checks for expired reviews. Verify the old
        // period was already retired before that independent refresh.
        let stored = session.coverage.lock().unwrap().status();
        let visible = session.refresh_evidence(&binding).unwrap().status();
        assert_eq!(stored.protection, visible.protection);
        assert_eq!(stored.issue, visible.issue);
        if !review_limit.is_zero() {
            fs::write(lab.folder.join("policy.json"), format!("{POLICY} ")).unwrap();
        }
        assert!(!session.snapshot.revoked());
        confirm_fin(&client.sock, watch.recv_timeout(LIMIT).unwrap());
        resume.send(()).unwrap();
        let _ = worker.join().unwrap();
        println!(
            "review_budget={review_limit:?} at_403={:?}",
            visible.protection
        );
        if review_limit.is_zero() {
            assert_eq!(visible.protection, Protection::Uncovered);
            assert_eq!(visible.issue, Some(Invalidation::ReviewInterrupted));
        } else {
            assert_eq!(visible.protection, Protection::Reviewable);
        }
    });
    lab.no_connection();
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    assert_eq!(login.outstanding(), 1);
    let notice = mailbox.current().unwrap();
    assert!(notice.unread);
    assert_eq!(notice.verdict, Verdict::Document);
    assert_eq!(notice.location, Location::Request);
    mailbox.acknowledge();
    assert!(mailbox.current().is_none());
    drop(sender);
    login.finish_within(LIMIT).unwrap();
    let session = &lab.endpoint.session;
    let row = session.coverage.lock().unwrap();
    println!(
        "review_budget={review_limit:?} after 403: unread=1 extra_events=0 protection={:?} upstream_bytes=0",
        row.status().protection
    );
    if review_limit.is_zero() {
        assert!(session.snapshot.current());
        assert_eq!(row.status().issue, Some(Invalidation::ReviewInterrupted));
    } else {
        assert!(session.snapshot.revoked());
        assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
    }
    assert_eq!(row.status().protection, Protection::Uncovered);
    assert!(row.latest().is_none());
}
