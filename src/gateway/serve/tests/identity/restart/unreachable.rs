//! AC-094: observe each failure before the first model application byte.
use super::*;

fn conversation() -> Lab {
    Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    )
}

fn transport(lab: &mut Lab) -> &mut Upstream {
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    &mut Arc::get_mut(&mut session.route.target).unwrap().transport
}

fn not_sent(lab: &Lab, reply: &str, stage: &str) {
    lab.no_connection();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let error = &serde_json::from_str::<serde_json::Value>(body).unwrap()["error"];
    assert!(
        head.lines()
            .any(|s| s == format!("Content-Length: {}", body.len()))
    );
    assert!(!reply.contains("api.example.invalid") && !reply.contains("synthetic lookup failure"));
    assert!(!reply.contains("compiler warning") && !reply.contains("Retry-After"));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    let event = events[0];
    let row = lab.endpoint.session.coverage.lock().unwrap();
    assert_eq!(json!(row.latest())["complete"], true);
    assert_eq!(row.status().issue, Some(Invalidation::UpstreamUnavailable));
    assert_eq!(row.status().protection, Protection::Uncovered);
    let view = render_text(std::slice::from_ref(&*row));
    assert!(view.contains("上游不可用") && !view.contains("审查不可用"));
    eprintln!(
        "{stage} upstream_application_bytes=0 status={} event={}",
        &head[9..12],
        event.verdict.label()
    );
    assert!(head.starts_with("HTTP/1.1 502 "));
    assert_eq!(event.verdict.label(), "upstream_unreachable");
    assert_eq!(event.verdict.status(), 502);
    assert_eq!(event.location, Location::Request);
    assert_eq!(event.part, None);
    assert_eq!(
        error,
        &json!({
            "type": "upstream", "code": "upstream_unreachable",
            "location": "request", "delivery": "not_sent",
            "message": "模型服务不可达，本次未发送"
        })
    );
}

#[test]
fn injected_lookup_failure_never_opens_a_socket_or_replays_on_recovery() {
    let mut lab = conversation();
    transport(&mut lab).fail_lookup = true;
    let reply = lab.call(&lab.frame("/v1/responses", SAFE));
    not_sent(&lab, &reply, "lookup");
    transport(&mut lab).fail_lookup = false;
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    let session = &lab.endpoint.session;
    assert_eq!(
        session.coverage.lock().unwrap().status().issue,
        Some(Invalidation::UpstreamUnavailable)
    );
    lab.allowed_once(AFTER);
    let row = session.coverage.lock().unwrap();
    assert!(row.status().issue.is_none());
    assert_eq!(row.status().protection, Protection::Pending);
    assert_eq!(json!(row.latest())["count"], 3);
}

#[test]
fn the_closed_loopback_port_reports_one_refused_connection_and_no_delivery() {
    let mut lab = conversation();
    let address = lab.receiver.local_addr().unwrap();
    let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop(std::mem::replace(&mut lab.receiver, spare));
    let (tx, rx) = mpsc::channel();
    transport(&mut lab).dial_failure = Some(tx);
    let reply = lab.call(&lab.frame("/v1/responses", SAFE));
    assert_eq!(rx.try_recv().unwrap(), io::ErrorKind::ConnectionRefused);
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
    lab.receiver = TcpListener::bind(address).unwrap();
    not_sent(&lab, &reply, "refused");
    lab.allowed_once(AFTER);
}

#[test]
fn an_untrusted_provider_receives_only_a_handshake() {
    let mut lab = conversation();
    let reply = wrong_provider(&mut lab, |lab| lab.call(&lab.frame("/v1/responses", SAFE)));
    not_sent(&lab, &reply, "certificate");
    lab.allowed_once(AFTER);
}

#[test]
fn a_policy_change_during_a_bad_handshake_still_revokes_the_route() {
    let mut lab = conversation();
    let path = lab.folder.join("policy.json");
    lab.identity = Receiver::new().unwrap();
    let reply = thread::scope(|scope| {
        let observed = scope.spawn(|| {
            evidence::provider(&lab, || {
                fs::write(&path, POLICY.replace("fixture-canary", "fixture-update"))
            })
        });
        let reply = lab.call(&lab.frame("/v1/responses", SAFE));
        assert_eq!(
            observed.join().unwrap().unwrap(),
            Evidence::StoppedAfterHello
        );
        reply
    });
    lab.no_connection();
    assert!(reply.starts_with("HTTP/1.1 503 ") && reply.contains("review_unavailable"));
    assert!(!reply.contains("upstream_unreachable"));
    let session = &lab.endpoint.session;
    assert!(session.snapshot.revoked());
    assert_eq!(
        session.coverage.lock().unwrap().status().issue,
        Some(Invalidation::Unavailable)
    );
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Unavailable);
}

#[test]
fn a_provider_error_after_delivery_keeps_the_interruption_contract() {
    // Only the independent receiver can prove how much of the request arrived.
    // A provider status alone cannot prove receipt or authorize another send.
    for code in [429, 503] {
        let lab = conversation();
        let reply =
            format!("HTTP/1.1 {code} Error\r\nRetry-After: 73\r\nContent-Length: 7\r\n\r\nprivate");
        let response = thread::scope(|s| {
            let upstream = s.spawn(|| lab.receive_once(reply.as_bytes()));
            let response = lab.call(&lab.frame("/v1/responses", SAFE));
            let received = upstream.join().unwrap();
            assert!(received.ends_with(SAFE) && received.matches(SECRET).count() == 1);
            eprintln!(
                "provider_status={code} received_once={} body_bytes={}",
                received.len(),
                SAFE.len()
            );
            response
        });
        lab.no_connection();
        assert!(response.starts_with("HTTP/1.1 502 ") && response.contains("delivery_interrupted"));
        assert!(!response.contains("not_sent") && !response.contains("upstream_unreachable"));
        assert!(!response.contains("Retry-After") && !response.contains("private"));
        let events = lab.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].verdict, Verdict::UpstreamError);
    }
}

#[cfg(windows)]
#[test]
fn a_provider_failure_withdraws_proofs_before_the_reply_even_if_ownership_ends() {
    static OWNED: AtomicBool = AtomicBool::new(true);
    struct Original;
    impl Caller for Original {
        fn identify(_: &TcpStream) -> io::Result<Self> {
            Ok(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            OWNED.load(Ordering::Acquire) && SyntheticCaller.allows(socket, image)
        }
    }
    for lost in [false, true] {
        OWNED.store(true, Ordering::Release);
        let mut lab = conversation();
        let confirm = |lab: &Lab, proof| {
            let mut row = lab.endpoint.session.coverage.lock().unwrap();
            let receipt = row.latest().unwrap().clone();
            assert!(row.confirm(&receipt, proof));
            receipt
        };
        lab.allowed_once(SAFE);
        confirm(&lab, Proof::DeliveredOnce);
        let risk = SAFE.replace("compiler warning", "fixture-canary");
        assert!(
            lab.call(&lab.frame("/v1/responses", &risk))
                .starts_with("HTTP/1.1 403 ")
        );
        lab.no_connection();
        let old = confirm(&lab, Proof::RiskStoppedBeforeFirstByte);
        let (probe, steps) = mpsc::channel();
        Arc::get_mut(&mut lab.endpoint.session)
            .unwrap()
            .review_probe = Some(probe);
        let session = &lab.endpoint.session;
        let trusted = std::mem::replace(&mut lab.identity, Receiver::new().unwrap());
        let expected = evidence::provider_control(
            &lab.identity,
            &trusted.certificate,
            CertificateFailure::UntrustedRoot,
        );
        let checkpoint = |expected| {
            let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, expected);
            resume
        };
        let inspect = || {
            checkpoint(ReviewStage::Received).send(()).unwrap();
            checkpoint(ReviewStage::Inspected { accepted: true })
                .send(())
                .unwrap();
        };
        thread::scope(|s| {
            let worker = s.spawn(|| lab.operate::<Original>());
            let provider = s.spawn(|| evidence::provider(&lab, || Ok(())));
            let mut client = connect(lab.addr(), &session.receiver).unwrap();
            client
                .write_all(lab.frame("/v1/responses", SAFE).as_bytes())
                .unwrap();
            client.flush().unwrap();
            inspect();
            let release = checkpoint(ReviewStage::RejectionFlushed);
            let mut prefix = [0; 12];
            client.read_exact(&mut prefix).unwrap();
            assert_eq!(&prefix, b"HTTP/1.1 502");
            assert_eq!(provider.join().unwrap().unwrap(), expected);
            lab.no_connection();
            let (before, reused) = {
                let mut row = session.coverage.lock().unwrap();
                (
                    row.status().protection,
                    row.confirm(&old, Proof::RiskStoppedBeforeFirstByte),
                )
            };
            assert_eq!(lab.events.lock().unwrap().len(), 2);
            OWNED.store(!lost, Ordering::Release);
            let newer = s.spawn(|| lab.call(&lab.frame("/v1/responses", AFTER)));
            inspect();
            let (received, bytes) =
                Lab::receive_before_reply(&trusted, lab.accept_provider(), OK, LIMIT, || {})
                    .unwrap();
            assert!(received.ends_with(AFTER) && bytes == received.len());
            assert!(newer.join().unwrap().starts_with("HTTP/1.1 200 "));
            let fresh = confirm(&lab, Proof::DeliveredOnce);
            release.send(()).unwrap();
            let mut rest = String::new();
            client.read_to_string(&mut rest).unwrap();
            assert!(rest.contains("upstream_unreachable") && !rest.contains(SECRET));
            worker.join().unwrap().unwrap();
            let mut row = session.coverage.lock().unwrap();
            let kept = row.confirm(&fresh, Proof::DeliveredOnce);
            let events = lab.events.lock().unwrap().len();
            println!(
                "flushed=502 lost={lost} status={before:?} old_reused={reused} new_kept={kept} events={events}"
            );
            assert_eq!(events, if lost { 3 } else { 4 });
            assert!(!reused && kept);
            assert_eq!(before, Protection::Uncovered);
            assert_eq!(row.status().protection, Protection::Pending);
        });
        lab.no_connection();
    }
}
