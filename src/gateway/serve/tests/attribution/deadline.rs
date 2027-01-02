use super::*;

// A response for the person who submitted the request and a reusable
// observation about the adapter have different lifetimes.
fn exhausted_review(body: &str, proof: Proof) -> (u16, bool, bool, Protection) {
    let lab = dedicated(Function::Conversation);
    lab.allowed_once(SAFE);
    let session = &lab.endpoint.session;
    let previous = {
        let mut row = session.coverage.lock().unwrap();
        let previous = row.latest().unwrap().clone();
        assert!(row.confirm(&previous, Proof::DeliveredOnce));
        previous
    };
    let code = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            session.handle_with_budget::<SyntheticCaller>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + INPUT_LIMIT,
                Duration::ZERO,
            )
        });
        let mut client = connect(lab.addr(), &session.receiver).unwrap();
        client
            .write_all(lab.frame("/v1/responses", body).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        worker.join().unwrap().unwrap();
        assert!(!reply.contains(SECRET) && !reply.contains("fixture-canary"));
        reply[9..12].parse::<u16>().unwrap()
    });
    lab.no_connection();
    assert!(session.snapshot.current());
    let result = {
        let events = lab.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].verdict.status(), code);
        let mut row = session.coverage.lock().unwrap();
        let latest = row.latest().unwrap().clone();
        assert_eq!(json!(latest)["count"], 2);
        (
            code,
            row.confirm(&previous, Proof::DeliveredOnce),
            row.confirm(&latest, proof),
            row.status().protection,
        )
    };
    lab.allowed_once(SAFE);
    let mut row = session.coverage.lock().unwrap();
    let fresh = row.latest().unwrap().clone();
    assert!(row.confirm(&fresh, Proof::DeliveredOnce));
    assert!(!row.confirm(&previous, Proof::DeliveredOnce));
    let recovery = row.status().protection;
    eprintln!("exhausted={result:?} after new safe submission={recovery:?}");
    assert_eq!(recovery, Protection::Pending);
    result
}

#[test]
fn exhausted_review_does_not_certify_an_early_denial_or_hide_an_observed_risk() {
    let unknown = SAFE.replace('}', ",\"memory_id\":\"opaque\"}");
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    let incomplete = exhausted_review(&unknown, Proof::StableDenial);
    let blocked = exhausted_review(&risk, Proof::RiskStoppedBeforeFirstByte);
    assert_eq!(incomplete, (503, false, false, Protection::Uncovered));
    assert_eq!(blocked, (403, false, false, Protection::Uncovered));
}

#[test]
fn a_partial_authenticated_body_cannot_certify_a_stable_denial_on_read_timeout() {
    let lab = dedicated(Function::Conversation);
    let session = &lab.endpoint.session;
    let frame = lab.frame("/v1/responses", SAFE);
    let reply = thread::scope(|scope| {
        let worker = scope.spawn(|| lab.operate::<SyntheticCaller>());
        let mut client = connect(lab.addr(), &session.receiver).unwrap();
        client
            .sock
            .set_read_timeout(Some(INPUT_LIMIT + LIMIT))
            .unwrap();
        client
            .write_all(&frame.as_bytes()[..frame.len() - 1])
            .unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        worker.join().unwrap().unwrap();
        reply
    });
    lab.no_connection();
    assert!(session.snapshot.current() && !reply.contains(SECRET));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    let mut row = session.coverage.lock().unwrap();
    let latest = row.latest().unwrap().clone();
    let certified = row.confirm(&latest, Proof::StableDenial);
    eprintln!(
        "partial input {:?} elapsed_us={} stable={certified}",
        events[0].verdict, events[0].elapsed_us
    );
    assert_eq!(events[0].verdict, Verdict::Cancelled);
    assert!(reply.starts_with("HTTP/1.1 409 ") && !certified);
}

#[test]
fn expiry_during_first_reply_checks_keeps_the_presubmitted_frame_on_the_client() {
    let mut lab = dedicated(Function::Conversation);
    lab.allowed_once(SAFE);
    let (paused, at_hello) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session).unwrap().hello_probe = Some(paused);
    let session = &lab.endpoint.session;
    let frame = lab.frame(
        "/v1/responses",
        &SAFE.replace("compiler warning", "fixture-canary"),
    );
    let mut trace = identity::Trace::default();
    let (attempt, handled) = thread::scope(|scope| {
        let (timing, deadline) = mpsc::channel();
        let lab_listener = &lab.endpoint.listener;
        let events = &lab.events;
        let worker = scope.spawn(move || {
            let (socket, _) = lab_listener.accept().unwrap();
            let end = Instant::now() + Duration::from_millis(750);
            timing.send(end).unwrap();
            session.handle_with_budget::<SyntheticCaller>(
                socket,
                &|event| events.lock().unwrap().push(event),
                end,
                REVIEW_LIMIT,
            )
        });
        let submit = scope.spawn(|| {
            identity::pinned_exchange(
                lab.addr(),
                &session.receiver.certificate,
                &frame,
                &mut trace,
            )
        });
        let end = deadline.recv_timeout(LIMIT).unwrap();
        let resume = at_hello.recv_timeout(LIMIT).unwrap();
        assert!(Instant::now() < end);
        thread::sleep(end.saturating_duration_since(Instant::now()));
        assert!(Instant::now() >= end);
        resume.send(()).unwrap();
        (submit.join().unwrap(), worker.join().unwrap())
    });
    lab.no_connection();
    assert!(session.snapshot.current());
    eprintln!(
        "expired hello reply={} client_after_hello={} authenticated={}",
        trace.server_bytes, trace.after_hello, trace.authenticated
    );
    assert_eq!(
        (trace.server_bytes, trace.after_hello, trace.authenticated),
        (0, 0, false)
    );
    assert!(attempt.is_err());
    assert_eq!(handled.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(lab.events.lock().unwrap().len(), 1);
    assert_eq!(json!(session.coverage.lock().unwrap().latest())["count"], 1);
}

#[cfg(windows)]
#[test]
fn a_late_timeout_callback_cannot_erase_a_newly_verified_delivery() {
    overlap_timeout(false);
}

#[cfg(windows)]
#[test]
fn idle_maintenance_retires_a_stalled_review_before_it_returns_without_invalidating_twice() {
    overlap_timeout(true);
}

#[cfg(windows)]
fn overlap_timeout(stall_review: bool) {
    let mut lab = dedicated(Function::Conversation);
    let confirm = |lab: &Lab, proof| {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let latest = row.latest().unwrap().clone();
        assert!(row.confirm(&latest, proof));
        latest
    };
    lab.allowed_once(SAFE);
    confirm(&lab, Proof::DeliveredOnce);
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    let previous = confirm(&lab, Proof::RiskStoppedBeforeFirstByte);
    let (probe, steps) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = Some(probe);
    let session = &lab.endpoint.session;
    let binding = session.current_binding().unwrap();
    // The next scheduled recipe operation is in the future. Only changes
    // in the display or an expired review can wake this idle poll.
    let mut maintenance = Maintenance::new(Instant::now() + LIMIT);
    let mut poll = || {
        let mut report = String::new();
        maintenance
            .poll(Instant::now(), session, || Ok(&binding), &mut |s| {
                report.push_str(s)
            })
            .unwrap();
        report
    };
    assert!(poll().contains("已验证可审查"));
    assert!(poll().is_empty());
    let resume_after = |expected| {
        let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, expected);
        resume
    };
    let inspected = || {
        resume_after(ReviewStage::Received).send(()).unwrap();
        resume_after(ReviewStage::Inspected { accepted: true })
    };
    let budget = if stall_review {
        Duration::from_millis(400)
    } else {
        Duration::ZERO
    };
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            session.handle_with_budget::<NativePeer>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + INPUT_LIMIT,
                budget,
            )
        });
        let mut client = connect(lab.addr(), &session.receiver).unwrap();
        client
            .write_all(lab.frame("/v1/responses", SAFE).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let decision = inspected();
        let mut read_failure = || {
            let finish = resume_after(ReviewStage::RejectionFlushed);
            let mut prefix = [0; 12];
            client.read_exact(&mut prefix).unwrap();
            assert_eq!(&prefix, b"HTTP/1.1 503");
            finish
        };
        let resume = if stall_review {
            thread::sleep(budget + Duration::from_millis(30));
            decision
        } else {
            decision.send(()).unwrap();
            read_failure()
        };
        lab.no_connection();
        assert_eq!(lab.events.lock().unwrap().len(), 2);
        // No worker callback, new connection or configuration change.
        let alert = poll();
        let before = session.refresh_evidence(&binding).unwrap().status();
        let reused = session
            .coverage
            .lock()
            .unwrap()
            .confirm(&previous, Proof::RiskStoppedBeforeFirstByte);
        let new_call =
            scope.spawn(|| lab.allowed_once(&SAFE.replace("compiler warning", "new submission")));
        inspected().send(()).unwrap();
        new_call.join().unwrap();
        let fresh = confirm(&lab, Proof::DeliveredOnce);
        resume.send(()).unwrap();
        if stall_review {
            read_failure().send(()).unwrap();
        }
        let mut rest = String::new();
        client.read_to_string(&mut rest).unwrap();
        assert!(!rest.contains(SECRET));
        worker.join().unwrap().unwrap();
        let mut row = session.coverage.lock().unwrap();
        let kept = row.confirm(&fresh, Proof::DeliveredOnce);
        let old = row.latest().unwrap().clone();
        assert!(!row.confirm(&old, Proof::StableDenial));
        assert_eq!(json!(old)["count"], 4);
        eprintln!(
            "stall_review={stall_review} alert={} state={:?} reused={reused} late_503_kept_fresh={kept}",
            !alert.is_empty(),
            before.protection
        );
        assert!(!reused && kept);
        assert!(alert.contains("未覆盖") && alert.contains("审查未完成"));
        assert!(!alert.contains(SECRET) && !alert.contains("fixture-canary"));
        assert_eq!(before.protection, Protection::Uncovered);
        assert_eq!(row.status().protection, Protection::Pending);
    });
    lab.no_connection();
    assert!(session.snapshot.current());
    assert_eq!(
        lab.events
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.verdict)
            .collect::<Vec<_>>(),
        [
            Verdict::Sent,
            Verdict::Document,
            Verdict::Sent,
            Verdict::Unavailable
        ]
    );
}

// Deterministic state test, independent of OS scheduling and socket timings.
#[test]
fn equal_and_staggered_review_deadlines_consume_exactly_the_due_slots() {
    let lab = dedicated(Function::Conversation);
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let sent = |row: &mut Coverage| {
        let proof = row.observe("/v1/responses", Verdict::Sent).unwrap();
        assert!(row.confirm(&proof, Proof::DeliveredOnce));
        proof
    };
    let original = sent(&mut row);
    let old = row.period();
    let first = Instant::now() + Duration::from_secs(1);
    let second = first + Duration::from_secs(1);
    row.watch_review(first);
    row.watch_review(second);
    row.watch_review(first);
    assert!(!row.finish_review(first, false));
    assert!(!row.expire_reviews(first - Duration::from_nanos(1)));
    assert!(row.confirm(&original, Proof::DeliveredOnce));
    assert!(row.expire_reviews(first));
    assert!(!row.confirm(&original, Proof::DeliveredOnce));
    assert_eq!(row.status().issue, Some(Invalidation::ReviewInterrupted));
    let middle = sent(&mut row);
    assert!(!row.expire_reviews(first));
    assert!(!row.finish_review(first, true));
    let delayed = row
        .observe_review(
            "/v1/responses",
            Verdict::Unavailable,
            true,
            Outage::Review,
            old,
        )
        .unwrap();
    assert!(!row.confirm(&delayed, Proof::StableDenial));
    assert!(row.confirm(&middle, Proof::DeliveredOnce));
    assert!(row.expire_reviews(second));
    assert!(!row.confirm(&middle, Proof::DeliveredOnce));
    assert_eq!(row.status().protection, Protection::Uncovered);
    let fresh = sent(&mut row);
    assert!(!row.expire_reviews(second));
    assert!(!row.finish_review(second, true));
    assert!(row.confirm(&fresh, Proof::DeliveredOnce));
    assert_eq!(row.status().protection, Protection::Pending);
}
