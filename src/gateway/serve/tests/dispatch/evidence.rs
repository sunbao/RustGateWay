//! Idle and queued status reports use the same isolated application files
//! as the dispatch loop. No scheduled write is due during a status read.
use super::*;
use crate::gateway::coverage::{Access, Function, Proof, Protection};

mod reconciliation;

fn configured() -> (Lab, Files) {
    let mut lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Draft),
    );
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { fixture, .. } = &mut session.admission else {
        unreachable!()
    };
    *fixture = Some((lab.folder.clone(), key));
    (lab, files)
}

fn prove(lab: &Lab) {
    let session = &lab.endpoint.session;
    lab.allowed_once(SAFE);
    {
        let mut row = session.coverage.lock().unwrap();
        let sent = row.latest().unwrap().clone();
        assert!(row.confirm(&sent, Proof::DeliveredOnce));
    }
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    let mut row = session.coverage.lock().unwrap();
    let stopped = row.latest().unwrap().clone();
    assert!(row.confirm(&stopped, Proof::RiskStoppedBeforeFirstByte));
    assert_eq!(row.status().protection, Protection::Reviewable);
}

fn idle(fault: &str, pending: bool) {
    let (lab, files) = configured();
    let session = &lab.endpoint.session;
    let binding = session.current_binding().unwrap();
    let start = Instant::now();
    let mut cycle = Maintenance::new(start);
    cycle
        .poll(start, session, || Ok(&binding), &mut |_| {})
        .unwrap();
    prove(&lab);
    let old = session.coverage.lock().unwrap().latest().unwrap().clone();
    let mut updates = Vec::new();
    let mut publish = |s: &str| {
        assert!(session.coverage.try_lock().is_ok());
        assert!(!s.contains(SECRET) && !s.contains("fixture-canary"));
        updates.push(s.to_owned());
    };
    if !pending {
        cycle
            .poll(
                start + Duration::from_millis(20),
                session,
                || Ok(&binding),
                &mut publish,
            )
            .unwrap();
        assert!(!session.changed.load(Ordering::Acquire));
    }
    let initial = files.read();
    match fault {
        "expired" => session.route.target.observe_expiry(),
        "admission" => {
            let Admission::Isolated { current, .. } = &session.admission else {
                unreachable!()
            };
            current.store(false, Ordering::Release);
        }
        "revoked" => session.snapshot.revoke(),
        "restart-install" => {
            fs::remove_file(files.config()).unwrap();
            fs::remove_file(lab.folder.join("state/codex-restore.v2")).unwrap();
        }
        "application" => {
            fs::write(
                files.config(),
                initial.replace(
                    "model_provider = \"rustgateway\"",
                    "model_provider = \"openai\"",
                ),
            )
            .unwrap();
        }
        name => {
            let path = lab.folder.join(name);
            let mut content = fs::read(&path).unwrap();
            content.push(b' ');
            fs::write(path, content).unwrap();
        }
    }
    let delta = if pending {
        Duration::from_millis(40)
    } else {
        Duration::from_secs(6)
    };
    let result = cycle.poll(start + delta, session, || Ok(&binding), &mut publish);
    // As in run_inner, emit the stopped view if the loop had to exit.
    if result.is_err() {
        session.stopped(&mut publish);
    }
    if !pending {
        assert!(updates.remove(0).contains("已验证可审查"));
    }
    let mut row = session.coverage.lock().unwrap();
    let reusable = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
    println!(
        "idle fault={fault} pending={pending} protection={:?} reusable={reusable} retired={}",
        row.status().protection,
        session.snapshot.revoked()
    );
    assert!(!reusable);
    assert_eq!(row.status().protection, Protection::Uncovered);
    assert_eq!(row.status().access, Access::Pending);
    assert!(
        updates
            .iter()
            .all(|s| !s.contains("已验证可审查") && !s.contains("已接入"))
    );
    assert!(updates.last().unwrap().contains("未覆盖"));
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    lab.no_connection();
    if matches!(fault, "application" | "restart-install") {
        assert!(result.is_ok() && !session.snapshot.revoked());
        assert_eq!(row.status().issue, Some(Invalidation::ConfigurationDrift));
        drop(row);
        if pending {
            assert!(files.read().contains("model_provider = \"openai\""));
            cycle
                .poll(
                    start + Duration::from_secs(6),
                    session,
                    || Ok(&binding),
                    &mut |_| {},
                )
                .unwrap();
        }
        assert_eq!(files.address(), lab.addr());
        assert!(session.coverage.lock().unwrap().latest().is_none());
        prove(&lab);
    } else {
        assert!(result.is_err() && session.snapshot.revoked());
        assert!(updates.last().unwrap().contains("网关已停止"));
        assert_eq!(files.read(), initial);
    }
}

#[test]
fn queued_status_rechecks_sources_without_a_new_request() {
    for fault in [
        "policy.json",
        "gateway.json",
        "expired",
        "admission",
        "revoked",
    ] {
        idle(fault, true);
    }
}

#[test]
fn scheduled_idle_check_retires_previous_proofs_without_new_input() {
    for fault in [
        "policy.json",
        "gateway.json",
        "expired",
        "admission",
        "revoked",
    ] {
        idle(fault, false);
    }
}

#[test]
fn an_application_edit_withdraws_the_queued_view_without_repairing_on_read() {
    idle("application", true);
}

#[test]
fn a_reinstall_after_losing_both_files_requires_fresh_proofs() {
    idle("restart-install", false);
}

#[test]
fn an_observed_edit_still_retires_the_receipt_when_restored_during_lock_contention() {
    let (mut lab, files) = configured();
    let (sender, wait) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .evidence_wait = Some(sender);
    let session = &lab.endpoint.session;
    let binding = session.current_binding().unwrap();
    let start = Instant::now();
    let mut cycle = Maintenance::new(start);
    cycle
        .poll(start, session, || Ok(&binding), &mut |_| {})
        .unwrap();
    prove(&lab);
    let original = files.read();
    let changed = original.replace(
        "model_provider = \"rustgateway\"",
        "model_provider = \"openai\"",
    );
    let held = session.coverage.lock().unwrap();
    let old = held.latest().unwrap().clone();
    fs::write(files.config(), &changed).unwrap();
    assert!(!binding.published_configuration_matches());
    // The view has already encountered the row lock before the file is
    // restored. Neither the holder nor the reader creates a new observation.
    let view = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let mut message = String::new();
            cycle
                .poll(
                    start + Duration::from_millis(100),
                    session,
                    || Ok(&binding),
                    &mut |s| message.push_str(s),
                )
                .unwrap();
            message
        });
        let blocked = wait.recv_timeout(LIMIT);
        fs::write(files.config(), &original).unwrap();
        drop(held);
        blocked.unwrap();
        reader.join().unwrap()
    });
    lab.no_connection();
    assert!(binding.published_configuration_matches());
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    let mut row = session.coverage.lock().unwrap();
    let reusable = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
    println!(
        "edit restored while view waited: protection={:?} reusable={reusable} extra_events=0",
        row.status().protection
    );
    assert!(!reusable && row.latest().is_none());
    assert_eq!(row.status().issue, Some(Invalidation::ConfigurationDrift));
    assert!(view.contains("未覆盖") && !view.contains("已验证可审查"));
    drop(row);
    prove(&lab);
}

// The risk result still belongs to this connection. The previous application
// route, on the other hand, has disappeared before the evidence is recorded.
#[test]
fn application_drift_during_review_cannot_certify_the_old_route() {
    let (mut lab, files) = configured();
    let (probe, steps) = mpsc::channel();
    let start = Instant::now();
    let mut cycle = Maintenance::new(start);
    {
        let session = &lab.endpoint.session;
        let binding = session.current_binding().unwrap();
        cycle
            .poll(start, session, || Ok(&binding), &mut |_| {})
            .unwrap();
    }
    prove(&lab);
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = Some(probe);
    let session = &lab.endpoint.session;
    let before = session.coverage.lock().unwrap().latest().unwrap().clone();
    let drift = files.read().replace(
        "model_provider = \"rustgateway\"",
        "model_provider = \"openai\"",
    );
    thread::scope(|s| {
        let risk = SAFE.replace("compiler warning", "fixture-canary");
        let frame = lab.frame("/v1/responses", &risk);
        let lab = &lab;
        let client = s.spawn(move || lab.call(&frame));
        for target in [
            ReviewStage::Received,
            ReviewStage::Inspected { accepted: false },
        ] {
            let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, target);
            if stage != ReviewStage::Received {
                fs::write(files.config(), &drift).unwrap();
            }
            resume.send(()).unwrap();
        }
        assert!(client.join().unwrap().starts_with("HTTP/1.1 403 "));
    });
    lab.no_connection();
    assert_eq!(files.read(), drift);
    assert_eq!(lab.events.lock().unwrap().len(), 3);
    assert_eq!(lab.events.lock().unwrap()[2].verdict, Verdict::Document);
    let mut row = session.coverage.lock().unwrap();
    let reusable = row.confirm(&before, Proof::RiskStoppedBeforeFirstByte);
    println!(
        "application drift before commit: protection={:?} reusable={reusable} status=403 upstream=0",
        row.status().protection
    );
    assert_eq!(row.status().issue, Some(Invalidation::ConfigurationDrift));
    assert!(row.latest().is_none() && !reusable);
    assert!(!session.snapshot.revoked());
}
