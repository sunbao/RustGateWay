//! Simulate provider restart and a trusted address change on IPv4 loopback.
//! No DNS resolver, OS power event or interface change participates here.
use super::evidence::CertificateFailure;
use super::*;
use crate::gateway::coverage::{Access, Proof, Protection, render_text};

mod unreachable;

const BEFORE: &str = r#"{"model":"local-test","input":"before restart"}"#;
const PENDING: &str = r#"{"model":"local-test","input":"pending during address change"}"#;
const AFTER: &str = r#"{"model":"local-test","input":"new request after restart"}"#;
const CURRENT_AUTH: &str = "synthetic-reloaded-session";

fn restart_provider(lab: &mut Lab) {
    let address = lab.receiver.local_addr().unwrap();
    let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop(std::mem::replace(&mut lab.receiver, spare));
    lab.receiver = TcpListener::bind(address).unwrap();
    let replacement = Receiver::new().unwrap();
    assert!(replacement.certificate != lab.identity.certificate);
    lab.identity = replacement;
}

#[test]
fn restarted_provider_counter_sees_a_complete_explicitly_trusted_control() {
    let mut lab = Lab::new();
    restart_provider(&mut lab);
    let frame = lab.frame("/v1/responses", BEFORE);
    let addr = lab.receiver.local_addr().unwrap();
    // Positive control only: the independent provider can decrypt the exact
    // synthetic frame with both a credential and a prompt when explicitly pinned.
    thread::scope(|s| {
        let seen = s.spawn(|| evidence::local(&lab.receiver, &lab.identity));
        let mut client = submit(addr, &lab.identity.certificate, &frame).unwrap();
        client.conn.send_close_notify();
        client.flush().unwrap();
        client.sock.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(frame.contains(SECRET) && frame.ends_with(BEFORE));
        assert_eq!(seen.join().unwrap().unwrap(), Evidence::Closed(frame.len()));
    });
    lab.no_connection();
    assert!(lab.events.lock().unwrap().is_empty());
}

fn rejected_by_new_certificate(
    lab: &Lab,
    root: &CertificateDer<'static>,
    failure: CertificateFailure,
) {
    let frame = lab.frame("/v1/responses", BEFORE);
    // The production error is intentionally sanitized. Compare handshake
    // progress with a separately typed failure on the same SNI and trust root.
    let expected = evidence::provider_control(&lab.identity, root, failure);
    thread::scope(|s| {
        let observed = s.spawn(|| evidence::provider(lab, || Ok(())));
        let reply = lab.call(&frame);
        assert_eq!(observed.join().unwrap().unwrap(), expected);
        assert!(reply.starts_with("HTTP/1.1 502 ") && reply.contains("upstream_unreachable"));
        assert!(
            !reply.contains(BEFORE) && !reply.contains("before restart") && !reply.contains(SECRET)
        );
    });
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].verdict, Verdict::UpstreamUnreachable);
}

fn signed_provider(issuer: &rcgen::Issuer<'_, rcgen::KeyPair>, name: &str) -> Receiver {
    let mut leaf = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, name);
    leaf.extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, issuer).unwrap().der().clone();
    let mut config = ServerConfig::builder_with_provider(upstream::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Receiver {
        certificate,
        config: Arc::new(config),
    }
}

#[test]
fn trusted_issuer_with_a_different_dns_name_cannot_receive_the_gateway_request() {
    const HOST: &str = "api.example.invalid";
    const OTHER: &str = "other.example.invalid";
    // One in-memory test CA signs both leaves. No network name resolution
    // or machine certificate store is involved.
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    ca.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "isolated-provider-ca");
    let key = rcgen::KeyPair::generate().unwrap();
    let root = ca.self_signed(&key).unwrap().der().clone();
    let issuer = rcgen::Issuer::new(ca, key);
    let mut lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    );
    let port = lab.receiver.local_addr().unwrap().port();
    let route = &mut Arc::get_mut(&mut lab.endpoint.session).unwrap().route;
    assert_eq!(route.target.authority, format!("{HOST}:{port}"));
    Arc::get_mut(&mut route.target).unwrap().transport =
        Upstream::for_test(HOST, port, root.clone()).unwrap();
    lab.identity = signed_provider(&issuer, HOST);
    permitted_once(&lab, SAFE);
    let before = {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let proof = row.latest().unwrap().clone();
        assert!(row.confirm(&proof, Proof::DeliveredOnce));
        proof
    };

    // Swap only the served leaf and key, preserving the entire gateway route.
    let matched = std::mem::replace(&mut lab.identity, signed_provider(&issuer, OTHER));
    rejected_by_new_certificate(&lab, &root, CertificateFailure::OtherName(OTHER));
    {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        assert_eq!(json!(row.latest())["count"], 2);
        assert_eq!(json!(row.latest())["complete"], true);
        assert_eq!(row.status().protection, Protection::Uncovered);
        assert!(!row.confirm(&before, Proof::DeliveredOnce));
        assert!(render_text(std::slice::from_ref(&*row)).contains("上游不可用"));
    }
    lab.identity = matched;
    lab.allowed_once(AFTER);
    {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        assert_eq!(json!(row.latest())["count"], 3);
        assert_eq!(json!(row.latest())["complete"], true);
        assert_eq!(row.status().access, Access::Connected);
        assert_eq!(row.status().protection, Protection::Pending);
        assert!(row.status().issue.is_none());
        assert!(!row.confirm(&before, Proof::DeliveredOnce));
        assert!(!render_text(std::slice::from_ref(&*row)).contains("保护异常"));
    }
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [Verdict::Sent, Verdict::UpstreamUnreachable, Verdict::Sent]
    );
    let history = format!("{events:?}");
    assert!(!history.contains(SECRET) && !history.contains(BEFORE));
    drop(events);
    // The two successful calls straddle a trust failure. Neither a stale
    // delivery receipt nor an unconfirmed third call can complete the proof.
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let proof = row.latest().unwrap().clone();
        assert!(row.confirm(&proof, Proof::RiskStoppedBeforeFirstByte));
        assert_eq!(row.status().protection, Protection::Pending);
    }
    lab.allowed_once(AFTER);
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let proof = row.latest().unwrap().clone();
    assert_eq!(json!(proof)["count"], 5);
    assert!(row.confirm(&proof, Proof::DeliveredOnce));
    assert_eq!(row.status().protection, Protection::Reviewable);
}

#[test]
fn an_intervening_local_refusal_does_not_prove_provider_recovery() {
    let mut lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    );
    permitted_once(&lab, SAFE);
    let trusted = lab.identity.certificate.clone();
    restart_provider(&mut lab);
    rejected_by_new_certificate(&lab, &trusted, CertificateFailure::UntrustedRoot);

    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let latest = row.latest().unwrap().clone();
    assert_eq!(json!(latest)["count"], 3);
    assert!(!row.confirm(&latest, Proof::RiskStoppedBeforeFirstByte));
    assert_eq!(row.status().protection, Protection::Uncovered);
    assert!(render_text(std::slice::from_ref(&*row)).contains("上游不可用"));
}

#[test]
fn a_late_reply_from_before_the_certificate_failure_cannot_clear_it() {
    let mut lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    );
    permitted_once(&lab, SAFE);
    let original = std::mem::replace(&mut lab.identity, Receiver::new().unwrap());
    let first = lab.frame("/v1/responses", PENDING);
    thread::scope(|s| {
        let pending = s.spawn(|| lab.call(&first));
        let socket = accept_bounded(&lab.receiver);
        // This provider already holds the first request in full. Withhold
        // its reply until a second request has failed on the new certificate.
        let (received, bytes) = Lab::receive_before_reply(&original, socket, OK, LIMIT, || {
            rejected_by_new_certificate(
                &lab,
                &original.certificate,
                CertificateFailure::UntrustedRoot,
            );
        })
        .unwrap();
        assert!(received.ends_with(PENDING) && received.matches(SECRET).count() == 1);
        assert_eq!(bytes, received.len());
        assert!(pending.join().unwrap().starts_with("HTTP/1.1 200 "));
    });
    lab.no_connection();
    {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let late = row.latest().unwrap().clone();
        assert_eq!(json!(late)["count"], 3);
        assert_eq!(json!(late)["complete"], true);
        assert_eq!(row.status().issue, Some(Invalidation::UpstreamUnavailable));
        assert_eq!(row.status().protection, Protection::Uncovered);
        assert!(!row.confirm(&late, Proof::DeliveredOnce));
    }
    lab.identity = original;
    lab.allowed_once(AFTER);
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let fresh = row.latest().unwrap().clone();
    assert_eq!(json!(fresh)["count"], 4);
    assert!(row.status().issue.is_none());
    assert_eq!(row.status().protection, Protection::Pending);
    assert!(row.confirm(&fresh, Proof::DeliveredOnce));
}

// Match the end of a previous provider request to its original period, even
// when the new period has no diagnostic issue and a reply arrives out of order.
fn old_receipt_after_reset(newer_risk: bool) {
    let lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    );
    let session = &lab.endpoint.session;
    let first = lab.frame("/v1/responses", PENDING);
    let mut fresh = None;
    thread::scope(|s| {
        let pending = s.spawn(|| lab.call(&first));
        let socket = accept_bounded(&lab.receiver);
        let (received, bytes) = Lab::receive_before_reply(&lab.identity, socket, OK, LIMIT, || {
            session.coverage.lock().unwrap().discard_proofs();
            if newer_risk {
                let risk = SAFE.replace("compiler warning", "fixture-canary");
                assert!(
                    lab.call(&lab.frame("/v1/responses", &risk))
                        .starts_with("HTTP/1.1 403 ")
                );
                fresh = session.coverage.lock().unwrap().latest().cloned();
            }
            lab.no_connection();
        })
        .unwrap();
        assert!(received.ends_with(PENDING) && received.matches(SECRET).count() == 1);
        assert_eq!(bytes, received.len());
        assert!(pending.join().unwrap().starts_with("HTTP/1.1 200 "));
    });
    lab.no_connection();
    let mut row = session.coverage.lock().unwrap();
    let late = row.latest().unwrap().clone();
    assert_eq!(json!(late)["count"], 1 + u32::from(newer_risk));
    assert!(!row.confirm(&late, Proof::DeliveredOnce));
    assert_eq!(row.status().issue, None);
    assert_eq!(row.status().protection, Protection::Pending);
    let confirmed = fresh.is_some_and(|obs| row.confirm(&obs, Proof::RiskStoppedBeforeFirstByte));
    println!(
        "late reply: newer_risk={newer_risk} current_risk_confirmed={confirmed} access={:?} protection={:?}",
        row.status().access,
        row.status().protection
    );
    assert_eq!(confirmed, newer_risk);
    assert_eq!(
        row.status().access,
        if newer_risk {
            Access::Connected
        } else {
            Access::Pending
        }
    );
    drop(row);
    lab.allowed_once(AFTER);
    let mut row = session.coverage.lock().unwrap();
    let proof = row.latest().unwrap().clone();
    assert!(row.confirm(&proof, Proof::DeliveredOnce));
    assert_eq!(
        row.status().protection,
        if newer_risk {
            Protection::Reviewable
        } else {
            Protection::Pending
        }
    );
}

#[test]
fn an_old_reply_cannot_create_access_in_an_empty_period() {
    old_receipt_after_reset(false);
}

#[test]
fn an_old_reply_cannot_displace_a_newer_unconfirmed_risk() {
    old_receipt_after_reset(true);
}

#[test]
fn a_request_already_sent_before_evidence_expiry_cannot_supply_a_fresh_proof() {
    let lab = Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(Function::Conversation),
    );
    let first = lab.frame("/v1/responses", PENDING);
    thread::scope(|s| {
        let pending = s.spawn(|| lab.call(&first));
        let socket = accept_bounded(&lab.receiver);
        let (received, bytes) = Lab::receive_before_reply(&lab.identity, socket, OK, LIMIT, || {
            lab.endpoint
                .session
                .coverage
                .lock()
                .unwrap()
                .invalidate(Invalidation::EvidenceExpired);
            let risk = SAFE.replace("compiler warning", "fixture-canary");
            assert!(
                lab.call(&lab.frame("/v1/responses", &risk))
                    .starts_with("HTTP/1.1 403 ")
            );
            lab.no_connection();
            let mut row = lab.endpoint.session.coverage.lock().unwrap();
            let proof = row.latest().unwrap().clone();
            assert!(row.confirm(&proof, Proof::RiskStoppedBeforeFirstByte));
        })
        .unwrap();
        assert!(received.ends_with(PENDING) && received.matches(SECRET).count() == 1);
        assert_eq!(bytes, received.len());
        assert!(pending.join().unwrap().starts_with("HTTP/1.1 200 "));
    });
    lab.no_connection();
    {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let stale = row.latest().unwrap().clone();
        assert_eq!(json!(stale)["count"], 2);
        assert!(!row.confirm(&stale, Proof::DeliveredOnce));
        assert_eq!(row.status().protection, Protection::Pending);
    }
    lab.allowed_once(AFTER);
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let fresh = row.latest().unwrap().clone();
    assert!(row.confirm(&fresh, Proof::DeliveredOnce));
    assert_eq!(row.status().protection, Protection::Reviewable);
}

fn switch_address(lab: &mut Lab) -> TcpListener {
    let next = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = next.local_addr().unwrap().port();
    let previous = std::mem::replace(&mut lab.receiver, next);
    assert_ne!(port, previous.local_addr().unwrap().port());
    lab.identity = Receiver::new().unwrap();

    // The upstream address alone changes in the trusted fixture on disk.
    let file = lab.folder.join("gateway.json");
    let mut cfg: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    cfg["upstreams"][0]["base_url"] = json!(format!("https://api.example.invalid:{port}"));
    fs::write(&file, cfg.to_string()).unwrap();

    // Load the new address through the normal checks. The adapter and TLS
    // root both stay confined to this loopback fixture.
    let mut gateway = LocalGateway::load(&file, None).unwrap();
    assert!(!gateway.has_verified_route());
    let mut route = gateway.routes.pop().unwrap();
    let authority = format!("api.example.invalid:{port}");
    assert_eq!(route.target.authority, authority);
    Arc::get_mut(&mut route.target).unwrap().transport = Upstream::for_test(
        "api.example.invalid",
        port,
        lab.identity.certificate.clone(),
    )
    .unwrap();
    let admission = Admission::Isolated {
        image: route.image.clone(),
        authority,
        current: AtomicBool::new(true),
        token: None,
        fixture: None,
        proof: ReceiverProof::Temporary,
    };
    // Keep the application's fixed loopback port. An accepted connection
    // remains owned by the old session even while the new one is available.
    lab.endpoint = Endpoint::listen(gateway.snapshot, route, admission, |address| {
        assert_eq!(address, lab.addr());
        lab.endpoint.listener.try_clone()
    })
    .unwrap();
    empty(&previous);
    lab.no_connection();
    previous
}

fn finish_old_submission_after_move(lab: &mut Lab) -> TcpListener {
    let old = lab.endpoint.session.clone();
    let listener = lab.endpoint.listener.try_clone().unwrap();
    let frame = lab.frame("/v1/responses", PENDING);
    let (prefix, last) = frame.as_bytes().split_at(frame.len() - 1);
    let events = Mutex::new(Vec::new());
    thread::scope(|s| {
        let serve = s.spawn(|| {
            let socket = accept_bounded(&listener);
            listener.set_nonblocking(false).unwrap();
            old.handle::<SyntheticCaller>(socket, &|event| events.lock().unwrap().push(event))
        });
        let mut pending = connect(lab.addr(), &old.receiver).unwrap();
        pending.write_all(prefix).unwrap();
        pending.flush().unwrap();
        assert!(old.snapshot.current());
        lab.no_connection();
        let previous = switch_address(lab);
        pending.write_all(last).unwrap();
        pending.flush().unwrap();
        let mut reply = String::new();
        pending.read_to_string(&mut reply).unwrap();
        serve.join().unwrap().unwrap();
        assert!(reply.starts_with("HTTP/1.1 503 "));
        assert!(!reply.contains(SECRET) && !reply.contains(PENDING));
        let notifications = events.lock().unwrap();
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].verdict, Verdict::Unavailable);
        assert!(old.snapshot.revoked());
        lab.no_connection();
        empty(&previous);
        previous
    })
}

#[test]
fn changed_provider_and_stale_connection_cannot_replay_on_a_reloaded_route() {
    let mut lab = Lab::new();
    permitted_once(&lab, SAFE);
    let original = lab.identity.certificate.clone();
    restart_provider(&mut lab);
    rejected_by_new_certificate(&lab, &original, CertificateFailure::UntrustedRoot);

    let old = lab.endpoint.session.clone();
    let previous = finish_old_submission_after_move(&mut lab);
    let authority = format!(
        "api.example.invalid:{}",
        lab.receiver.local_addr().unwrap().port()
    );
    assert_eq!(lab.endpoint.session.route.target.authority, authority);
    assert!(lab.endpoint.session.snapshot.current());
    assert!(old.receiver.certificate != lab.endpoint.session.receiver.certificate);

    let risk = lab.frame(
        "/v1/responses",
        &AFTER.replace("new request", "fixture-canary"),
    );
    assert!(lab.call(&risk).starts_with("HTTP/1.1 403 "));
    lab.no_connection();
    empty(&previous);
    thread::scope(|s| {
        let provider = s.spawn(|| lab.receive_once(OK));
        let fresh = lab
            .frame("/v1/responses", AFTER)
            .replacen(SECRET, CURRENT_AUTH, 1);
        let reply = lab.call(&fresh);
        assert!(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{}"));
        assert!(!reply.contains(CURRENT_AUTH));
        let received = provider.join().unwrap();
        let (headers, body) = received.split_once("\r\n\r\n").unwrap();
        assert!(body == AFTER);
        let host = format!("Host: {authority}");
        assert!(headers.lines().any(|line| line == host));
        assert!(!received.contains(SECRET));
        assert_eq!(headers.matches(CURRENT_AUTH).count(), 1);
    });
    lab.no_connection();
    empty(&previous);
    assert!(old.snapshot.revoked());
    let events = lab.events.lock().unwrap();
    let history = format!("{events:?}");
    assert!(!history.contains(CURRENT_AUTH) && !history.contains(SECRET));
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [
            Verdict::Sent,
            Verdict::UpstreamUnreachable,
            Verdict::Document,
            Verdict::Sent
        ]
    );
}
