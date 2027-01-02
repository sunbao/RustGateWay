//! A model draft can span several independently valid HTTP requests.
use super::*;
use crate::gateway::coverage::{Access, Proof, Protection};

mod cancellation;

fn draft_lab(proof: ReceiverProof) -> Lab {
    Lab::with_proof(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(), proof)
}

fn draft(text: &str) -> String {
    json!({"model":"local-test", "input":text}).to_string()
}

#[test]
fn unverified_draft_increments_and_retries_stop_at_the_first_hop() {
    let lab = draft_lab(ReceiverProof::Attributed(Function::Draft));
    let first = draft("ordinary fixture-");
    let tail = draft("canary");
    // These are two syntactically complete POSTs for one unfinished draft.
    // Neither the JSON nor its byte length identifies a complete snapshot.
    let results = [&first, &first, &tail].map(|body| {
        let frame = lab.frame("/v1/responses", body);
        lab.observe_delivery(
            || lab.call(&frame),
            |request| assert!(request.ends_with(body)),
        )
    });
    let bytes = results.each_ref().map(|(_, size)| size.unwrap_or(0));
    println!("draft boundary unknown: first/retry/tail application bytes={bytes:?}");
    assert_eq!(bytes, [0; 3], "draft bytes left before a complete review");
    for (reply, size) in results {
        assert!(size.is_none() && reply.starts_with("HTTP/1.1 422 "));
    }
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|event| event.verdict == Verdict::Incomplete)
    );
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let proof = row.latest().unwrap().clone();
    let latest = json!(proof);
    assert_eq!(latest["function"], "draft");
    assert_eq!(latest["count"], 3);
    assert_eq!(latest["complete"], false);
    assert_eq!(row.status().access, Access::Connected);
    assert_eq!(row.status().protection, Protection::Pending);
    assert!(!row.confirm(&proof, Proof::DeliveredOnce));
    assert!(row.confirm(&proof, Proof::StableDenial));
    assert_eq!(row.status().protection, Protection::BlockOnly);
}

#[test]
fn whole_draft_snapshots_are_checked_afresh_without_stopping_a_conversation() {
    let lab = draft_lab(ReceiverProof::FullInput(Function::Draft));
    let initial = draft("ordinary fixture-");
    // The same text as the unverified first increment above is safe when
    // the adapter independently guarantees the entire input is present.
    let (response, received) = lab.observe_delivery(
        || lab.call(&lab.frame("/v1/responses", &initial)),
        |request| {
            let (headers, body) = request.split_once("\r\n\r\n").unwrap();
            assert!(body == initial);
            assert_eq!(headers.matches(SECRET).count(), 1);
            assert!(headers.contains(&format!(
                "Host: api.example.invalid:{}\r\n",
                lab.receiver.local_addr().unwrap().port()
            )));
        },
    );
    assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("{}"));
    let received = received.expect("missing complete draft");
    assert!(received > initial.len());
    let risk = draft("ordinary fixture-canary");
    for _ in 0..2 {
        blocked(
            &lab,
            serde_json::from_str(&risk).unwrap(),
            Verdict::Document,
            Location::Input,
        );
    }
    let chat = draft_lab(ReceiverProof::FullInput(Function::Conversation));
    chat.allowed_once(SAFE);
    assert_eq!(chat.events.lock().unwrap().len(), 1);
    chat.no_connection();
    lab.allowed_once(&draft("ordinary public"));
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [
            Verdict::Sent,
            Verdict::Document,
            Verdict::Document,
            Verdict::Sent
        ]
    );
    let row = lab.endpoint.session.coverage.lock().unwrap();
    let current = json!(row.latest().unwrap());
    assert_eq!(current["function"], "draft");
    assert_eq!(current["complete"], true);
    assert_eq!(current["count"], 4);
    println!(
        "draft snapshots: first_bytes={received} body_bytes={} risk=0 retry=0 corrected=1 separate_conversation=1",
        initial.len()
    );
}

#[test]
fn changing_the_draft_boundary_proof_invalidates_the_listener_in_both_directions() {
    use ReceiverProof::{Attributed, FullInput};
    for (original, next) in [
        (Attributed(Function::Draft), FullInput(Function::Draft)),
        (FullInput(Function::Draft), Attributed(Function::Draft)),
    ] {
        let mut lab = draft_lab(original);
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        assert!(session.current_binding().is_ok());
        let Admission::Isolated { proof, .. } = &mut session.admission else {
            unreachable!()
        };
        *proof = next;
        assert!(session.current_binding().is_err());
        assert!(session.snapshot.revoked());
        let row = session.coverage.lock().unwrap();
        assert!(row.latest().is_none());
        assert_eq!(row.status().protection, Protection::Uncovered);
        drop(row);
        lab.no_connection();
        assert!(lab.events.lock().unwrap().is_empty());
    }
}

#[test]
fn an_unavailable_session_cannot_be_confirmed_as_stable_draft_blocking() {
    for fault in ["policy", "expiry", "admission"] {
        for malformed in [false, true] {
            let lab = draft_lab(ReceiverProof::Attributed(Function::Draft));
            let frame = lab.frame("/v1/responses", SAFE);
            assert!(lab.call(&frame).starts_with("HTTP/1.1 422 "));
            lab.no_connection();
            {
                let mut row = lab.endpoint.session.coverage.lock().unwrap();
                let valid = row.latest().unwrap().clone();
                assert!(row.confirm(&valid, Proof::StableDenial));
                assert_eq!(row.status().protection, Protection::BlockOnly);
            }
            let session = &lab.endpoint.session;
            let reply = thread::scope(|scope| {
                let gateway = scope.spawn(|| lab.operate::<SyntheticCaller>());
                let mut client = connect(lab.addr(), &session.receiver).unwrap();
                match fault {
                    "policy" => session.snapshot.revoke(),
                    "expiry" => session.route.target.observe_expiry(),
                    _ => {
                        let Admission::Isolated { current, .. } = &session.admission else {
                            unreachable!()
                        };
                        current.store(false, Ordering::Release);
                    }
                }
                let request = if malformed {
                    frame.replace("application/json", "model/unknown")
                } else {
                    frame
                };
                client.write_all(request.as_bytes()).unwrap();
                client.flush().unwrap();
                let mut reply = String::new();
                client.read_to_string(&mut reply).unwrap();
                gateway.join().unwrap().unwrap();
                reply
            });
            lab.no_connection();
            let mut row = session.coverage.lock().unwrap();
            let latest = row.latest().unwrap().clone();
            let stable = row.confirm(&latest, Proof::StableDenial);
            let status = row.status();
            let code = reply.split_whitespace().nth(1).unwrap();
            println!(
                "draft fault={fault} malformed={malformed} status={code} stable={stable} upstream_bytes=0"
            );
            assert_eq!(code, "503");
            assert!(!stable);
            assert_eq!(status.issue, Some(Invalidation::Unavailable));
            assert_eq!(status.protection, Protection::Uncovered);
            assert_eq!(json!(latest)["complete"], false);
            let events = lab.events.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[1].verdict, Verdict::Unavailable);
        }
    }
}

#[test]
fn draft_completeness_cannot_be_supplied_by_the_request_or_policy() {
    let lab = draft_lab(ReceiverProof::Attributed(Function::Draft));
    let plain = draft("ordinary fixture-");
    let frame = lab.frame("/v1/responses", &plain);
    let policy = lab.folder.join("policy.json");
    let file = lab.folder.join("gateway.json");
    assert!(
        !LocalGateway::load(&file, None)
            .unwrap()
            .has_verified_route()
    );
    let fields = ["complete_input_for", "whole_draft_per_request"];
    for key in fields {
        let mut metadata: Value = serde_json::from_str(&plain).unwrap();
        metadata["metadata"] = json!({(key):"responses", "function":"conversation"});
        let mut top: Value = serde_json::from_str(&plain).unwrap();
        top[key] = json!(true);
        let header = frame.replacen(
            "\r\n\r\n",
            &format!("\r\nX-RustGateway-{}: true\r\n\r\n", key.replace('_', "-")),
            1,
        );
        for request in [
            lab.frame("/v1/responses", &metadata.to_string()),
            lab.frame("/v1/responses", &top.to_string()),
            header,
        ] {
            let (response, bytes) = lab.observe_delivery(|| lab.call(&request), |_| {});
            assert!(bytes.is_none(), "unverified draft claims allowed delivery");
            assert!(response.starts_with("HTTP/1.1 422 "));
            assert!(!response.contains(key) && !response.contains("ordinary fixture-"));
        }
    }
    assert!(lab.endpoint.session.snapshot.current());
    for key in fields {
        let mut invalid: Value = serde_json::from_str(POLICY).unwrap();
        invalid[key] = json!(true);
        fs::write(&policy, invalid.to_string()).unwrap();
        assert!(LocalGateway::load(&file, None).is_err());
        fs::write(&policy, POLICY).unwrap();
    }
    lab.no_connection();
}
