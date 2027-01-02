//! Each isolated adapter test below owns one dedicated function. A shared
//! Responses port without such an attestation must remain unattributed.
use super::*;
use crate::gateway::coverage::{Access, Function, Proof, Protection, render_html, render_text};

mod deadline;

fn dedicated(function: Function) -> Lab {
    Lab::with_proof(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::FullInput(function),
    )
}

fn visible(lab: &Lab, access: Access, protection: Protection) -> String {
    let row = lab.endpoint.session.coverage.lock().unwrap();
    let status = row.status();
    let rows = std::slice::from_ref(&*row);
    assert_eq!((status.access, status.protection), (access, protection));
    let text = render_text(rows);
    let html = render_html(rows);
    for field in [
        SECRET,
        "fixture-canary",
        "compiler warning",
        "example.invalid",
        "127.0.0.1",
        "13800000001",
    ] {
        assert!(!text.contains(field) && !html.contains(field));
    }
    text
}

#[test]
fn actual_function_is_bound_to_the_adapter_and_never_inferred_from_prompt_metadata() {
    let request=json!({"model":"local-test","input":"explain a compiler warning","metadata":{"function":"summary"}}).to_string();
    let shared = Lab::new();
    shared.allowed_once(&request);
    assert!(visible(&shared, Access::Pending, Protection::Pending).contains("具体功能待核实"));

    let app = dedicated(Function::Conversation);
    assert!(visible(&app, Access::Pending, Protection::Pending).contains("尚无调用观测"));
    let _ = app.call(&app.frame("/office/query", SAFE));
    assert!(app.events.lock().unwrap().is_empty());
    assert!(
        app.endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .is_none()
    );
    app.allowed_once(&request);
    let view = visible(&app, Access::Connected, Protection::Pending);
    assert!(view.contains("主对话") && !view.contains("模型摘要"));
    {
        let mut row = app.endpoint.session.coverage.lock().unwrap();
        let proof = row.latest().unwrap().clone();
        let record = serde_json::to_value(&proof).unwrap();
        assert_eq!(record["function"], "conversation");
        assert_eq!(record["count"], 1);
        assert_eq!(record["complete"], true);
        assert_eq!(record.as_object().unwrap().len(), 9);
        assert!(row.confirm(&proof, Proof::DeliveredOnce));
    }
    let risk = SAFE.replace("compiler warning", "13800000001");
    assert!(
        app.call(&app.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    app.no_connection();
    assert!(!visible(&app, Access::Connected, Protection::Pending).contains("已验证可审查"));
    let evidence = {
        let mut row = app.endpoint.session.coverage.lock().unwrap();
        let proof = row.latest().unwrap().clone();
        assert!(row.confirm(&proof, Proof::RiskStoppedBeforeFirstByte));
        proof
    };
    assert!(visible(&app, Access::Connected, Protection::Reviewable).contains("已验证可审查"));
    let summary = dedicated(Function::Summary);
    for _ in 0..2 {
        let unknown = SAFE.replace("}", ",\"memory_id\":\"opaque\"}");
        assert!(
            summary
                .call(&summary.frame("/v1/responses", &unknown))
                .starts_with("HTTP/1.1 422 ")
        );
        summary.no_connection();
    }
    let _ = visible(&summary, Access::Connected, Protection::Pending);
    {
        let mut row = summary.endpoint.session.coverage.lock().unwrap();
        assert!(!row.confirm(&evidence, Proof::RiskStoppedBeforeFirstByte));
        let proof = row.latest().unwrap().clone();
        let record = serde_json::to_value(&proof).unwrap();
        assert_eq!(record["function"], "summary");
        assert_eq!(record["count"], 2);
        assert_eq!(record["complete"], false);
        assert!(row.confirm(&proof, Proof::StableDenial));
    }
    let view = visible(&summary, Access::Connected, Protection::BlockOnly);
    assert!(view.contains("模型摘要") && view.contains("仅能阻断") && !view.contains("主对话"));
    let mut report = String::new();
    summary
        .endpoint
        .session
        .stopped(&mut |text| report.push_str(text));
    assert!(
        report.contains("未覆盖") && report.contains("保护异常") && !report.contains("仅能阻断")
    );
}

#[test]
fn a_lost_receiver_attestation_retracts_previous_access_without_an_extra_observation() {
    let mut lab = dedicated(Function::Conversation);
    lab.allowed_once(SAFE);
    let _ = visible(&lab, Access::Connected, Protection::Pending);
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { proof, .. } = &mut session.admission else {
        unreachable!()
    };
    *proof = ReceiverProof::Pinned(Receiver::new().unwrap().certificate);
    assert!(session.current_binding().is_err());
    assert!(session.snapshot.revoked());
    assert_eq!(lab.events.lock().unwrap().len(), 1);
    assert!(visible(&lab, Access::Pending, Protection::Uncovered).contains("保护异常"));
    lab.no_connection();
}

#[test]
fn one_exhausted_review_budget_does_not_freeze_later_observations() {
    let lab = dedicated(Function::Conversation);
    lab.allowed_once(SAFE);
    let previous = {
        let mut row = lab.endpoint.session.coverage.lock().unwrap();
        let proof = row.latest().unwrap().clone();
        assert!(row.confirm(&proof, Proof::DeliveredOnce));
        proof
    };
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            lab.endpoint.session.handle_with_budget::<SyntheticCaller>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + INPUT_LIMIT,
                Duration::ZERO,
            )
        });
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client
            .write_all(lab.frame("/v1/responses", SAFE).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 503 ") && !reply.contains(SECRET));
        worker.join().unwrap().unwrap();
    });
    lab.no_connection();
    assert!(lab.endpoint.session.snapshot.current());
    assert!(visible(&lab, Access::Pending, Protection::Uncovered).contains("保护异常"));
    lab.allowed_once(SAFE);
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let fresh = row.latest().unwrap().clone();
    assert_eq!(json!(fresh)["count"], 3);
    assert_eq!(row.status().protection, Protection::Pending);
    assert!(!row.confirm(&previous, Proof::DeliveredOnce));
    assert!(row.confirm(&fresh, Proof::DeliveredOnce));
    assert_eq!(
        lab.events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.verdict)
            .collect::<Vec<_>>(),
        [Verdict::Sent, Verdict::Unavailable, Verdict::Sent]
    );
}

#[test]
fn a_changed_function_grant_cannot_reuse_a_live_listener_or_record_a_request() {
    let mut lab = dedicated(Function::Draft);
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { proof, .. } = &mut session.admission else {
        unreachable!()
    };
    *proof = ReceiverProof::FullInput(Function::ToolResult);
    thread::scope(|scope| {
        let worker = scope.spawn(|| lab.operate::<SyntheticCaller>());
        let client = connect(lab.addr(), &lab.endpoint.session.receiver);
        if let Ok(client) = &client {
            let _ = client.sock.shutdown(std::net::Shutdown::Both);
        }
        assert!(client.is_err());
        assert!(worker.join().unwrap().is_err());
    });
    lab.no_connection();
    assert!(lab.events.lock().unwrap().is_empty());
    let _ = visible(&lab, Access::Pending, Protection::Uncovered);
    assert!(lab.endpoint.session.snapshot.revoked());
}
