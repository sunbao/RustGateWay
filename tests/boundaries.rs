mod support;
use rustgateway::{Gateway, Policy, Verdict};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Probe, post};
#[test]
fn origin_disappearing_during_review_and_endpoint_loss_at_release_are_final() {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let sink = Probe::start();
    let calls = AtomicUsize::new(0);
    let g = Gateway::new(sink.port)
        .with_destination_check(move || calls.fetch_add(1, Ordering::SeqCst) == 0);
    let (reply, e) = post(Arc::new(g), "/v1/responses", support::SAFE);
    assert_eq!(e.verdict, Verdict::Unavailable);
    assert!(reply.starts_with("HTTP/1.1 503"));
    assert_eq!(sink.counts().1, 0);
    let sink = Probe::start();
    let (tx, rx) = std::sync::mpsc::channel();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let wake = barrier.clone();
    let paused = AtomicUsize::new(0);
    let g = Gateway::new(sink.port).with_destination_check(move || {
        if paused.fetch_add(1, Ordering::SeqCst) == 0 {
            tx.send(()).unwrap();
            wake.wait();
        }
        true
    });
    let (mut conn, t, p) = support::begin(Arc::new(g));
    conn.write_all(
        (support::header(p, "/v1/responses", support::SAFE.len()) + support::SAFE).as_bytes(),
    )
    .unwrap();
    rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    conn.shutdown(std::net::Shutdown::Both).unwrap();
    drop(conn);
    barrier.wait();
    assert_eq!(t.join().unwrap().verdict, Verdict::Cancelled);
    // The cancelled origin may still have completed a TCP connect before the
    // peer's FIN became visible to peek(); no application byte may be written.
    assert_eq!(sink.counts().1, 0);
}
#[test]
fn expiry_or_loss_of_destination_never_releases_an_approved_body() {
    use std::time::Duration;
    let sink = Probe::start();
    let expired = Gateway::new(sink.port).with_inspection_limit(Duration::ZERO);
    let lost = Gateway::new(sink.port).with_destination_check(|| false);
    for gateway in [expired, lost] {
        let (_, e) = post(Arc::new(gateway), "/v1/responses", support::SAFE);
        assert_eq!(e.verdict, Verdict::Unavailable);
        assert_eq!(sink.counts(), (0, 0));
    }
}
#[test]
fn disconnect_after_a_complete_upload_cancels_before_release() {
    use std::{
        io::Write,
        net::{Shutdown, TcpListener, TcpStream},
    };
    let sink = Probe::start();
    let g = Gateway::new(sink.port);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut sender = TcpStream::connect(addr).unwrap();
    let (peer, _) = listener.accept().unwrap();
    let wire = support::header(addr.port(), "/v1/responses", support::SAFE.len()) + support::SAFE;
    sender.write_all(wire.as_bytes()).unwrap();
    sender.shutdown(Shutdown::Both).unwrap();
    drop(sender);
    // The sender closed while its complete payload was still queued.
    let event = g.serve_one(peer);
    assert_ne!(event.verdict, Verdict::Sent);
    assert_eq!(sink.counts(), (0, 0));
    let (_, fresh) = post(Arc::new(g), "/v1/responses", support::SAFE);
    assert_eq!(fresh.verdict, Verdict::Sent);
    assert_eq!(sink.counts().0, 1);
}

fn check(policy: Policy, path: &str, body: &str, expected: Verdict) {
    let sink = Probe::start();
    let gateway = Arc::new(Gateway::with_policy(sink.port, policy));
    let (reply, event) = post(gateway, path, body);
    assert_eq!(event.verdict, expected);
    if expected == Verdict::Sent {
        assert_eq!(sink.counts().0, 1);
    } else {
        assert_eq!(sink.counts(), (0, 0));
        assert!(!reply.contains("138000") && !reply.contains("SYNTHETIC"));
    }
}
fn responses(val: Value, expected: Verdict) {
    check(
        Policy::demonstration(None).unwrap(),
        "/v1/responses",
        &val.to_string(),
        expected,
    )
}

#[test]
fn provider_numbers_are_checked_before_rounding_or_forwarding() {
    for (route, mut value, field) in [
        (
            "/v1/responses",
            json!({"model":"x","input":"ok"}),
            "max_output_tokens",
        ),
        (
            "/v1/chat/completions",
            json!({"model":"x","messages":[{"role":"user","content":"ok"}]}),
            "max_completion_tokens",
        ),
        (
            "/v1/messages",
            json!({"model":"x","max_tokens":100,"messages":[{"role":"user","content":"ok"}]}),
            "top_k",
        ),
        (
            "/v1/messages",
            json!({"model":"x","messages":[{"role":"user","content":"ok"}]}),
            "max_tokens",
        ),
        (
            "/v1/embeddings",
            json!({"model":"x","input":"ok"}),
            "dimensions",
        ),
    ] {
        value[field] = 123u64.into();
        check(Policy::empty(), route, &value.to_string(), Verdict::Sent);
        value[field] = 13800000001u64.into();
        check(Policy::empty(), route, &value.to_string(), Verdict::Privacy);
        value[field] = (-1).into();
        check(
            Policy::empty(),
            route,
            &value.to_string(),
            Verdict::Incomplete,
        );
    }
    check(
        Policy::empty(),
        "/v1/responses",
        r#"{"model":"x","input":"ok","top_p":0.125000000000000013800000001}"#,
        Verdict::Privacy,
    );
    responses(
        json!({"model":"x","input":"ok","top_p":1.1}),
        Verdict::Incomplete,
    );
    responses(
        json!({"model":"x","input":"ok","temperature":2.4}),
        Verdict::Incomplete,
    );
}

#[test]
fn embedded_tool_fields_keep_their_semantics() {
    for (output, want) in [
        (
            r#"输出 {"note":"138\u00300000001"} (done)"#,
            Verdict::Privacy,
        ),
        (r#"返回 {"api-key":"SYNTHETIC"}"#, Verdict::Credential),
        (
            r#"结果 [{"姓名":"示例甲","部门":"北区"}]"#,
            Verdict::SameRecord,
        ),
        (r#"附录 {"safe":1,"safe":2}"#, Verdict::Incomplete),
        (r#"返回 {"note":"\u0031"#, Verdict::Incomplete),
        (
            r#"返回 {"note":"普通说明"} 附录 {"ok":true}"#,
            Verdict::Sent,
        ),
        (
            r#"查看 https://example.invalid/?tel=%31%33%38%30%30%30%30%30%30%30%31"#,
            Verdict::Privacy,
        ),
        (
            r#"Safe example https://example.invalid/?q=a%20b"#,
            Verdict::Sent,
        ),
    ] {
        responses(
            json!({"model":"demo","input":[{"type":"function_call_output","call_id":"demo","output":output}]}),
            want,
        );
    }
    responses(
        json!({"model":"demo","metadata":{"api-key":"SYNTHETIC"},"input":"safe"}),
        Verdict::Credential,
    );
}

#[test]
fn fields_and_filenames_keep_column_semantics() {
    for text in [
        "请汇总客户号0007的订单",
        "客户号 0007.",
        "（０００７）",
        "0007.txt",
    ] {
        responses(json!({"model":"demo","input":text}), Verdict::SingleColumn);
    }
    for text in [
        "请汇总客户号10007的订单",
        "客户号 7.",
        "字母X0007Z",
        "客户号 00070",
    ] {
        responses(json!({"model":"demo","input":text}), Verdict::Sent);
    }
    responses(
        json!({"model":"demo","input":[{"role":"user","content":[{"type":"input_file","filename":"0007.txt","file_data":"data:text/plain;base64,b2s="}]}]}),
        Verdict::SingleColumn,
    );
}

#[test]
fn credential_headers_protect_rows_without_enrollment() {
    for text in [
        "客户号,password\n0011,SYNTHETIC",
        "姓名\tApi-Key\n示例甲\tSYNTHETIC",
        "order_id,token\n201,SYNTHETIC",
    ] {
        check(
            Policy::empty(),
            "/v1/responses",
            &json!({"model":"x","input":text}).to_string(),
            Verdict::Credential,
        );
    }
}

#[test]
fn opaque_columns_and_tool_arguments_are_not_authorized_as_plain_text() {
    for text in [
        "label,b64_json\nexample,MTM4MDAwMDAwMDE=",
        "encoding\tdata\nbase64\tMTM4MDAwMDAwMDE=",
        "客户号,encoding,data\n0011,base64,MTM4MDAwMDAwMDE=",
    ] {
        for policy in [Policy::empty(), Policy::demonstration(None).unwrap()] {
            check(
                policy,
                "/v1/responses",
                &json!({"model":"x","input":text}).to_string(),
                Verdict::Incomplete,
            );
        }
    }
    for (out, want) in [
        (
            r#"{"body":{"content_encoding":"BASE64","data":"MTM4MDAwMDAwMDE="}}"#,
            Verdict::Incomplete,
        ),
        (
            r#"{"body":{"content_encoding":"utf-8","data":"ordinary"}}"#,
            Verdict::Sent,
        ),
        ("诊断 口令：合成样本", Verdict::Credential),
        ("诊断 1 38 0000 0001", Verdict::Privacy),
        (
            "诊断 ％31％33％38％30％30％30％30％30％30％30％31",
            Verdict::Privacy,
        ),
    ] {
        responses(
            json!({"model":"demo","input":[{"type":"function_call_output","call_id":"demo","output":out}]}),
            want,
        );
    }
}
