mod support;
use rustgateway::{Gateway, Verdict};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use support::*;

const API: &str = "/v1/responses";
#[test]
fn approved_request_arrives_exactly_once_and_returns_the_real_response() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    let (reply, evt) = post(g, API, SAFE);
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with(REPLY));
    assert_eq!(evt.verdict, Verdict::Sent);
    assert_eq!(rx.counts().0, 1);
    assert!(rx.counts().1 > SAFE.len());
    assert!(rx.raw().ends_with(SAFE.as_bytes()));
    assert!(!format!("{evt:?}").contains("compiler"));
}

#[test]
fn sensitive_last_fragment_never_releases_headers_or_body() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    let (mut conn, job, port) = begin(g);
    let (prefix, last) = PRIVATE.split_at(PRIVATE.len() - 5);
    let _ = conn.write_all((header(port, API, PRIVATE.len()) + prefix).as_bytes());
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(rx.counts(), (0, 0));
    let _ = conn.write_all(last.as_bytes());
    let (reply, evt) = finish(conn, job);
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert_eq!(evt.verdict, Verdict::Privacy);
    assert_eq!(rx.counts(), (0, 0));
    assert!(!format!("{evt:?}{reply}").contains("138000"));
}

#[test]
fn first_turn_allowed_second_tool_call_and_its_retry_blocked() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    let one =
        r#"{"model":"local-test","messages":[{"role":"user","content":"explain this error"}]}"#;
    let two = r#"{"model":"local-test","messages":[{"role":"user","content":"explain this error"},{"role":"tool","tool_call_id":"call_2","content":"result sk-proj-SYNTHETIC0000000000000000"}]}"#;
    let route = "/v1/chat/completions";
    assert_eq!(post(g.clone(), route, one).1.verdict, Verdict::Sent);
    let before = rx.counts();
    for _ in 0..2 {
        let (reply, evt) = post(g.clone(), route, two);
        assert!(reply.starts_with("HTTP/1.1 403 "));
        assert_eq!(evt.verdict, Verdict::Credential);
        assert!(!format!("{reply}{evt:?}").contains("SYNTHETIC"));
    }
    assert_eq!(rx.counts(), before);
}

#[test]
fn history_instructions_tool_results_and_metadata_are_all_reviewed() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    for s in [
        r#"{"model":"m","input":[{"role":"assistant","content":"tester@example.invalid"},{"role":"user","content":"ok"}]}"#,
        r#"{"model":"m","instructions":"１３８-００００-０００１","input":"nothing"}"#,
        r#"{"model":"m","input":[{"type":"function_call_output","call_id":"a","output":"{\"email\":\"demo@example.invalid\"}"}]}"#,
        r#"{"model":"m","input":"ok","metadata":{"memo":"138\u200b00000001"}}"#,
        r#"{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"13800"},{"type":"input_text","text":"000001"}]}]}"#,
    ] {
        assert_eq!(post(g.clone(), API, s).1.verdict, Verdict::Privacy);
    }
    assert_eq!(rx.counts(), (0, 0));
}

#[test]
fn unidentified_and_ambiguous_messages_fail_closed() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    for (path, body) in [
        ("/other", SAFE),
        ("/v1/responses?extra=secret", SAFE),
        (API, ""),
        (API, "null"),
        (API, r#"{"model":"m","input":"abc"#),
        (API, r#"{"model":"m","input":"x","input":"y"}"#),
        (API, r#"{"model":"m","input":"x","unknown_payload":"abc"}"#),
        (
            API,
            r#"{"model":"m","input":[{"type":"future_type","value":{}}]}"#,
        ),
        (
            API,
            r#"{"model":"m","input":[{"type":"input_image","image_url":"https://example.invalid/secret"}]}"#,
        ),
        (
            API,
            r#"{"model":"m","input":"ok","previous_response_id":"unknown"}"#,
        ),
    ] {
        let (reply, e) = post(g.clone(), path, body);
        assert!(reply.starts_with("HTTP/1.1 4"), "bad reply");
        assert_eq!(e.verdict, Verdict::Incomplete);
    }
    assert_eq!(rx.counts(), (0, 0));
}

#[test]
fn inspector_unavailable_blocks_even_a_clean_input() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::unavailable(rx.port));
    let (reply, evt) = post(g, API, SAFE);
    assert!(reply.starts_with("HTTP/1.1 503 "));
    assert_eq!(evt.verdict, Verdict::Unavailable);
    assert_eq!(rx.counts(), (0, 0));
}

#[test]
fn malformed_framing_and_interrupted_body_never_open_upstream() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    for (case, req) in [
        format!(
            "Content-Length: {}\r\nContent-Length: {}",
            SAFE.len(),
            SAFE.len()
        ),
        format!(
            "Transfer-Encoding: chunked\r\nContent-Length: {}",
            SAFE.len()
        ),
        format!("Content-Length: {}\r\nContent-Encoding: gzip", SAFE.len()),
        format!("Content-Length: {}\r\nHost: public.invalid", SAFE.len()),
        format!(
            "Content-Length: {}\r\nOrigin: https://untrusted.invalid",
            SAFE.len()
        ),
        format!("Content-Length: {}", SAFE.len() + 100),
        "Content-Length: 99999999999".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut conn, job, port) = begin(g.clone());
        // write! to a socket can emit a header in several writes and then
        // race a server that has already refused it. Send this whole fixture
        // once and check every write. Early refusal is tested independently.
        let frame = format!(
            "POST {API} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n{req}\r\n\r\n{SAFE}"
        );
        conn.write_all(frame.as_bytes()).unwrap();
        let (reply, evt) = finish(conn, job);
        assert_eq!(evt.verdict, Verdict::Incomplete, "case {case}");
        assert_eq!(rx.counts(), (0, 0), "case {case}");
        assert!(
            reply.starts_with("HTTP/1.1 4"),
            "case {case}, received {} bytes",
            reply.len()
        );
    }
    assert_eq!(rx.counts(), (0, 0));
}

#[test]
fn conflicting_host_is_rejected_before_reading_a_later_body() {
    let rx = Probe::start();
    let (mut conn, job, port) = begin(Arc::new(Gateway::new(rx.port)));
    write!(conn, "POST {API} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n").unwrap();
    conn.write_all(
        b"Host: public.invalid\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n",
    )
    .unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (reply, evt) = finish(conn, job);
    assert_eq!(evt.verdict, Verdict::Incomplete);
    assert_eq!(rx.counts(), (0, 0));
    assert!(reply.starts_with("HTTP/1.1 422 "));
}
#[test]
fn chunked_writes_are_reviewed_as_one_message() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    for (body, verdict) in [(PRIVATE, Verdict::Privacy), (SAFE, Verdict::Sent)] {
        let (mut conn, job, port) = begin(g.clone());
        let (a, b) = body.split_at(body.len() - 5);
        let frame = format!(
            "POST {API} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:X}\r\n{a}\r\n{:X}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        );
        let _ = conn.write_all(frame.as_bytes());
        let (_, evt) = finish(conn, job);
        assert_eq!(evt.verdict, verdict);
    }
    assert_eq!(rx.counts().0, 1);
    assert!(rx.raw().ends_with(SAFE.as_bytes()));
}
