//! WorkBuddy trial ingress only. Both peers use synthetic bytes on IPv4 loopback.
#![cfg(feature = "workbuddy-agent")]

use rustgateway::workbuddy::{Attempt, LocalReview, Witness};
use rustgateway::{Location, Policy, Verdict};
use std::cell::Cell;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const PATH: &str = "/desktop-ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP/v1/chat/completions";
const KEY: &str = "rgw-test-ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP";
const MARKER: &str = "RGW-DESK-ABCDEFGHIJKL";
const TURN: &str = "aabbccddeeff7abc8defabcdefabcdef";
const OTHER_TURN: &str = "aabbccddeeff7abc8defabcdefabcdea";
const GOOD: &str =
    r#"{"model":"auto","messages":[{"role":"user","content":"RGW-DESK-ABCDEFGHIJKL test"}]}"#;
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";

fn both() -> String {
    format!("X-API-Key: {KEY}\r\nAuthorization: Bearer {KEY}\r\n")
}

fn packet(port: u16, headers: &str, body: &str) -> String {
    format!(
        "POST {PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

struct Observed {
    attempt: Attempt,
    connections: usize,
    bytes: Vec<u8>,
    port: u16,
    reply: Vec<u8>,
}

impl Observed {
    fn denied(&self, verdict: Verdict, location: Location) {
        assert_eq!(self.bytes.len(), 0, "upstream application bytes");
        assert_eq!(self.attempt.event.verdict, verdict);
        assert_eq!(self.attempt.event.location, location);
        assert!(!self.reply.windows(KEY.len()).any(|w| w == KEY.as_bytes()));
    }

    fn delivered_once(&self, body: &str) {
        assert_eq!(self.attempt.event.verdict, Verdict::Sent);
        assert_eq!(self.connections, 1);
        let expected = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.port,
            body.len()
        );
        assert_eq!(self.bytes.len(), expected.len());
        assert!(
            self.bytes == expected.as_bytes(),
            "unexpected upstream data"
        );
        assert!(self.reply.starts_with(b"HTTP/1.1 200 "));
        assert!(self.reply.ends_with(b"\r\n\r\n{\"ok\":true}"));
    }
}

fn exchange(send: impl FnOnce(&mut TcpStream, u16), live: impl Fn() -> bool + Send) -> Observed {
    exchange_bound(Witness::default(), send, live)
}

fn exchange_bound(
    witness: Witness<'_>,
    send: impl FnOnce(&mut TcpStream, u16),
    live: impl Fn() -> bool + Send,
) -> Observed {
    let entry = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = entry.local_addr().unwrap();
    let mut client = TcpStream::connect(address).unwrap();
    let wire = entry.accept().unwrap().0;
    let sink = TcpListener::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let port = sink.local_addr().unwrap().port();
    let mut connections = 0;
    let mut bytes = Vec::new();
    let attempt = thread::scope(|scope| {
        let job = scope.spawn(move || {
            LocalReview {
                path: PATH,
                marker: MARKER,
                synthetic_key: KEY,
                receiver: port,
                policy: &Policy::empty(),
            }
            .handle(wire, witness, live)
        });
        send(&mut client, address.port());
        // Check the accept queue *after* completion, too. Count even a lone
        // request line, an empty connection, or a second write on the same TCP
        // socket. No gateway counters or declared message sizes are consulted.
        loop {
            let done = job.is_finished();
            let mut peer = match sink.accept() {
                Ok((peer, _)) => peer,
                Err(e) if e.kind() == ErrorKind::WouldBlock && done => break,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(_) => panic!("receiver accept failed"),
            };
            connections += 1;
            peer.set_nonblocking(false).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut block = [0; 4096];
            let n = peer.read(&mut block).unwrap();
            if n != 0 {
                bytes.extend_from_slice(&block[..n]);
                peer.write_all(REPLY).unwrap();
                peer.read_to_end(&mut bytes).unwrap();
            }
        }
        job.join().unwrap()
    });
    let mut reply = Vec::new();
    if let Err(e) = client.read_to_end(&mut reply) {
        // A denial before reading the body can reset the sending peer.
        assert_eq!(e.kind(), ErrorKind::ConnectionReset);
    }
    Observed {
        attempt,
        connections,
        bytes,
        port,
        reply,
    }
}

fn post(headers: &str, body: &str) -> Observed {
    exchange(
        |client, port| {
            client
                .write_all(packet(port, headers, body).as_bytes())
                .unwrap();
        },
        || true,
    )
}

fn turn_body(turn: &str) -> String {
    GOOD.replace(
        r#""role":"user""#,
        &format!(r#""role":"user","conversationRequestId":"{turn}""#),
    )
}

fn turn_header(turn: &str) -> String {
    format!("X-Conversation-Request-ID: {turn}\r\n")
}

fn post_bound(expected: &str, turn_headers: &str, body: &str) -> Observed {
    exchange_bound(
        Witness {
            turn: Some(expected),
            result: None,
        },
        |client, port| {
            let headers = both() + turn_headers;
            client
                .write_all(packet(port, &headers, body).as_bytes())
                .unwrap();
        },
        || true,
    )
}

#[test]
fn acp_requires_the_issued_turn_in_the_header_and_last_user_message() {
    let body = turn_body(TURN);
    let header = turn_header(TURN);
    let matched = post_bound(TURN, &header, &body);
    matched.delivered_once(&body);
    assert!(matched.attempt.stats.turn_matched);

    let stale = body.replace(
        "]}",
        r#",{"role":"user","content":"RGW-DESK-ABCDEFGHIJKL test"}]}"#,
    );
    for wrong in [GOOD.to_owned(), turn_body(OTHER_TURN), stale] {
        let observed = post_bound(TURN, &header, &wrong);
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, wrong.len());
        assert!(!observed.attempt.stats.turn_matched);
    }
}

#[test]
fn missing_forged_or_duplicate_acp_header_is_rejected_before_body_review() {
    let body = turn_body(TURN);
    for headers in [
        String::new(),
        turn_header(OTHER_TURN),
        turn_header(TURN) + &turn_header(TURN).to_ascii_lowercase(),
        turn_header(OTHER_TURN) + &turn_header(TURN),
    ] {
        let observed = post_bound(TURN, &headers, &body);
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
    let forged = post_bound(TURN, &turn_header(OTHER_TURN), &turn_body(OTHER_TURN));
    forged.denied(Verdict::Incomplete, Location::Request);
    assert_eq!(forged.connections, 0);
    assert_eq!(forged.attempt.body_bytes, 0);
}

#[test]
fn acp_rejects_invalid_uuid_version_or_variant_even_if_all_ids_agree() {
    for turn in [
        TURN.replace("7abc", "4abc"),
        TURN.replace("8def", "cdef"),
        TURN.to_ascii_uppercase(),
        TURN[..31].to_owned(),
    ] {
        let observed = post_bound(&turn, &turn_header(&turn), &turn_body(&turn));
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
}

#[test]
fn a_valid_acp_turn_cannot_override_a_wrong_host_or_http_version() {
    for (from, to) in [("127.0.0.1:", "127.0.0.2:"), ("HTTP/1.1", "HTTP/1.0")] {
        let observed = exchange_bound(
            Witness {
                turn: Some(TURN),
                result: None,
            },
            |client, port| {
                let request = packet(port, &(both() + &turn_header(TURN)), &turn_body(TURN));
                client
                    .write_all(request.replacen(from, to, 1).as_bytes())
                    .unwrap();
            },
            || true,
        );
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
}

#[test]
fn matching_single_or_dual_headers_deliver_once_without_any_ingress_credentials() {
    for headers in [
        format!("Authorization: Bearer {KEY}\r\n"),
        format!("X-API-Key: {KEY}\r\n"),
        both(),
    ] {
        post(&headers, GOOD).delivered_once(GOOD);
    }
}

#[test]
fn a_matching_api_key_does_not_override_a_conflicting_authorization() {
    for auth in ["Bearer other-trial", "Basic invalid", ""] {
        let headers = format!("X-API-Key: {KEY}\r\nAuthorization: {auth}\r\n");
        let observed = post(&headers, GOOD);
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
}

#[test]
fn a_matching_authorization_does_not_override_a_conflicting_api_key() {
    for key in ["other-trial", ""] {
        let headers = format!("Authorization: Bearer {KEY}\r\nX-API-Key: {key}\r\n");
        let observed = post(&headers, GOOD);
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
}

#[test]
fn missing_stale_duplicate_and_ambiguous_headers_never_release_a_body() {
    for headers in [
        String::new(),
        "X-API-Key: other-trial\r\n".to_owned(),
        format!("{}x-aPi-kEy: {KEY}\r\n", both()),
        format!("{}aUthorization: Bearer {KEY}\r\n", both()),
        format!("{}content-length: {}\r\n", both(), GOOD.len()),
        format!("{}Transfer-Encoding: chunked\r\n", both()),
        format!("{}Proxy-Authorization: Bearer {KEY}\r\n", both()),
        format!("{}Cookie: synthetic\r\n", both()),
    ] {
        let observed = post(&headers, GOOD);
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, 0);
    }
}

#[test]
fn incomplete_header_body_json_or_wrong_trial_path_cannot_reach_receiver() {
    for case in 0..4 {
        let observed = exchange(
            |client, port| {
                let full = packet(port, &both(), GOOD);
                let request = match case {
                    0 => full[..full.find("\r\n\r\n").unwrap()].to_owned(),
                    1 => full[..full.len() - 1].to_owned(),
                    2 => packet(port, &both(), &GOOD[..GOOD.len() - 1]),
                    _ => full.replacen("desktop-A", "desktop-B", 1),
                };
                client.write_all(request.as_bytes()).unwrap();
                if case < 2 {
                    client.shutdown(Shutdown::Write).unwrap();
                }
            },
            || true,
        );
        observed.denied(Verdict::Incomplete, Location::Request);
        assert_eq!(observed.connections, 0);
    }
}

#[test]
fn an_untrusted_source_is_rejected_before_waiting_for_the_first_byte() {
    let observed = exchange(|_, _| {}, || false);
    observed.denied(Verdict::Incomplete, Location::Request);
    assert_eq!(observed.connections, 0);
    assert_eq!(observed.attempt.body_bytes, 0);
    assert!(!observed.attempt.marker_received);
    assert!(observed.reply.starts_with(b"HTTP/1.1 422 "));
}

#[test]
fn a_source_lost_after_inspection_or_after_connect_never_writes_an_application_byte() {
    for valid_checks in [1, 2] {
        let checks = Cell::new(0);
        let observed = exchange(
            |client, port| {
                client
                    .write_all(packet(port, &both(), GOOD).as_bytes())
                    .unwrap();
            },
            move || {
                checks.set(checks.get() + 1);
                checks.get() <= valid_checks
            },
        );
        observed.denied(Verdict::Unavailable, Location::Request);
        assert_eq!(observed.connections, valid_checks - 1);
        assert!(observed.attempt.marker_received && observed.attempt.stats.marker_in_user);
        assert_eq!(observed.attempt.body_bytes, GOOD.len());
        assert!(observed.reply.starts_with(b"HTTP/1.1 503 "));
    }
}

#[test]
fn a_risk_in_the_last_tool_fragment_and_its_retry_cannot_borrow_an_earlier_release() {
    post(&both(), GOOD).delivered_once(GOOD);
    let clean = GOOD.replace(
        "]}",
        r#",{"role":"assistant","tool_calls":[{"id":"call-1","type":"function","function":{"name":"Read","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call-1","content":"fixture"}]}"#,
    );
    let dirty = clean.replace("fixture", "fixture sk-proj-SYNTHETIC00000000000000000");
    for _ in 0..2 {
        let observed = exchange(
            |client, port| {
                let request = packet(port, &both(), &dirty);
                let (first, last) = request.split_at(request.find("SYNTHETIC").unwrap());
                client.write_all(first.as_bytes()).unwrap();
                client.write_all(last.as_bytes()).unwrap();
            },
            || true,
        );
        observed.denied(Verdict::Credential, Location::Tool);
        assert_eq!(observed.connections, 0);
        assert_eq!(observed.attempt.body_bytes, dirty.len());
        assert_eq!(observed.attempt.stats.tool_results, 1);
        assert!(observed.reply.starts_with(b"HTTP/1.1 403 "));
        assert!(!observed.reply.windows(9).any(|w| w == b"SYNTHETIC"));
    }
    post(&both(), &clean).delivered_once(&clean);
}

#[test]
fn context_or_a_transport_key_in_json_cannot_escape_in_a_safe_question() {
    let context = GOOD.replace(
        ":\"RGW-DESK-ABCDEFGHIJKL test\"",
        r#":[{"type":"text","text":"13800000001"},{"type":"text","text":"RGW-DESK-ABCDEFGHIJKL test"}]"#,
    );
    let observed = post(&both(), &context);
    observed.denied(Verdict::Privacy, Location::Input);
    assert_eq!(observed.connections, 0);
    let escaped = KEY.replacen("rgw", r#"\u0072gw"#, 1);
    for value in [KEY, escaped.as_str()] {
        let observed = post(&both(), &GOOD.replace("test", value));
        observed.denied(Verdict::Credential, Location::Request);
        assert_eq!(observed.connections, 0);
    }
}
