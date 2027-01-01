//! NFR-003 synthetic controls at the TLS gateway. These are regression
//! cases, not a population estimate, an OCR study or an application test.
use super::super::{LIMIT, Lab, SECRET};
use crate::{Event, Location, Policy, Verdict};
use std::{io, sync::Arc, thread, time::Duration};

#[path = "../../../../../tests/support/synthetic_corpus.rs"]
mod synthetic_corpus;
use synthetic_corpus::{FAMILIES, enroll, payload, sample};

const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

#[derive(Debug, Default, PartialEq)]
struct Counts {
    safe: usize,
    detected: usize,
    missed: usize,
    false_blocks: usize,
    wrong_category: usize,
    wrong_location: usize,
    incomplete: usize,
}

#[test]
fn tls_corpus_smoke_covers_prompt_history_and_tool_result() {
    run_controls(3);
}

#[test]
#[ignore = "release regression: 1,000 isolated TLS requests and independent receiver checks"]
fn tls_corpus_five_families_one_hundred_pairs_each() {
    run_controls(100);
}

fn run_controls(pairs: usize) {
    let mut lab = Lab::new();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    enroll(&mut Arc::get_mut(&mut session.snapshot).unwrap().policy);
    let mut results = Vec::new();
    for family in FAMILIES {
        let mut counts = Counts::default();
        for i in 0..pairs {
            let (risk, clear) = sample(family, i);
            for (text, expected) in [(risk, family), (clear, Verdict::Sent)] {
                let body = payload(i, text).to_string();
                let event = measure(&lab, &body);
                match (expected, event.verdict) {
                    (Verdict::Sent, Verdict::Sent) => counts.safe += 1,
                    (Verdict::Sent, _) => counts.false_blocks += 1,
                    (_, Verdict::Sent) => counts.missed += 1,
                    (wanted, actual) if wanted == actual => {
                        counts.detected += 1;
                        let area = [Location::Input, Location::History, Location::Tool][i % 3];
                        counts.wrong_location += usize::from(event.location != area);
                    }
                    _ => counts.wrong_category += 1,
                }
                counts.incomplete += usize::from(event.verdict == Verdict::Incomplete);
            }
        }
        println!(
            "tls {} pairs={} safe={} detected={} missed={} false_blocks={} wrong_category={} wrong_location={} incomplete={}",
            family.label(),
            pairs,
            counts.safe,
            counts.detected,
            counts.missed,
            counts.false_blocks,
            counts.wrong_category,
            counts.wrong_location,
            counts.incomplete
        );
        results.push((family, counts));
    }
    // Report all categories before failing a statistical mismatch.
    for (family, counts) in results {
        assert_eq!(
            counts,
            Counts {
                safe: pairs,
                detected: pairs,
                ..Counts::default()
            },
            "{family:?}"
        );
    }
}

fn measure(lab: &Lab, body: &str) -> Event {
    let before = lab.events.lock().unwrap().len();
    let key = format!("{SECRET}-{before:04}");
    let frame = lab.frame("/v1/responses", body).replacen(SECRET, &key, 1);
    lab.receiver.set_nonblocking(true).unwrap();
    // Accept for every case, including expected denials. A false block should
    // be counted, not turn into the provider's "no connection" timeout.
    let (response, connections) = thread::scope(|scope| {
        let client = scope.spawn(|| lab.call(&frame));
        let mut connections = 0;
        loop {
            // The gateway closes each connection before lab.call finishes.
            // Drain the listener once more after observing completion.
            let finished = client.is_finished();
            match lab.receiver.accept() {
                Ok((socket, _)) => {
                    connections += 1;
                    let (request, actual) = lab.receive_socket(socket, OK, LIMIT).unwrap();
                    assert_eq!(actual, request.len(), "trailing application data");
                    let (headers, received) = request.split_once("\r\n\r\n").unwrap();
                    assert!(received == body, "body did not match its approval");
                    assert!(headers.starts_with("POST /v1/responses HTTP/1.1\r\n"));
                    assert!(headers.contains(&format!(
                        "Host: api.example.invalid:{}\r\n",
                        lab.receiver.local_addr().unwrap().port()
                    )));
                    let mut auth = headers
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .filter(|(name, _)| {
                            name.eq_ignore_ascii_case("Authorization")
                                || name.eq_ignore_ascii_case("X-API-Key")
                        });
                    let (name, value) = auth.next().expect("missing authorization");
                    assert!(
                        name.eq_ignore_ascii_case("Authorization")
                            && value.trim().strip_prefix("Bearer ") == Some(key.as_str())
                            && auth.next().is_none()
                    );
                    assert_eq!(request.matches(SECRET).count(), 1);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && finished => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(_) => panic!("isolated TLS receiver failed"),
            }
        }
        (client.join().unwrap(), connections)
    });
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), before + 1);
    let verdict = events[before].verdict;
    assert_eq!(
        connections,
        usize::from(verdict == Verdict::Sent),
        "delivery count disagrees with decision"
    );
    assert!(response.starts_with(&format!("HTTP/1.1 {} ", verdict.status())));
    if verdict == Verdict::Sent {
        assert!(response.ends_with("{}"));
    }
    events[before]
}
