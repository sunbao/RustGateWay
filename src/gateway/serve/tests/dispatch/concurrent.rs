//! Isolated transport measurement, separate from application acceptance.
//! The comparison origin is this test's own loopback-only TLS listener.
use super::*;
use std::sync::Barrier;

const LANES: usize = 10;

struct Turn {
    body: String,
    token: String,
}

fn turn(id: usize, blocked: bool, bytes: usize) -> Turn {
    let end = if blocked {
        "fixture-canary"
    } else {
        "ordinary notes"
    };
    let prefix = format!("task-{id:04} ");
    let text = format!(
        "{prefix}{} {end}",
        "x".repeat(bytes - prefix.len() - 1 - end.len())
    );
    assert_eq!(text.len(), bytes);
    Turn {
        body: json!({"model":"local-test","input":text}).to_string(),
        token: format!("SyntheticBoundHeader{id:04}"),
    }
}

// Every approved frame must occur exactly once with its own credential.
// Neither failure text nor timings print a credential, input or path.
fn paired(expected: &[Turn], actual: &[String]) -> bool {
    expected.len() == actual.len()
        && expected.iter().all(|turn| {
            let header = format!("Authorization: Bearer {}\r\n", turn.token);
            actual
                .iter()
                .filter(|frame| {
                    frame.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        body == turn.body
                            && head.matches("Authorization:").count() == 1
                            && frame.contains(&header)
                    })
                })
                .count()
                == 1
        })
}

#[test]
fn accounting_detects_duplicate_frames_and_crossed_credentials() {
    let expected = [turn(1, false, 256), turn(2, false, 256)];
    let pair = |token: usize, body: usize| {
        format!(
            "Authorization: Bearer {}\r\n\r\n{}",
            expected[token].token, expected[body].body
        )
    };
    assert!(paired(&expected, &[pair(0, 0), pair(1, 1)]));
    assert!(!paired(&expected, &[pair(0, 0), pair(0, 0)]));
    assert!(!paired(&expected, &[pair(1, 0), pair(0, 1)]));
}

#[derive(Clone, Copy, PartialEq)]
enum RouteKind {
    Control,
    Reviewed,
    Refused,
}

#[derive(Default)]
struct Timings {
    first: Vec<u128>,
    complete: Vec<u128>,
}

impl Timings {
    fn extend(&mut self, other: Self) {
        self.first.extend(other.first);
        self.complete.extend(other.complete);
    }
}

fn wave(lab: &Lab, route: RouteKind, batch: usize, bytes: usize) -> Timings {
    let turns: Vec<_> = (0..LANES)
        .map(|i| turn(batch * LANES + i, route == RouteKind::Refused, bytes))
        .collect();
    let address = if route == RouteKind::Control {
        lab.receiver.local_addr().unwrap()
    } else {
        lab.addr()
    };
    let start = Barrier::new(LANES);
    let elapsed = thread::scope(|scope| {
        let receivers: Vec<_> = (0..if route == RouteKind::Refused {
            0
        } else {
            LANES
        })
            .map(|_| scope.spawn(|| lab.receive_once(OK)))
            .collect();
        let jobs: Vec<_> = turns
            .iter()
            .map(|turn| {
                let frame = lab
                    .frame("/v1/responses", &turn.body)
                    .replacen(SECRET, &turn.token, 1)
                    .replacen(&lab.addr().to_string(), &address.to_string(), 1);
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    let begin = Instant::now();
                    let identity = if route == RouteKind::Control {
                        &lab.identity
                    } else {
                        &lab.endpoint.session.receiver
                    };
                    let mut client = connect(address, identity).unwrap();
                    client.write_all(frame.as_bytes()).unwrap();
                    client.flush().unwrap();
                    // This is the first byte of the local HTTP reply, not a
                    // model token. Both routes start at the connect attempt.
                    let mut reply = vec![0u8; 1];
                    client.read_exact(&mut reply).unwrap();
                    let first = begin.elapsed().as_micros();
                    if route == RouteKind::Control {
                        reply.resize(OK.len(), 0);
                        client.read_exact(&mut reply[1..]).unwrap();
                        assert!(reply == OK);
                        client.conn.send_close_notify();
                        client.flush().unwrap();
                    } else {
                        client.read_to_end(&mut reply).unwrap();
                    }
                    let micros = begin.elapsed().as_micros();
                    let reply = std::str::from_utf8(&reply).unwrap();
                    let status = if route == RouteKind::Refused {
                        "HTTP/1.1 403 "
                    } else {
                        "HTTP/1.1 200 "
                    };
                    assert!(reply.starts_with(status));
                    assert!(route == RouteKind::Refused || reply.ends_with("\r\n\r\n{}"));
                    assert!(!reply.contains(&turn.token));
                    (first, micros)
                })
            })
            .collect();
        let (first, complete) = jobs.into_iter().map(|job| job.join().unwrap()).unzip();
        let frames: Vec<_> = receivers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        if route != RouteKind::Refused {
            assert!(paired(&turns, &frames));
        }
        Timings { first, complete }
    });
    lab.no_connection();
    elapsed
}

fn p95<T: Copy + Ord>(mut values: Vec<T>) -> T {
    values.sort_unstable();
    values[(95 * values.len()).div_ceil(100) - 1]
}

#[test]
fn paired_overhead_is_computed_before_percentiles() {
    // The long control sample and the long reviewed sample are different
    // callers. Subtracting two P95s would incorrectly report no delay.
    assert_eq!(paired_overhead(&[10, 100, 10], &[100, 10, 10]), 90);
    assert_eq!(paired_overhead(&[9, 10], &[7, 9]), -1);
}

#[test]
fn the_large_control_has_the_same_text_size_and_risk_only_at_the_tail() {
    for bytes in [64 * 1024, 1024 * 1024] {
        let normal: serde_json::Value = serde_json::from_str(&turn(1, false, bytes).body).unwrap();
        let risk: serde_json::Value = serde_json::from_str(&turn(1, true, bytes).body).unwrap();
        let clear = normal["input"].as_str().unwrap();
        let late = risk["input"].as_str().unwrap();
        assert_eq!((clear.len(), late.len()), (bytes, bytes));
        assert!(late.ends_with("fixture-canary"));
        assert!(late.replace("fixture-canary", "ordinary notes") == clear);
    }
}

fn paired_overhead(direct: &[u128], reviewed: &[u128]) -> i128 {
    assert_eq!(direct.len(), reviewed.len());
    p95(direct
        .iter()
        .zip(reviewed)
        .map(|(&a, &b)| b as i128 - a as i128)
        .collect())
}

#[test]
#[ignore = "explicit isolated Windows release measurement; no third-party model client"]
fn ten_concurrent_callers_never_mix_credentials_or_approve_a_late_risk() {
    let rounds = if cfg!(debug_assertions) { 1 } else { 10 };
    measure(64 * 1024, rounds);
}

#[test]
#[ignore = "explicit isolated Windows release measurement of large local requests"]
fn one_mib_tls_waves_still_inspect_the_last_fragment() {
    measure(1024 * 1024, 1);
}

fn measure(bytes: usize, rounds: usize) {
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { fixture, .. } = &mut session.admission else {
        unreachable!()
    };
    *fixture = Some((lab.folder.clone(), key));
    lab.endpoint.listener.set_nonblocking(true).unwrap();
    let (notify, events) = mpsc::channel();
    let (publish, updates) = mpsc::channel();
    let endpoint = &lab.endpoint;
    let session = &lab.endpoint.session;
    thread::scope(|s| {
        let _revoke_on_exit = ServiceLifetime(session.snapshot.clone());
        let worker = s.spawn(move || {
            LocalGateway::dispatch(
                session.snapshot.clone(),
                std::slice::from_ref(endpoint),
                move |event| {
                    let _ = notify.send(event);
                },
                &mut |text| {
                    let _ = publish.send(text.to_owned());
                },
            )
        });
        report(&updates, "已写入");
        assert_eq!(files.address(), lab.addr());
        let mut direct = Timings::default();
        let mut reviewed = Timings::default();
        let mut inspect = vec![];
        let mut processing = vec![];
        for batch in 0..=rounds {
            let (a, b) = if batch % 2 == 0 {
                (
                    wave(&lab, RouteKind::Control, batch, bytes),
                    wave(&lab, RouteKind::Reviewed, batch, bytes),
                )
            } else {
                let second = wave(&lab, RouteKind::Reviewed, batch, bytes);
                (wave(&lab, RouteKind::Control, batch, bytes), second)
            };
            for _ in 0..LANES {
                let event = events.recv_timeout(LIMIT).unwrap();
                assert_eq!(event.verdict, Verdict::Sent);
                if batch != 0 {
                    inspect.push(event.inspection_us);
                    processing.push(event.elapsed_us);
                }
            }
            if batch != 0 {
                direct.extend(a);
                reviewed.extend(b);
            }
        }
        wave(&lab, RouteKind::Refused, rounds + 1, bytes);
        for _ in 0..LANES {
            assert_eq!(
                events.recv_timeout(LIMIT).unwrap().verdict,
                Verdict::Document
            );
        }
        assert!(events.try_recv().is_err());
        session.snapshot.revoke();
        assert!(worker.join().unwrap().is_err());
        lab.no_connection();
        let measured = reviewed.complete.len();
        let first_extra = paired_overhead(&direct.first, &reviewed.first);
        println!(
            "first_byte_us direct={:?} reviewed={:?}",
            direct.first, reviewed.first
        );
        let (direct, reviewed) = (direct.complete, reviewed.complete);
        let overhead = paired_overhead(&direct, &reviewed);
        println!(
            "timings_us direct={direct:?} reviewed={reviewed:?} inspect={inspect:?} worker={processing:?}"
        );
        let (a, b) = (p95(direct), p95(reviewed));
        println!(
            "Windows loopback fixture; lanes={LANES} text_bytes={bytes} measured_per_route={measured} direct_tls_p95_us={a} gateway_tls_p95_us={b} paired_extra_p95_us={overhead} first_byte_extra_p95_us={first_extra} inspection_p95_us={} worker_p95_us={} late_risk_denied={LANES} late_risk_connections=0",
            p95(inspect),
            p95(processing)
        );
    });
}
