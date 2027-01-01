mod support;
use flate2::{Compression, write::GzEncoder};
use rustgateway::{Gateway, Verdict};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};
use support::{PRIVATE, Probe, SAFE, begin, finish, header, post};

fn encode(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}
fn compressed(rx: &Probe, body: &[u8]) -> Verdict {
    let g = Arc::new(Gateway::new(rx.port));
    let (mut c, t, p) = begin(g);
    let _ = write!(
        c,
        "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let split = body.len() - 3;
    let _ = c.write_all(&body[..split]);
    std::thread::sleep(Duration::from_millis(70));
    assert_eq!(rx.counts(), (0, 0));
    let _ = c.write_all(&body[split..]);
    finish(c, t).1.verdict
}
#[test]
fn gzip_is_decoded_bounded_and_reviewed_before_any_forward() {
    let rx = Probe::start();
    assert_eq!(
        compressed(&rx, &encode(PRIVATE.as_bytes())),
        Verdict::Privacy
    );
    let good = encode(SAFE.as_bytes());
    assert_eq!(compressed(&rx, &good), Verdict::Sent);
    let actual = rx.raw();
    assert!(actual.ends_with(SAFE.as_bytes()));
    assert!(!String::from_utf8_lossy(&actual).contains("Content-Encoding"));
    assert_eq!(rx.counts().0, 1);
}
#[test]
fn concatenated_truncated_or_oversized_gzip_has_no_egress() {
    let rx = Probe::start();
    let good = encode(SAFE.as_bytes());
    for invalid in [
        good[..good.len() - 1].to_vec(),
        [good.as_slice(), good.as_slice()].concat(),
        [good.as_slice(), b"extra"].concat(),
        encode(&vec![b'a'; 8 * 1024 * 1024 + 1]),
    ] {
        assert_eq!(compressed(&rx, &invalid), Verdict::Incomplete);
        assert_eq!(rx.counts(), (0, 0))
    }
}
#[test]
fn simultaneous_incomplete_and_valid_messages_have_separate_approval() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::new(rx.port));
    let (mut c, worker, port) = begin(g.clone());
    let (prefix, tail) = PRIVATE.split_at(PRIVATE.len() - 5);
    c.write_all((header(port, "/v1/responses", PRIVATE.len()) + prefix).as_bytes())
        .unwrap();
    assert_eq!(post(g, "/v1/responses", SAFE).1.verdict, Verdict::Sent);
    let before = rx.counts();
    assert_eq!(before.0, 1);
    c.write_all(tail.as_bytes()).unwrap();
    assert_eq!(finish(c, worker).1.verdict, Verdict::Privacy);
    assert_eq!(before, rx.counts());
    assert!(rx.raw().ends_with(SAFE.as_bytes()))
}
#[test]
fn redirect_response_never_replays_to_an_alternate_peer() {
    let unused = Probe::start();
    let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = redirect.local_addr().unwrap().port();
    let target = unused.port;
    let task = std::thread::spawn(move || {
        let (mut c, _) = redirect.accept().unwrap();
        let mut buf = [0u8; 1024];
        let mut n = 0;
        while !buf[..n].ends_with(SAFE.as_bytes()) {
            let count = c.read(&mut buf[n..]).unwrap();
            assert_ne!(count, 0);
            n += count
        }
        write!(c,"HTTP/1.1 307 Redirect\r\nLocation: http://127.0.0.1:{target}/v1/responses\r\nContent-Length: 0\r\n\r\n").unwrap()
    });
    let (reply, event) = post(Arc::new(Gateway::new(endpoint)), "/v1/responses", SAFE);
    task.join().unwrap();
    assert_eq!(event.verdict, Verdict::UpstreamError);
    assert!(!reply.contains("Location:") && !reply.contains("127.0.0.1"));
    assert_eq!(unused.counts(), (0, 0));
}
