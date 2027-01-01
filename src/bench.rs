//! Paired bursts of ten real, fully framed loopback messages. The isolated
//! upstream counts each batch over a separate control channel.
use crate::receiver::{Counts, Receiver};
mod entry;
use rustgateway::{Gateway, Policy, Verdict};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};
const N: usize = 10;
#[derive(Default)]
struct Stats {
    review: Vec<u128>,
    response: Vec<u128>,
    wall: Duration,
    bytes: u64,
}
fn check(flag: bool) -> io::Result<()> {
    if flag {
        Ok(())
    } else {
        Err(io::Error::other("benchmark mismatch"))
    }
}
fn percentile(v: &mut [u128], p: usize) -> f64 {
    v.sort_unstable();
    v[(v.len() * p).div_ceil(100) - 1] as f64 / 1000.
}
impl Stats {
    fn report(&mut self, name: &str) {
        let p50 = percentile(&mut self.review, 50);
        let p95 = percentile(&mut self.review, 95);
        let p99 = percentile(&mut self.review, 99);
        let r95 = percentile(&mut self.response, 95);
        let throughput = self.review.len() as f64 / self.wall.as_secs_f64();
        println!(
            "{name} n={} inspection_p50_ms={p50:.3} inspection_p95_ms={p95:.3} inspection_p99_ms={p99:.3} roundtrip_p95_ms={r95:.3} active_req_per_s={throughput:.1}",
            self.review.len()
        )
    }
}
fn text(size: usize, deny: bool, chinese: bool) -> String {
    let sample = if chinese {
        "这份公开的合成说明介绍如何对一组数字进行排序，比较不同算法的运行时间。"
    } else if size > 65536 {
        "Synthetic-technical-description-and-instructions. "
    } else {
        "A public manual explains how to sort a collection of numbers. "
    };
    let mut text = sample.repeat(size.div_ceil(sample.len()));
    let tail = if deny { " 13800000001" } else { " end of text" };
    text.truncate(text.floor_char_boundary(size - tail.len()));
    while text.len() < size - tail.len() {
        text.push(' ')
    }
    text.push_str(tail);
    serde_json::json!({"model":"local-test","input":text}).to_string()
}
fn measure(
    gateway: &Gateway,
    receiver: &mut Receiver,
    body: &str,
    expected: Verdict,
    rounds: usize,
) -> io::Result<Stats> {
    let mut samples = Stats::default();
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let request = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let status = format!("HTTP/1.1 {} ", expected.status());
    for _ in 0..rounds {
        let before = receiver.counts()?;
        let begin = Barrier::new(N + 1);
        let mut pairs = Vec::new();
        for _ in 0..N {
            let conn = TcpStream::connect(addr)?;
            conn.set_write_timeout(Some(Duration::from_secs(12)))?;
            conn.set_read_timeout(Some(Duration::from_secs(30)))?;
            pairs.push((conn, listener.accept()?.0));
        }
        thread::scope(|scope| -> io::Result<()> {
            let mut tasks = Vec::new();
            for (mut client, peer) in pairs {
                let srv = scope.spawn(move || gateway.serve_one(peer));
                let start = &begin;
                let frame = request.as_bytes();
                let caller = scope.spawn(move || -> io::Result<_> {
                    start.wait();
                    let now = Instant::now();
                    client.write_all(frame)?;
                    let mut response = String::new();
                    client.read_to_string(&mut response)?;
                    Ok((response, now.elapsed().as_micros()))
                });
                tasks.push((caller, srv))
            }
            let now = Instant::now();
            begin.wait();
            for (client, server) in tasks {
                let (reply, time) = client.join().map_err(|_| io::ErrorKind::Other)??;
                let event = server.join().map_err(|_| io::ErrorKind::Other)?;
                check(event.verdict == expected && reply.starts_with(&status))?;
                check(reply.contains("Local receiver OK") == (expected == Verdict::Sent))?;
                samples.review.push(event.inspection_us);
                samples.response.push(time);
            }
            samples.wall += now.elapsed();
            Ok(())
        })?;
        let diff = receiver.counts()?.since(before);
        if expected == Verdict::Sent {
            check(
                diff.requests == N as u64
                    && diff.connections == N as u64
                    && diff.bytes > (body.len() * N) as u64,
            )?;
        } else {
            check(diff == Counts::default())?
        }
        samples.bytes += diff.bytes;
    }
    Ok(samples)
}
pub fn run(quick: bool) -> io::Result<()> {
    let mut rx = Receiver::start()?;
    let policy = Policy::demonstration(None).map_err(|_| io::ErrorKind::InvalidData)?;
    let gateway = Gateway::with_policy(rx.port, policy);
    let cases = if quick {
        vec![(1024, 1, false)]
    } else {
        vec![(65536, 10, false), (65536, 10, true), (1048576, 1, false)]
    };
    measure(
        &gateway,
        &mut rx,
        &text(512, false, false),
        Verdict::Sent,
        1,
    )?;
    for &(size, rounds, zh) in &cases {
        let language = if zh { "zh" } else { "en" };
        println!(
            "concurrency={N} text_bytes={size} rounds={rounds} profile=synthetic language={language}"
        );
        let before = rx.counts()?;
        let mut ok = measure(
            &gateway,
            &mut rx,
            &text(size, false, zh),
            Verdict::Sent,
            rounds,
        )?;
        ok.report("allow");
        let mut denied = measure(
            &gateway,
            &mut rx,
            &text(size, true, zh),
            Verdict::Privacy,
            rounds,
        )?;
        denied.report("block");
        let totals = rx.counts()?.since(before);
        // An extra safe burst is deliberately outside the sample. The
        // receiver processes accepted sockets in order. Any delayed write
        // from the reject burst changes its independent final totals.
        let barrier = measure(
            &gateway,
            &mut rx,
            &text(512, false, false),
            Verdict::Sent,
            1,
        )?;
        let drained = rx.counts()?.since(before);
        check(
            totals.requests == ok.review.len() as u64
                && totals.connections == totals.requests
                && totals.bytes == ok.bytes
                && denied.bytes == 0
                && drained.requests == totals.requests + N as u64
                && drained.connections == drained.requests
                && drained.bytes == ok.bytes + barrier.bytes,
        )?;
        println!(
            "allowed={} rejected={} upstream_requests={} approved_bytes={} blocked_bytes={} barrier_verified=true",
            ok.review.len(),
            denied.review.len(),
            totals.requests,
            ok.bytes,
            denied.bytes
        );
    }
    drop(rx);
    entry::run(&cases).inspect_err(|e| eprintln!("benchmark stage=entry reason={:?}", e.kind()))
}
