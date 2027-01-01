//! Measure the actual server binary, including its bounded queue, review,
//! authentication, forwarding and reply. Only known safe control payloads
//! are used on the direct, isolated receiver baseline.
use super::{N, check, percentile, text};
use crate::receiver::{Counts, Receiver};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Endpoint {
    port: u16,
    authorization: String,
}
fn start() -> io::Result<(Process, Endpoint)> {
    let mut cmd = Command::new(std::env::current_exe()?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut p = Process(
        cmd.args(["demo", "--quiet", "--private-pipe"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut line = String::new();
    let invalid = || io::ErrorKind::InvalidData;
    let pipe = p.0.stdout.as_mut().ok_or_else(invalid)?;
    BufReader::new(pipe.take(1024)).read_line(&mut line)?;
    let (raw, key) = line
        .trim()
        .strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.split_once("/#"))
        .ok_or_else(invalid)?;
    check(key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let port = raw.parse().map_err(|_| invalid())?;
    Ok((
        p,
        Endpoint {
            port,
            authorization: format!("Authorization: Bearer {key}\r\n"),
        },
    ))
}
impl Endpoint {
    fn frame(&self, body: &str) -> String {
        let operation = if body.is_empty() {
            "GET /metrics"
        } else {
            "POST /v1/responses"
        };
        format!(
            "{operation} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.port,
            self.authorization,
            body.len()
        )
    }
    fn exchange(&self, wire: &str) -> io::Result<String> {
        let mut s = TcpStream::connect_timeout(
            &([127, 0, 0, 1], self.port).into(),
            Duration::from_secs(3),
        )?;
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        s.set_write_timeout(Some(Duration::from_secs(8)))?;
        s.write_all(wire.as_bytes())?;
        let mut reply = String::new();
        s.take(64 * 1024).read_to_string(&mut reply)?;
        Ok(reply)
    }
    fn counts(&self) -> io::Result<Counts> {
        self.read_counts()
            .inspect_err(|e| eprintln!("benchmark stage=receiver-counters reason={:?}", e.kind()))
    }
    fn read_counts(&self) -> io::Result<Counts> {
        let reply = self.exchange(&self.frame(""))?;
        check(reply.starts_with("HTTP/1.1 200 "))?;
        let (_, raw) = reply
            .split_once("\r\n\r\n")
            .ok_or(io::ErrorKind::InvalidData)?;
        let obj: serde_json::Value =
            serde_json::from_str(raw).map_err(|_| io::ErrorKind::InvalidData)?;
        check(obj["available"] == true)?;
        let value = |key: &str| obj[key].as_u64().ok_or(io::ErrorKind::InvalidData);
        Ok(Counts {
            connections: value("connections")?,
            requests: value("requests")?,
            bytes: value("bytes")?,
        })
    }
    fn burst(&self, body: &str, allowed: bool, times: &mut Vec<u128>) -> io::Result<()> {
        let wire = self.frame(body);
        let barrier = Barrier::new(N);
        thread::scope(|scope| {
            let mut tasks = Vec::new();
            for _ in 0..N {
                tasks.push(scope.spawn(|| -> io::Result<u128> {
                    barrier.wait();
                    let now = Instant::now();
                    let resp = self.exchange(&wire).inspect_err(|e| {
                        eprintln!(
                            "benchmark entry={} transport={:?}",
                            !self.authorization.is_empty(),
                            e.kind()
                        )
                    })?;
                    let elapsed = now.elapsed().as_micros();
                    let status = resp
                        .split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse::<u16>().ok());
                    if status != Some(if allowed { 200 } else { 403 }) {
                        eprintln!(
                            "benchmark entry={} expected_allow={allowed} status={status:?}",
                            !self.authorization.is_empty()
                        );
                    }
                    if allowed {
                        check(
                            resp.starts_with("HTTP/1.1 200 ") && resp.contains("Local receiver OK"),
                        )?;
                    } else {
                        check(resp.starts_with("HTTP/1.1 403 ") && resp.contains("privacy"))?;
                    }
                    Ok(elapsed)
                }))
            }
            for task in tasks {
                times.push(task.join().map_err(|_| io::ErrorKind::Other)??)
            }
            Ok(())
        })
    }
}
// burst() joins in caller order, so a pair has the same burst index and
// caller slot. Keep signed differences, including faster reviewed samples.
fn paired_p95_ms(plain: &[u128], reviewed: &[u128]) -> io::Result<f64> {
    check(!plain.is_empty() && plain.len() == reviewed.len())?;
    let mut extra: Vec<i128> = reviewed
        .iter()
        .zip(plain)
        .map(|(&via, &direct)| via as i128 - direct as i128)
        .collect();
    extra.sort_unstable();
    Ok(extra[(extra.len() * 95).div_ceil(100) - 1] as f64 / 1000.)
}
#[test]
fn extra_latency_uses_pairs_before_sorting() {
    assert_eq!(paired_p95_ms(&[9000, 1000], &[9100, 6000]).unwrap(), 5.);
    assert_eq!(paired_p95_ms(&[3000], &[2000]).unwrap(), -1.);
    assert!(paired_p95_ms(&[1], &[]).is_err());
}
fn exact(stage: &'static str, got: Counts, wanted: Counts) -> io::Result<()> {
    if got == wanted {
        return Ok(());
    }
    eprintln!("benchmark stage={stage} expected={wanted:?} observed={got:?}");
    Err(io::ErrorKind::InvalidData.into())
}
fn expected(n: u64, bytes: u64) -> Counts {
    Counts {
        requests: n,
        connections: n,
        bytes,
    }
}
#[test]
fn a_late_byte_invalidates_the_barrier_even_if_request_counts_match() {
    assert!(exact("barrier", expected(11, 2210), expected(11, 2210)).is_ok());
    assert!(exact("barrier", expected(11, 2211), expected(11, 2210)).is_err());
    assert!(exact("block", expected(1, 0), Counts::default()).is_err());
}
pub(super) fn run(cases: &[(usize, usize, bool)]) -> io::Result<()> {
    let mut sink = Receiver::start()?;
    let direct = Endpoint {
        port: sink.port,
        authorization: String::new(),
    };
    let t = Instant::now();
    let (_process, entry) = start()?;
    exact("startup", entry.counts()?, Counts::default())?;
    println!(
        "entry workers={} concurrency={N} launch_to_ready_ms={:.3}",
        crate::server::WORKERS,
        t.elapsed().as_secs_f64() * 1000.
    );
    let warm = text(512, false, false);
    for e in [&entry, &direct] {
        e.burst(&warm, true, &mut Vec::new())?
    }
    // Only the body and the decimal length field change between these
    // non-streaming POSTs. Measure fixed framing on the independent socket,
    // including the random port's width, before starting the timed samples.
    let warm_size = entry.counts()?.bytes / N as u64;
    exact(
        "warmup",
        entry.counts()?,
        expected(N as u64, N as u64 * warm_size),
    )?;
    let variable = |s: &str| (s.len() + s.len().to_string().len()) as u64;
    let fixed = warm_size
        .checked_sub(variable(&warm))
        .ok_or(io::ErrorKind::InvalidData)?;
    for &(size, rounds, zh) in cases {
        let safe = text(size, false, zh);
        let sensitive = text(size, true, zh);
        let wire = fixed + variable(&safe);
        let language = if zh { "zh" } else { "en" };
        println!("measuring text_bytes={size} language={language} rounds={rounds}");
        let mut plain = Vec::new();
        let mut reviewed = Vec::new();
        let mut blocked = Vec::new();
        let before = entry.counts()?;
        let direct_before = sink.counts()?;
        for r in 0..rounds {
            // Alternate the order to avoid measuring all controls in one
            // thermal or scheduling state. Include TCP establishment.
            if r % 2 == 0 {
                direct.burst(&safe, true, &mut plain)?
            }
            entry.burst(&safe, true, &mut reviewed)?;
            if r % 2 != 0 {
                direct.burst(&safe, true, &mut plain)?
            }
            let a = entry.counts()?;
            let so_far = ((r + 1) * N) as u64;
            exact("approve", a.since(before), expected(so_far, so_far * wire))?;
            entry.burst(&sensitive, false, &mut blocked)?;
            exact("block", entry.counts()?, a)?;
        }
        let n = (rounds * N) as u64;
        let totals = entry.counts()?.since(before);
        let d = sink.counts()?.since(direct_before);
        exact("approve-total", totals, expected(n, n * wire))?;
        exact(
            "direct-total",
            d,
            expected(n, n * direct.frame(&safe).len() as u64),
        )?;
        let close = entry.exchange(&entry.frame(&warm)).inspect_err(|e| {
            eprintln!("benchmark stage=barrier-transport reason={:?}", e.kind())
        })?;
        check(close.starts_with("HTTP/1.1 200 ") && close.contains("Local receiver OK"))
            .inspect_err(|_| eprintln!("benchmark stage=barrier-reply invalid"))?;
        let after = entry.counts()?.since(before);
        exact("barrier", after, expected(n + 1, totals.bytes + warm_size))?;
        let extra = paired_p95_ms(&plain, &reviewed)?;
        let baseline = percentile(&mut plain, 95);
        let full = percentile(&mut reviewed, 95);
        let reject = percentile(&mut blocked, 95);
        println!(
            "entry text_bytes={size} language={language} n={n} direct_p95_ms={baseline:.3} entry_p95_ms={full:.3} p95_difference_ms={:.3} paired_extra_p95_ms={extra:.3} reject_p95_ms={reject:.3}",
            full - baseline
        );
        println!(
            "entry_allowed={n} entry_blocked={n} upstream_requests={} blocked_bytes=0 barrier_verified=true",
            totals.requests
        );
        println!(
            "approved_wire_bytes={} barrier_wire_bytes={warm_size} barrier_byte_delta_verified=true",
            totals.bytes
        );
    }
    Ok(())
}
