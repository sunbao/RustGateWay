//! An explicit desktop diagnostic, independent of the Chat Completions trial.
//! Read the CONNECT line only. Never make a connection, read authentication
//! headers, process TLS records, write a hostname from the client or open an
//! arbitrary relay. Result categories are deliberately finite.
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// These labels identify destinations, never permission to relay or decrypt.
const KNOWN_HOSTS: &[&str] = &[
    "www.workbuddy.cn",
    "www.codebuddy.cn",
    "www.workbuddy.ai",
    "www.codebuddy.ai",
    "copilot.tencent.com",
    "open.workbuddy.cn",
];

fn known_host(host: &str) -> Option<&'static str> {
    KNOWN_HOSTS.iter().copied().find(|&known| known == host)
}

/// Cumulative per-run connection counts. Only this fixed vocabulary can
/// become a key, even if the caller supplies an untrusted field.
#[derive(Default)]
pub(super) struct ProbeCounts {
    pairs: BTreeMap<(&'static str, &'static str), u64>,
    total: u64,
}

impl ProbeCounts {
    pub(super) fn record(&mut self, process: &str, dest: &str) -> u64 {
        let source = match process {
            "desktop" => "desktop",
            "desktop-child" => "desktop-child",
            "node" => "node",
            _ => "unverified",
        };
        let class = match dest {
            _ if source == "unverified" => "incomplete",
            "vendor-other" => "vendor-other",
            "other" => "other",
            "unsupported" => "unsupported",
            "non-connect" => "non-connect",
            _ => known_host(dest).unwrap_or("incomplete"),
        };
        let n = self.pairs.entry((source, class)).or_default();
        *n = n.saturating_add(1);
        self.total = self.total.saturating_add(1);
        *n
    }

    pub(super) fn total(&self) -> u64 {
        self.total
    }

    pub(super) fn rows(&self) -> impl Iterator<Item = (&'static str, &'static str, u64)> {
        self.pairs
            .iter()
            .map(|(&(source, class), &n)| (source, class, n))
    }
}

fn destination(host: &str) -> &'static str {
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return "unsupported";
    }
    if let Some(known) = known_host(host) {
        return known;
    }
    if host.ends_with(".workbuddy.cn") || host.ends_with(".codebuddy.cn") {
        "vendor-other"
    } else {
        "other"
    }
}

fn first(r: &mut impl Read) -> io::Result<&'static str> {
    const PREFIX: &[u8] = b"CONNECT ";
    let mut line = Zeroizing::new([0u8; 278]);
    let until = Instant::now() + Duration::from_millis(1600);
    for i in 0..line.len() {
        if Instant::now() > until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        r.read_exact(&mut line[i..=i])?;
        if Instant::now() > until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if i < PREFIX.len() && line[i] != PREFIX[i] {
            return Ok("non-connect");
        }
        // Look one byte past CR to check for LF. Never scan a following
        // field to find another terminator if this one is malformed.
        if i > 0 && line[i - 1] == b'\r' && line[i] != b'\n' {
            return Ok("unsupported");
        }
        if line[i] == b'\n' {
            let target = std::str::from_utf8(&line[..=i])
                .ok()
                .and_then(|v| v.strip_prefix("CONNECT "))
                .and_then(|v| v.strip_suffix(":443 HTTP/1.1\r\n"));
            return Ok(target.map_or("unsupported", destination));
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Drop the socket on every path. A successful write only records what the
/// local socket accepted, not whether the client received the refusal.
pub(super) fn refuse(mut socket: TcpStream) -> io::Result<&'static str> {
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(1)))?;
    let category = first(&mut socket)?;
    if category != "non-connect" {
        socket.write_all(
            b"HTTP/1.1 403 Local route test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
    }
    Ok(category)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_approved_connect_line_is_classified() {
        let mut b = &b"CONNECT www.workbuddy.cn:443 HTTP/1.1\r\nOpaque: fixture\r\n\r\npayload"[..];
        assert_eq!(first(&mut b).unwrap(), "www.workbuddy.cn");
        assert_eq!(b, b"Opaque: fixture\r\n\r\npayload");
        for data in [
            b"CONNECT www.workbuddy.cn.foo.test:443 HTTP/1.1\r\n".as_slice(),
            b"CONNECT unknown.test:443 HTTP/1.1\r\n",
            b"CONNECT www.workbuddy.cn:80 HTTP/1.1\r\n",
            b"CONNECT someone@www.workbuddy.cn:443 HTTP/1.1\r\n",
            b"CONNECT www.workbuddy.cn:443 HTTP/1.1\n",
            b"GET https://www.workbuddy.cn/ HTTP/1.1\r\n",
            b"CONNECT www.workbuddy.cn:443 HTTP/1.1",
        ] {
            let mut r = data;
            assert_ne!(first(&mut r).unwrap_or_default(), "www.workbuddy.cn")
        }
    }
    #[test]
    fn short_circuit_a_non_connect_request() {
        let mut raw = &b"POST /synthetic/fixture HTTP/1.1\r\n"[..];
        assert_eq!(first(&mut raw).unwrap(), "non-connect");
        assert!(raw.starts_with(b"OST "));
    }
    #[test]
    fn a_bare_cr_cannot_consume_the_following_field() {
        let mut raw = &b"CONNECT www.workbuddy.cn:443 HTTP/1.1\rX: synthetic\r\n\r\n"[..];
        assert_eq!(first(&mut raw).unwrap(), "unsupported");
        assert_eq!(raw, b": synthetic\r\n\r\n");
    }
    #[test]
    fn the_first_line_is_the_only_source_of_a_destination() {
        for (head, expected) in [
            ("www.workbuddy.cn", "www.workbuddy.cn"),
            ("www.codebuddy.cn", "www.codebuddy.cn"),
            ("www.workbuddy.ai", "www.workbuddy.ai"),
            ("www.codebuddy.ai", "www.codebuddy.ai"),
            ("copilot.tencent.com", "copilot.tencent.com"),
            ("open.workbuddy.cn", "open.workbuddy.cn"),
            ("nested.www.workbuddy.cn", "vendor-other"),
            ("x.codebuddy.cn", "vendor-other"),
            ("www.workbuddy.cn.untrusted.test", "other"),
            ("notworkbuddy.cn", "other"),
            ("unrelated.test", "other"),
        ] {
            let tail =
                b"Proxy-Authorization: synthetic\r\n\r\nCONNECT www.workbuddy.cn:443 HTTP/1.1\r\n";
            let data = [format!("CONNECT {head}:443 HTTP/1.1\r\n").as_bytes(), tail].concat();
            let mut reader = data.as_slice();
            assert_eq!(first(&mut reader).unwrap(), expected);
            assert_eq!(reader, tail);
        }
    }
    #[test]
    fn oversized_or_unterminated_lines_do_not_reuse_a_valid_prefix() {
        let oversized = format!(
            "CONNECT www.workbuddy.cn:443 HTTP/1.1{}\r\n",
            "x".repeat(300)
        );
        assert_eq!(
            first(&mut oversized.as_bytes()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            first(&mut &b"CONNECT www.workbuddy.cn:443 HTTP/1.1\r"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    #[test]
    fn malformed_authorities_are_not_destinations() {
        for host in [
            "",
            ".workbuddy.cn",
            "x..workbuddy.cn",
            "x-.codebuddy.cn",
            "-x.workbuddy.cn",
            "user@www.workbuddy.cn",
            "www.workbuddy.cn:443",
            "www.workbuddy.cn/path",
            "www.workbuddy.cn\rHeader",
            &format!("{}.workbuddy.cn", "x".repeat(64)),
        ] {
            let line = format!("CONNECT {host}:443 HTTP/1.1\r\n");
            assert_eq!(first(&mut line.as_bytes()).unwrap(), "unsupported");
        }
    }
    fn pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        (client, listener.accept().unwrap().0)
    }
    #[test]
    fn refused_write_failure_is_not_a_successful_response() {
        let (mut client, server) = pair();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        client
            .write_all(b"CONNECT www.workbuddy.cn:443 HTTP/1.1\r\n")
            .unwrap();
        assert!(refuse(server).is_err());
    }
    #[test]
    fn known_unknown_and_unsupported_connect_only_receive_a_local_refusal() {
        for (request, expected) in [
            (
                "CONNECT www.workbuddy.cn:443 HTTP/1.1\r\n",
                "www.workbuddy.cn",
            ),
            ("CONNECT unrelated.test:443 HTTP/1.1\r\n", "other"),
            ("CONNECT www.workbuddy.cn:80 HTTP/1.1\r\n", "unsupported"),
            (
                "CONNECT fixture@www.workbuddy.cn:443 HTTP/1.1\r\n",
                "unsupported",
            ),
            (
                "CONNECT www.workbuddy.cn/fixture:443 HTTP/1.1\r\n",
                "unsupported",
            ),
        ] {
            let (mut client, server) = pair();
            client.write_all(request.as_bytes()).unwrap();
            assert_eq!(refuse(server).unwrap(), expected);
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).unwrap();
            assert_eq!(
                bytes,
                b"HTTP/1.1 403 Local route test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    }
    #[test]
    fn no_reply_to_non_connect_or_truncated_attempts() {
        for input in [b"P".as_slice(), b"CONNECT www.workbuddy.cn:443"] {
            let (mut client, server) = pair();
            client.write_all(input).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let result = refuse(server);
            if input == b"P" {
                assert_eq!(result.unwrap(), "non-connect");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
        }
    }
    #[test]
    fn a_stalled_prefix_times_out_without_a_response() {
        let (mut client, server) = pair();
        client
            .write_all(b"CONNECT www.workbuddy.cn:443 HTTP/1.1\r")
            .unwrap();
        assert!(matches!(
            refuse(server).unwrap_err().kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }
    #[test]
    fn counters_distinguish_a_late_probe_from_startup_connections() {
        let mut counts = ProbeCounts::default();
        for _ in 0..80 {
            counts.record("desktop", "www.workbuddy.cn");
        }
        assert_eq!(counts.record("node", "www.workbuddy.cn"), 1);
        assert_eq!(counts.record("desktop-child", "www.workbuddy.cn"), 1);
        assert_eq!(counts.record("desktop", "vendor-other"), 1);
        assert_eq!(counts.record("desktop", "www.workbuddy.cn"), 81);
        assert_eq!(counts.total(), 84);
        let rows = counts.rows().collect::<Vec<_>>();
        assert_eq!(rows.len(), 4);
        assert!(rows.contains(&("desktop", "www.workbuddy.cn", 81)));
        assert!(rows.contains(&("desktop-child", "www.workbuddy.cn", 1)));
        assert!(rows.contains(&("desktop", "vendor-other", 1)));
        assert!(rows.contains(&("node", "www.workbuddy.cn", 1)));
    }
    #[test]
    fn counters_reject_unknown_fields_and_unverified_destinations() {
        let mut counts = ProbeCounts::default();
        counts.record("desktop/untrusted", "www.workbuddy.cn");
        counts.record("unverified", "other");
        counts.record("node", "private.test");
        counts.record("node", "www.workbuddy.cn/path");
        counts.record("node", "user@www.workbuddy.cn");
        let rows = counts.rows().collect::<Vec<_>>();
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&("unverified", "incomplete", 2)));
        assert!(rows.contains(&("node", "incomplete", 3)));
    }
}
