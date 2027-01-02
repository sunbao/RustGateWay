//! One HTTP/1.1 message per connection. Strict framing and a fixed local peer.
use crate::Finding;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

pub(crate) const MAX_BODY: usize = 8 * 1024 * 1024;
pub(crate) const MAX_HEADER: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(6);
pub(crate) struct Request {
    pub path: String,
    pub body: Vec<u8>,
    pub boundary: Option<String>,
    pub websocket: Option<String>,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn require(ok: bool) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}

pub(crate) fn reject(s: &mut impl Write, f: Finding) -> io::Result<()> {
    // The original loopback demonstration keeps its existing wire format.
    reject_for(s, f, crate::Operation::Request)
}

pub(crate) fn reject_for(
    s: &mut impl Write,
    f: Finding,
    operation: crate::Operation,
) -> io::Result<()> {
    let code = f.verdict.status();
    let item = f
        .location
        .item()
        .map(|i| format!(r#","item":{i}"#))
        .unwrap_or_default();
    let part = f
        .part
        .map(|p| format!(r#","part":"{}""#, p.label()))
        .unwrap_or_default();
    // Conditional scope only. Do not store a batch history or assert that a
    // previous upload exists. Once a write may have started, delivery is unknown.
    let scope = match operation {
        crate::Operation::Request if f.verdict == crate::Verdict::UpstreamUnreachable => {
            r#","delivery":"not_sent""#
        }
        crate::Operation::Request => "",
        crate::Operation::FileUpload if f.verdict == crate::Verdict::UpstreamError => {
            r#","operation":"file_upload","delivery":"unknown","prior_uploads":"may_have_arrived""#
        }
        crate::Operation::FileUpload => {
            r#","operation":"file_upload","delivery":"not_sent","prior_uploads":"may_have_arrived""#
        }
    };
    let (reason, body) = if f.verdict == crate::Verdict::UpstreamUnreachable {
        (
            "Bad Gateway",
            format!(
                r#"{{"error":{{"type":"upstream","code":"{}","message":"{}","location":"request"{scope}}}}}"#,
                f.verdict.label(),
                crate::Verdict::UPSTREAM_UNREACHABLE_MESSAGE
            ),
        )
    } else {
        (
            "Review stopped",
            format!(
                r#"{{"error":{{"type":"review","code":"{}","location":"{}"{item}{part}{scope}}}}}"#,
                f.verdict.label(),
                f.location.label()
            ),
        )
    };
    let reply = format!(
        "HTTP/1.1 {code} {reason}\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(reply.as_bytes())
}

struct Deadline<'a> {
    socket: &'a TcpStream,
    end: Instant,
}
impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .end
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.socket.set_read_timeout(Some(left))?;
        self.socket.read(buf)
    }
}
fn line(r: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> io::Result<()> {
    let n = r.take(max as u64).read_until(b'\n', buf)?;
    require(n >= 2 && buf.ends_with(b"\r\n"))
}
fn header(r: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    while !head.ends_with(b"\r\n\r\n") {
        let left = MAX_HEADER - head.len();
        line(r, &mut head, left)?;
    }
    Ok(head)
}

pub(crate) fn field<'a>(
    headers: &'a [httparse::Header<'_>],
    name: &str,
) -> io::Result<Option<&'a str>> {
    let mut values = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let first = values.next();
    require(values.next().is_none())?;
    first
        .map(|h| std::str::from_utf8(h.value).map_err(|_| invalid()))
        .transpose()
}

fn chunked(r: &mut impl BufRead, limit: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut head = Vec::new();
    for _ in 0..=4096 {
        head.clear();
        line(r, &mut head, 18)?;
        let digits = &head[..head.len() - 2];
        require(!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))?;
        let n = usize::from_str_radix(std::str::from_utf8(digits).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
        require(n <= limit - body.len())?;
        let start = body.len();
        body.resize(start + n, 0);
        r.read_exact(&mut body[start..])?;
        let mut crlf = [0; 2];
        r.read_exact(&mut crlf)?;
        require(crlf == *b"\r\n")?;
        if n == 0 {
            return Ok(body);
        }
    }
    Err(invalid())
}
fn body_length(size: &str, limit: usize) -> io::Result<usize> {
    require(size.bytes().all(|b| b.is_ascii_digit()))?;
    let n = size.parse::<usize>().map_err(|_| invalid())?;
    require(n <= limit)?;
    Ok(n)
}

fn sized(r: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut body = vec![0; n];
    r.read_exact(&mut body)?;
    Ok(body)
}
pub(crate) fn receive(s: &TcpStream, session: Option<&str>) -> io::Result<Request> {
    parse(s, session, None)
}

pub(crate) fn isolated(s: &TcpStream, scope: &str) -> io::Result<Request> {
    parse(s, None, Some(scope))
}
fn parse(s: &TcpStream, session: Option<&str>, scope: Option<&str>) -> io::Result<Request> {
    s.set_write_timeout(Some(TIMEOUT))?;
    require(s.peer_addr()?.ip().is_loopback() && s.local_addr()?.ip().is_loopback())?;
    let reader = Deadline {
        socket: s,
        end: Instant::now() + TIMEOUT,
    };
    parse_from(reader, &s.local_addr()?.to_string(), session, scope)
}

fn parse_from(
    reader: impl Read,
    authority: &str,
    session: Option<&str>,
    scope: Option<&str>,
) -> io::Result<Request> {
    let mut r = BufReader::new(reader);
    if session.is_some() && !r.fill_buf().is_ok_and(|b| !b.is_empty()) {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let head = header(&mut r)?;
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut slots);
    require(req.parse(&head).map_err(|_| invalid())? == httparse::Status::Complete(head.len()))?;
    require(req.version == Some(1))?;
    let path = req.path.ok_or_else(invalid)?;
    let path = if let Some(key) = scope {
        require(key.len() == 32 && key.bytes().all(|c| c.is_ascii_hexdigit()))?;
        path.strip_prefix('/')
            .and_then(|v| v.strip_prefix(key))
            .filter(|p| matches!(*p, "/v1/models" | "/v1/responses"))
            .ok_or(io::ErrorKind::PermissionDenied)?
    } else {
        path
    }
    .to_owned();
    let hs = &req.headers;
    let host = field(hs, "Host")?.ok_or_else(invalid)?;
    require(host == authority)?;
    if let Some(origin) = field(hs, "Origin")? {
        let scheme = "http";
        require(origin == format!("{scheme}://{host}"))?;
    }
    let get = req.method == Some("GET");
    let upgrading = session.is_some() && get && path == crate::protocol::RESPONSES;
    if get {
        require(
            session.is_some() && matches!(path.as_str(), "/" | "/metrics")
                || scope.is_some() && path == "/v1/models"
                || upgrading,
        )?;
        require(
            field(hs, "Transfer-Encoding")?.is_none()
                && field(hs, "Content-Length")?.is_none_or(|v| v == "0"),
        )?;
    } else {
        require(
            req.method == Some("POST") && path != "/" && path != "/metrics" && path != "/v1/models",
        )?;
    }
    let auth = field(hs, "Authorization")?;
    let api = field(hs, "X-API-Key")?;
    require(api.is_none() || (path == "/v1/messages" && auth.is_none()))?;
    require(
        field(hs, "Anthropic-Beta")?.is_none()
            && field(hs, "Anthropic-Version")?
                .is_none_or(|s| s == "2023-06-01" && path == "/v1/messages"),
    )?;
    if let Some(secret) = session {
        if path != "/"
            && (secret.len() < 32
                || auth.and_then(|value| value.strip_prefix("Bearer ")).or(api) != Some(secret))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    } else {
        require(auth.is_none() && api.is_none())?;
    }
    if get {
        let websocket = if upgrading {
            use base64::{Engine, engine::general_purpose::STANDARD};
            require(
                field(hs, "Upgrade")?.is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                    && field(hs, "Connection")?.is_some_and(|v| v.eq_ignore_ascii_case("upgrade"))
                    && field(hs, "Sec-WebSocket-Version")? == Some("13")
                    && field(hs, "Sec-WebSocket-Protocol")?.is_none()
                    && field(hs, "Sec-WebSocket-Extensions")?.is_none()
                    && field(hs, "Content-Encoding")?.is_none()
                    && field(hs, "Proxy-Authorization")?.is_none()
                    && r.buffer().is_empty(),
            )?;
            let key = field(hs, "Sec-WebSocket-Key")?.ok_or_else(invalid)?;
            require(STANDARD.decode(key).is_ok_and(|raw| raw.len() == 16))?;
            Some(tungstenite::handshake::derive_accept_key(key.as_bytes()))
        } else {
            require(field(hs, "Upgrade")?.is_none())?;
            None
        };
        return Ok(Request {
            path,
            body: Vec::new(),
            boundary: None,
            websocket,
        });
    }
    let framing = post_framing(&path, hs)?;
    post_body(r, path, framing)
}

/// Contains no HTTP header references, authentication, or routing data.
pub(crate) struct PostFraming {
    boundary: Option<String>,
    gzip: bool,
    length: Option<usize>,
}

pub(crate) fn post_framing(path: &str, hs: &[httparse::Header<'_>]) -> io::Result<PostFraming> {
    let mime = field(hs, "Content-Type")?.ok_or_else(invalid)?;
    let boundary = if path == "/v1/files" {
        let b = mime
            .strip_prefix("multipart/form-data; boundary=")
            .ok_or_else(invalid)?;
        require(
            (8..=70).contains(&b.len())
                && b.bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"_-.".contains(&v)),
        )?;
        Some(b.to_owned())
    } else {
        require(matches!(
            mime.to_ascii_lowercase().as_str(),
            "application/json"
                | "application/json; charset=utf-8"
                | "application/json;charset=utf-8"
        ))?;
        None
    };
    let encoding = field(hs, "Content-Encoding")?;
    require(encoding.is_none_or(|e| boundary.is_none() && e.eq_ignore_ascii_case("gzip")))?;
    for name in ["Upgrade", "Trailer", "Expect", "Proxy-Authorization"] {
        require(field(hs, name)?.is_none())?;
    }
    let length = match (
        field(hs, "Content-Length")?,
        field(hs, "Transfer-Encoding")?,
    ) {
        (Some(n), None) => Some(body_length(n, MAX_BODY)?),
        (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => None,
        _ => return Err(invalid()),
    };
    Ok(PostFraming {
        boundary,
        gzip: encoding.is_some(),
        length,
    })
}

pub(crate) fn post_body(
    mut r: BufReader<impl Read>,
    path: String,
    PostFraming {
        boundary,
        gzip,
        length,
    }: PostFraming,
) -> io::Result<Request> {
    let body = match length {
        Some(n) => sized(&mut r, n)?,
        None => chunked(&mut r, MAX_BODY)?,
    };
    require(!body.is_empty() && r.buffer().is_empty())?;
    let body = if gzip {
        // Single gzip member, no name, comment or extra fields. Drop the wire
        // representation. The decoded bytes are inspected and sent as-is.
        require(body.starts_with(&[0x1f, 0x8b, 8, 0]))?;
        let mut decoder = flate2::bufread::GzDecoder::new(body.as_slice());
        let mut plain = Vec::new();
        (&mut decoder)
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut plain)?;
        require(!plain.is_empty() && plain.len() <= MAX_BODY && decoder.into_inner().is_empty())?;
        plain
    } else {
        body
    };
    Ok(Request {
        path,
        body,
        boundary,
        websocket: None,
    })
}

pub(crate) fn local(s: &mut TcpStream, code: u16, mime: &str, data: &str) -> io::Result<()> {
    let reply = format!(
        "HTTP/1.1 {code} Local\r\nContent-Type: {mime}; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
        data.len()
    );
    s.write_all(reply.as_bytes())
}

fn relay_stream(
    r: &mut impl BufRead,
    client: &mut impl Write,
    code: u16,
    size: Option<&str>,
    transfer: Option<&str>,
    started: &mut bool,
) -> io::Result<()> {
    let fixed = match (size, transfer) {
        (Some(n), None) => {
            require(n.bytes().all(|c| c.is_ascii_digit()))?;
            let len = n.parse::<usize>().map_err(|_| invalid())?;
            require(len <= MAX_BODY)?;
            Some(len)
        }
        (None, None) => None,
        (None, Some(v)) if v.eq_ignore_ascii_case("chunked") => None,
        _ => return Err(invalid()),
    };
    let framing = if let Some(n) = fixed {
        format!("Content-Length: {n}")
    } else {
        "Transfer-Encoding: chunked".to_owned()
    };
    *started = true;
    write!(
        client,
        "HTTP/1.1 {code} OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{framing}\r\nConnection: close\r\n\r\n"
    )?;
    let mut total = 0;
    let mut buf = [0u8; 8192];
    let mut head = Vec::new();
    for _ in 0..=32768 {
        let amount = if transfer.is_some() {
            head.clear();
            line(r, &mut head, 18)?;
            let n = &head[..head.len() - 2];
            require(!n.is_empty() && n.iter().all(u8::is_ascii_hexdigit))?;
            let n = usize::from_str_radix(std::str::from_utf8(n).map_err(|_| invalid())?, 16)
                .map_err(|_| invalid())?;
            require(n <= MAX_BODY - total)?;
            if n == 0 {
                let mut end = [0; 2];
                r.read_exact(&mut end)?;
                require(end == *b"\r\n")?;
                return client.write_all(b"0\r\n\r\n");
            }
            n
        } else if let Some(n) = fixed {
            n
        } else {
            MAX_BODY + 1
        };
        let mut left = amount;
        while left > 0 {
            let max = left.min(buf.len());
            let n = r.read(&mut buf[..max])?;
            if n == 0 {
                require(fixed.is_none() && transfer.is_none())?;
                return client.write_all(b"0\r\n\r\n");
            }
            total += n;
            require(total <= MAX_BODY)?;
            left -= n;
            if fixed.is_none() {
                write!(client, "{n:x}\r\n")?
            }
            client.write_all(&buf[..n])?;
            if fixed.is_none() {
                client.write_all(b"\r\n")?
            }
            client.flush()?;
        }
        if fixed.is_some() {
            return Ok(());
        }
        let mut crlf = [0; 2];
        r.read_exact(&mut crlf)?;
        require(crlf == *b"\r\n")?;
    }
    Err(invalid())
}
/// One outstanding request per connection. A FIN, reset, unknown state
/// or another outstanding frame cancels this release. The caller keeps
/// both TCP directions open while waiting for the decision.
pub(crate) fn waiting(s: &TcpStream) -> bool {
    if s.set_nonblocking(true).is_err() {
        return false;
    }
    let ready = s
        .peek(&mut [0; 1])
        .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock);
    s.set_nonblocking(false).is_ok() && ready
}
pub(crate) fn connect(port: u16) -> io::Result<TcpStream> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let upstream = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(2))?;
    upstream.set_write_timeout(Some(TIMEOUT))?;
    upstream.set_read_timeout(Some(Duration::from_secs(30)))?;
    Ok(upstream)
}
pub(crate) fn forward(
    client: &mut impl Write,
    mut upstream: TcpStream,
    request: Request,
    streaming: bool,
    started: &mut bool,
) -> io::Result<()> {
    let addr = upstream.peer_addr()?.to_string();
    let head = model_head(&request, &addr, streaming);
    upstream.write_all(head.as_bytes())?;
    upstream.write_all(b"\r\n")?;
    upstream.write_all(&request.body)?;
    upstream.flush()?;
    drop(request);
    relay_response(client, upstream, started)
}

pub(crate) fn model_head(request: &Request, addr: &str, streaming: bool) -> String {
    // Regenerate only the approved transport fields. Do not forward arbitrary client headers.
    let mime = request
        .boundary
        .as_ref()
        .map(|b| format!("multipart/form-data; boundary={b}"))
        .unwrap_or_else(|| "application/json".into());
    let accept = if streaming {
        "Accept: text/event-stream\r\n"
    } else {
        ""
    };
    let version = if request.path == "/v1/messages" {
        "Anthropic-Version: 2023-06-01\r\n"
    } else {
        ""
    };
    format!(
        "POST {} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {mime}\r\n{version}{accept}Content-Length: {}\r\nConnection: close\r\n",
        request.path,
        request.body.len()
    )
}

pub(crate) fn relay_response(
    client: &mut impl Write,
    upstream: impl Read,
    started: &mut bool,
) -> io::Result<()> {
    let mut r = BufReader::new(upstream);
    let head = header(&mut r)?;
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut res = httparse::Response::new(&mut slots);
    require(res.parse(&head).map_err(|_| invalid())? == httparse::Status::Complete(head.len()))?;
    require(res.version == Some(1))?;
    for name in ["Trailer", "Upgrade"] {
        require(field(res.headers, name)?.is_none())?;
    }
    let code = res.code.ok_or_else(invalid)?;
    require((200..=299).contains(&code))?;
    let mime = field(res.headers, "Content-Type")?
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    require(mime == "application/json" || mime == "text/event-stream")?;
    require(field(res.headers, "Content-Encoding")?.is_none())?;
    if mime == "text/event-stream" {
        return relay_stream(
            &mut r,
            client,
            code,
            field(res.headers, "Content-Length")?,
            field(res.headers, "Transfer-Encoding")?,
            started,
        );
    }
    let body = match (
        field(res.headers, "Content-Length")?,
        field(res.headers, "Transfer-Encoding")?,
    ) {
        (Some(size), None) => sized(&mut r, body_length(size, MAX_BODY)?)?,
        (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => chunked(&mut r, MAX_BODY)?,
        (None, None) => {
            let mut out = Vec::new();
            r.take(MAX_BODY as u64 + 1).read_to_end(&mut out)?;
            require(out.len() <= MAX_BODY)?;
            out
        }
        _ => return Err(invalid()),
    };
    *started = true;
    let head = format!(
        "HTTP/1.1 {code} OK\r\nContent-Type: {mime}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes())?;
    client.write_all(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_rejects_version_changes_and_incompatible_framing_before_returning_bytes() {
        for (version, extra) in [
            ("1.0", ""),
            ("1.1", "Trailer: Digest\r\n"),
            ("1.1", "Upgrade: h2c\r\n"),
        ] {
            let input = format!(
                "HTTP/{version} 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: 2\r\n\r\n{{}}"
            );
            let mut output = Vec::new();
            let mut started = false;
            assert!(relay_response(&mut output, input.as_bytes(), &mut started).is_err());
            assert!(!started && output.is_empty());
        }
    }
}
