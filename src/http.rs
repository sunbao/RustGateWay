//! One HTTP/1.1 message per connection. Strict framing and a fixed local peer.
use crate::Finding;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

pub(crate) const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_HEADER: usize = 16 * 1024;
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
    let body = format!(
        r#"{{"error":{{"type":"review","code":"{}","location":"{}"{item}{part}}}}}"#,
        f.verdict.label(),
        f.location.label()
    );
    let reply = format!(
        "HTTP/1.1 {code} Review stopped\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn field<'a>(headers: &'a [httparse::Header<'_>], name: &str) -> io::Result<Option<&'a str>> {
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
fn sized(r: &mut impl Read, size: &str, limit: usize) -> io::Result<Vec<u8>> {
    require(size.bytes().all(|b| b.is_ascii_digit()))?;
    let n = size.parse::<usize>().map_err(|_| invalid())?;
    require(n <= limit)?;
    let mut body = vec![0; n];
    r.read_exact(&mut body)?;
    Ok(body)
}
pub(crate) fn receive(s: &TcpStream, session: Option<&str>) -> io::Result<Request> {
    parse(s, session, None)
}

/// Only used by a caller that has already matched the producer's Windows
/// connection owner. The sandboxed runtime uses a one-time, synthetic key.
/// Rebuild the transport from scratch; no inbound header can reach the sink.
#[cfg(feature = "workbuddy-agent")]
pub(crate) fn agent_packet(
    s: &TcpStream,
    path: &str,
    synthetic_key: Option<&str>,
    expected_turn: Option<&str>,
) -> io::Result<Request> {
    let here = s.local_addr()?;
    require(here.ip().is_loopback() && s.peer_addr()?.ip().is_loopback())?;
    s.set_nonblocking(false)?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let reader = Deadline {
        socket: s,
        end: Instant::now() + TIMEOUT,
    };
    agent_message(
        reader,
        &here.to_string(),
        path,
        synthetic_key,
        expected_turn,
    )
}

/// Parse one synthetic trial message on a caller-verified loopback transport.
/// The caller supplies the read deadline and the expected local authority.
/// Neither the authority nor any incoming header selects a destination.
#[cfg(feature = "workbuddy-agent")]
pub(crate) fn agent_message(
    reader: impl Read,
    authority: &str,
    path: &str,
    synthetic_key: Option<&str>,
    expected_turn: Option<&str>,
) -> io::Result<Request> {
    use zeroize::Zeroizing;
    let mut r = BufReader::new(reader);
    let head = Zeroizing::new(header(&mut r)?);
    let mut slots = [httparse::EMPTY_HEADER; 96];
    let mut msg = httparse::Request::new(&mut slots);
    require(msg.parse(&head).map_err(|_| invalid())? == httparse::Status::Complete(head.len()))?;
    require(msg.method == Some("POST") && msg.version == Some(1) && msg.path == Some(path))?;
    let hs = msg.headers;
    require(field(hs, "Host")? == Some(authority))?;
    require(field(hs, "Content-Type")?.is_some_and(|s| {
        s.eq_ignore_ascii_case("application/json")
            || s.eq_ignore_ascii_case("application/json; charset=utf-8")
    }))?;
    let mut names = std::collections::HashSet::new();
    for h in hs.iter() {
        let name = h.name.to_ascii_lowercase();
        require(!matches!(
            name.as_str(),
            "transfer-encoding"
                | "expect"
                | "trailer"
                | "content-encoding"
                | "cookie"
                | "upgrade"
                | "proxy-authorization"
                | "origin"
                | "te"
        ))?;
        require(names.insert(name))?;
    }
    require(
        field(hs, "Connection")?.is_none_or(|s| {
            s.eq_ignore_ascii_case("close") || s.eq_ignore_ascii_case("keep-alive")
        }),
    )?;
    // The runtime can send both headers. Every supplied identity must match
    // this trial, even if the other header has already authenticated it.
    let key = synthetic_key.ok_or_else(invalid)?;
    let api = field(hs, "X-API-Key")?;
    let auth = field(hs, "Authorization")?;
    if let Some(turn) = expected_turn {
        require(
            turn.len() == 32
                && turn
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && turn.as_bytes()[12] == b'7'
                && b"89ab".contains(&turn.as_bytes()[16])
                && field(hs, "X-Conversation-Request-ID")? == Some(turn),
        )?;
    }
    require(
        key.len() >= 24
            && (api.is_some() || auth.is_some())
            && api.is_none_or(|value| value == key)
            && auth.is_none_or(|value| value.strip_prefix("Bearer ") == Some(key)),
    )?;
    let len = field(hs, "Content-Length")?.ok_or_else(invalid)?;
    let body = sized(&mut r, len, MAX_BODY)?;
    require(!body.is_empty() && r.buffer().is_empty())?;
    Ok(Request {
        path: crate::protocol::CHAT.to_owned(),
        body,
        boundary: None,
        websocket: None,
    })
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
    parse_from(reader, &s.local_addr()?.to_string(), session, scope, None)
}

// Transport credentials never enter the review object, logs, or response.
// They can only be replayed to the SAME preconfigured authenticated TLS peer.
#[derive(Default)]
pub(crate) struct ServiceAuth(String);
// All policy extraction runs synchronously on the calling worker. Keep the
// comparison strictly request-scoped, including nested decoded file text.
// No credentials are added to the shared Policy or copied across sessions.
#[cfg(feature = "tls-review")]
thread_local! {
    static CURRENT: std::cell::RefCell<ServiceAuth> = const {std::cell::RefCell::new(ServiceAuth(String::new()))};
}

#[cfg(feature = "tls-review")]
impl ServiceAuth {
    pub(crate) fn during<T>(&mut self, inspect: impl FnOnce() -> T) -> T {
        struct Scope<'a>(&'a mut ServiceAuth);
        impl Drop for Scope<'_> {
            fn drop(&mut self) {
                CURRENT.with_borrow_mut(|stored| std::mem::swap(stored, self.0));
            }
        }
        CURRENT.with_borrow_mut(|stored| std::mem::swap(stored, self));
        let _scope = Scope(self);
        inspect()
    }
    pub(crate) fn repeated(text: &str, normalized: &str) -> bool {
        CURRENT.with_borrow(|header| {
            let Some(value) = header
                .0
                .strip_prefix("Authorization: Bearer ")
                .or_else(|| header.0.strip_prefix("X-API-Key: "))
                .and_then(|v| v.strip_suffix("\r\n"))
            else {
                return false;
            };
            text.contains(value) || (text != normalized && normalized.contains(value))
        })
    }
    pub(crate) fn bearer(&self) -> io::Result<Option<&str>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        self.0
            .strip_prefix("Authorization: ")
            .and_then(|v| v.strip_suffix("\r\n"))
            .map(Some)
            .ok_or_else(invalid)
    }
}
#[cfg(feature = "tls-review")]
impl Drop for ServiceAuth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[cfg(feature = "tls-review")]
pub(crate) fn secure(reader: impl Read, host: &str) -> io::Result<(Request, ServiceAuth)> {
    let mut auth = ServiceAuth::default();
    let request = parse_from(reader, host, None, None, Some(&mut auth))?;
    Ok((request, auth))
}

fn parse_from(
    reader: impl Read,
    authority: &str,
    session: Option<&str>,
    scope: Option<&str>,
    service: Option<&mut ServiceAuth>,
) -> io::Result<Request> {
    let secure = service.is_some();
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
    if secure {
        require(
            host.strip_suffix(":443")
                .unwrap_or(host)
                .eq_ignore_ascii_case(authority),
        )?;
        // Ignore only known, hop-local preferences. Never tunnel arbitrary
        // cookies, custom context headers, or client-selected destinations.
        for h in hs.iter() {
            require(matches!(
                h.name.to_ascii_lowercase().as_str(),
                "host"
                    | "accept"
                    | "accept-encoding"
                    | "user-agent"
                    | "authorization"
                    | "x-api-key"
                    | "anthropic-version"
                    | "content-type"
                    | "content-length"
                    | "transfer-encoding"
                    | "content-encoding"
                    | "origin"
                    | "connection"
                    | "upgrade"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
            ))?;
            field(hs, h.name)?;
        }
    } else {
        require(host == authority)?;
    }
    if let Some(origin) = field(hs, "Origin")? {
        let scheme = if secure { "https" } else { "http" };
        require(origin == format!("{scheme}://{host}"))?;
    }
    let get = req.method == Some("GET");
    let upgrading = (session.is_some() || secure) && get && path == crate::protocol::RESPONSES;
    if secure && !upgrading {
        require(field(hs, "Connection")?.is_none_or(|v| {
            v.eq_ignore_ascii_case("close") || v.eq_ignore_ascii_case("keep-alive")
        }))?;
        require(
            field(hs, "Sec-WebSocket-Key")?.is_none()
                && field(hs, "Sec-WebSocket-Version")?.is_none(),
        )?;
    }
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
    if let Some(service) = service {
        if let Some(token) = auth.or(api) {
            let (prefix, value) = if auth.is_some() {
                (
                    "Authorization: Bearer ",
                    token.strip_prefix("Bearer ").ok_or_else(invalid)?,
                )
            } else {
                ("X-API-Key: ", token)
            };
            require(
                (8..=4096).contains(&value.len())
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)),
            )?;
            service.0 = format!("{prefix}{value}\r\n");
        }
    } else if let Some(secret) = session {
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
    let body = match (
        field(hs, "Content-Length")?,
        field(hs, "Transfer-Encoding")?,
    ) {
        (Some(n), None) => sized(&mut r, n, MAX_BODY)?,
        (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => chunked(&mut r, MAX_BODY)?,
        _ => return Err(invalid()),
    };
    require(!body.is_empty() && r.buffer().is_empty())?;
    let body = if encoding.is_some() {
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
    upstream: TcpStream,
    request: Request,
    streaming: bool,
    started: &mut bool,
) -> io::Result<()> {
    let addr = upstream.peer_addr()?;
    forward_to(
        client,
        upstream,
        request,
        streaming,
        started,
        &addr.to_string(),
        &ServiceAuth::default(),
    )
}

pub(crate) fn forward_to(
    client: &mut impl Write,
    mut upstream: impl Read + Write,
    request: Request,
    streaming: bool,
    started: &mut bool,
    addr: &str,
    auth: &ServiceAuth,
) -> io::Result<()> {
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
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {mime}\r\n{version}{accept}Content-Length: {}\r\nConnection: close\r\n",
        request.path,
        request.body.len()
    );
    upstream.write_all(head.as_bytes())?;
    upstream.write_all(auth.0.as_bytes())?;
    upstream.write_all(b"\r\n")?;
    upstream.write_all(&request.body)?;
    upstream.flush()?;
    drop(request);
    let mut r = BufReader::new(upstream);
    let head = header(&mut r)?;
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut res = httparse::Response::new(&mut slots);
    require(res.parse(&head).map_err(|_| invalid())?.is_complete())?;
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
        (Some(size), None) => sized(&mut r, size, MAX_BODY)?,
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
