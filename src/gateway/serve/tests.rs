use super::*;
mod attribution;
mod content;
#[cfg(windows)]
mod dispatch;
mod guards;
mod identity;
mod maintenance;
#[cfg(windows)]
mod notice;
mod startup;
mod steering;
#[cfg(windows)]
mod tool_process;
use crate::gateway::{LocalGateway, upstream::Upstream};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use serde_json::json;
use std::{fs, path::PathBuf, sync::Mutex, thread};

const SAFE: &str = r#"{"model":"local-test","input":"explain a compiler warning"}"#;
const SECRET: &str = "sk-proj-SYNTHETIC00000000000000000";
pub(super) const LIMIT: Duration = Duration::from_secs(4);
const POLICY: &str = r#"{"phrases":["fixture-canary"]}"#;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReviewStage {
    Received,
    Inspected {
        accepted: bool,
    },
    #[cfg(windows)]
    RejectionFlushed,
}

pub(super) type ReviewProbe = mpsc::Sender<(ReviewStage, mpsc::Sender<()>)>;

impl Session {
    pub(super) fn checkpoint(&self, stage: ReviewStage) {
        if let Some(channel) = &self.review_probe {
            let (resume, wait) = mpsc::channel();
            channel.send((stage, resume)).unwrap();
            wait.recv_timeout(LIMIT)
                .expect("inspection observer did not resume");
        }
    }
}

pub(super) enum ReceiverProof {
    // Synthetic complete Responses submissions with no function attribution.
    Temporary,
    FilesOnly,
    FilesWithoutBoundary,
    // A dedicated operation and proof of a complete input are independent.
    Attributed(crate::gateway::coverage::Function),
    FullInput(crate::gateway::coverage::Function),
    Pinned(CertificateDer<'static>),
    Candidate,
}

struct SyntheticCaller;
impl Caller for SyntheticCaller {
    fn identify(_: &TcpStream) -> io::Result<Self> {
        Ok(Self)
    }
    fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
        socket.peer_addr().unwrap().ip().is_loopback() && image == std::env::current_exe().unwrap()
    }
}

struct Unknown;
impl Caller for Unknown {
    fn identify(_: &TcpStream) -> io::Result<Self> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn allows(&self, _: &TcpStream, _: &Path) -> bool {
        false
    }
}

struct Lab {
    folder: PathBuf,
    endpoint: Endpoint,
    receiver: TcpListener,
    identity: Receiver,
    events: Mutex<Vec<Event>>,
}

// rustls reports UnexpectedEof on a missing close_notify, both for a complete
// TCP stream and for a truncated last record. Track only the public TLS record
// lengths so the receiver cannot mistake the latter for a single delivery.
struct RecordBoundary<'a> {
    socket: &'a TcpStream,
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

impl Read for RecordBoundary<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Do not feed bytes after a close alert to rustls in the same read.
        // A subsequent TCP check must be able to see those bytes itself.
        let part = if self.remaining > 0 {
            self.remaining
        } else {
            self.header.len() - self.filled
        };
        let limit = buf.len().min(part);
        let n = self.socket.read(&mut buf[..limit])?;
        if n == 0 && !buf.is_empty() && (self.filled != 0 || self.remaining != 0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.remaining > 0 {
            self.remaining -= n;
        } else {
            self.header[self.filled..self.filled + n].copy_from_slice(&buf[..n]);
            self.filled += n;
            if self.filled == self.header.len() {
                self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                self.filled = 0;
            }
        }
        Ok(n)
    }
}

impl Write for RecordBoundary<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn get_socket(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpStream::connect_timeout(&addr, LIMIT)?;
    socket.set_read_timeout(Some(LIMIT))?;
    socket.set_write_timeout(Some(LIMIT))?;
    Ok(socket)
}

fn connect(
    addr: SocketAddr,
    receiver: &Receiver,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    connect_pinned(addr, &receiver.certificate)
}

// A direct control client knows its exact framed response. Consume it in
// full and close our write side, without waiting for the server to go first.
fn direct_control(lab: &Lab, frame: &str, expected: &[u8]) -> String {
    let mut client = connect(lab.receiver.local_addr().unwrap(), &lab.identity).unwrap();
    client.write_all(frame.as_bytes()).unwrap();
    client.flush().unwrap();
    let mut bytes = vec![0; expected.len()];
    client.read_exact(&mut bytes).unwrap();
    assert!(bytes == expected);
    client.conn.send_close_notify();
    client.flush().unwrap();
    String::from_utf8(bytes).unwrap()
}

fn connect_pinned(
    addr: SocketAddr,
    certificate: &CertificateDer<'static>,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(super::super::upstream::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut connection =
        ClientConnection::new(Arc::new(client), ServerName::try_from("127.0.0.1").unwrap())
            .unwrap();
    let mut socket = get_socket(addr)?;
    connection.complete_io(&mut socket)?;
    assert!(!connection.is_handshaking());
    Ok(StreamOwned::new(connection, socket))
}

impl Lab {
    fn new() -> Self {
        Self::with_listener(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
    }

    fn with_listener(listener: TcpListener) -> Self {
        Self::with_proof(listener, ReceiverProof::Temporary)
    }

    fn with_proof(listener: TcpListener, proof: ReceiverProof) -> Self {
        Self::with_protocols(listener, proof, &["responses"])
    }

    fn with_protocols(listener: TcpListener, proof: ReceiverProof, protocols: &[&str]) -> Self {
        Self::with_provider(
            listener,
            proof,
            protocols,
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            Receiver::new().unwrap(),
        )
    }

    fn with_provider(
        listener: TcpListener,
        proof: ReceiverProof,
        protocols: &[&str],
        receiver: TcpListener,
        identity: Receiver,
    ) -> Self {
        let port = receiver.local_addr().unwrap().port();
        let mut id = [0; 8];
        getrandom::fill(&mut id).unwrap();
        let folder =
            std::env::temp_dir().join(format!("gateway-lab-{:016x}", u64::from_ne_bytes(id)));
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("policy.json"), POLICY).unwrap();
        let file = folder.join("gateway.json");
        let cfg = json!({
            "schema":1, "policy":"policy.json",
            "upstreams":[{"id":"fixture","base_url":format!("https://api.example.invalid:{port}"),
                "protocols":protocols,"expires_at":4102444800u64}],
            "recipes":[{"id":"test","upstream":"fixture","image":std::env::current_exe().unwrap(),
                "candidate":{"schema":1,"application":"codex-cli","version":"0.0.1","function":"responses",
                "file":"config.toml","provider":"rustgateway","port":listener.local_addr().unwrap().port(),
                "backup":"original-keys","restore":"unchanged-only"}}]
        });
        fs::write(&file, cfg.to_string()).unwrap();
        let mut gateway = LocalGateway::load(&file, None).unwrap();
        assert!(!gateway.has_verified_route());
        let mut route = gateway.routes.pop().unwrap();
        // Only this test module can substitute a loopback-only transport.
        Arc::get_mut(&mut route.target).unwrap().transport =
            Upstream::for_test("api.example.invalid", port, identity.certificate.clone()).unwrap();
        let expected = Admission::Isolated {
            image: std::env::current_exe().unwrap(),
            authority: format!("api.example.invalid:{port}"),
            token: None,
            current: AtomicBool::new(true),
            fixture: None,
            proof,
        };
        let endpoint =
            Endpoint::listen(gateway.snapshot, route, expected, |_| Ok(listener)).unwrap();
        assert_eq!(
            endpoint.listener.local_addr().unwrap().ip(),
            Ipv4Addr::LOCALHOST
        );
        Self {
            folder,
            endpoint,
            receiver,
            identity,
            events: Mutex::default(),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.endpoint.listener.local_addr().unwrap()
    }

    fn frame(&self, path: &str, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr(),
            body.len()
        )
    }

    fn operate<C: Caller>(&self) -> io::Result<()> {
        let (socket, _) = self.endpoint.listener.accept()?;
        self.endpoint
            .session
            .handle::<C>(socket, &|event| self.events.lock().unwrap().push(event))
    }

    fn call(&self, frame: &str) -> String {
        self.call_as::<SyntheticCaller>(frame)
    }

    fn call_as<C: Caller>(&self, frame: &str) -> String {
        self.call_bytes_as::<C>(frame.as_bytes())
    }

    fn call_bytes_as<C: Caller>(&self, frame: &[u8]) -> String {
        thread::scope(|s| {
            let gateway = s.spawn(|| self.operate::<C>());
            let mut client = connect(self.addr(), &self.endpoint.session.receiver).unwrap();
            client.write_all(frame).unwrap();
            client.flush().unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).unwrap();
            gateway.join().unwrap().unwrap();
            assert!(!out.contains(SECRET) && !out.contains("fixture-canary"));
            out
        })
    }

    fn no_connection(&self) {
        self.receiver.set_nonblocking(true).unwrap();
        assert!(matches!(self.receiver.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        self.receiver.set_nonblocking(false).unwrap();
    }

    fn receive_once(&self, reply: &[u8]) -> String {
        let (request, actual) = self.receive_counted(reply, LIMIT).unwrap();
        assert_eq!(
            actual,
            request.len(),
            "unexpected extra upstream application bytes"
        );
        request
    }

    fn receive_counted(&self, reply: &[u8], wait: Duration) -> io::Result<(String, usize)> {
        self.receive_socket(self.accept_provider(), reply, wait)
    }

    fn receive_bytes_once(&self, reply: &[u8]) -> Vec<u8> {
        let (request, actual) =
            Self::receive_raw(&self.identity, self.accept_provider(), reply, LIMIT, || {}).unwrap();
        assert_eq!(
            request.len(),
            actual,
            "unexpected extra upstream application bytes"
        );
        request
    }

    fn accept_provider(&self) -> TcpStream {
        self.receiver.set_nonblocking(true).unwrap();
        let start = Instant::now();
        loop {
            match self.receiver.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < LIMIT => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(_) => panic!("expected exactly one authorized TLS connection"),
            }
        }
    }

    fn receive_socket(
        &self,
        socket: TcpStream,
        reply: &[u8],
        wait: Duration,
    ) -> io::Result<(String, usize)> {
        Self::receive_before_reply(&self.identity, socket, reply, wait, || {})
    }

    fn receive_before_reply(
        identity: &Receiver,
        socket: TcpStream,
        reply: &[u8],
        wait: Duration,
        after_request: impl FnOnce(),
    ) -> io::Result<(String, usize)> {
        let (bytes, actual) = Self::receive_raw(identity, socket, reply, wait, after_request)?;
        let request = String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok((request, actual))
    }

    fn receive_raw(
        identity: &Receiver,
        socket: TcpStream,
        reply: &[u8],
        wait: Duration,
        after_request: impl FnOnce(),
    ) -> io::Result<(Vec<u8>, usize)> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(LIMIT))?;
        socket.set_write_timeout(Some(LIMIT))?;
        let server = ServerConnection::new(identity.config.clone()).unwrap();
        let mut io = StreamOwned::new(
            server,
            RecordBoundary {
                socket: &socket,
                header: [0; 5],
                filled: 0,
                remaining: 0,
            },
        );
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            let mut one = [0; 1];
            io.read_exact(&mut one).unwrap();
            bytes.push(one[0]);
            assert!(bytes.len() <= crate::http::MAX_HEADER);
        }
        let n = std::str::from_utf8(&bytes)
            .map_err(|_| io::ErrorKind::InvalidData)?
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!(n <= crate::http::MAX_BODY);
        let mut request = bytes;
        let head = request.len();
        request.resize(head + n, 0);
        io.read_exact(&mut request[head..])?;
        after_request();
        // The complete, framed response (including any chunk terminator)
        // lets the sender close first. A trailing unsolicited close_notify
        // can race that close on Windows and reset the byte counter.
        io.conn.writer().write_all(reply)?;
        io.flush()?;

        // Count buffered and subsequent plaintext independently of the first
        // Content-Length. Never infer end-of-stream from a quiet interval.
        let deadline = Instant::now() + wait;
        let mut actual = request.len();
        let mut extra = [0; 8192];
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(io::ErrorKind::TimedOut)?;
            socket.set_read_timeout(Some(left))?;
            match io.read(&mut extra) {
                Ok(0) if socket.peek(&mut [0; 1])? == 0 => break,
                Ok(0) => return Err(io::ErrorKind::InvalidData.into()),
                Ok(n) => actual += n,
                // The gateway drops its single-use TCP connection after the
                // response instead of sending a TLS close_notify. Verify FIN.
                Err(e)
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        && socket.peek(&mut [0; 1])? == 0 =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok((request, actual))
    }

    // Accept a successful control or observe an early rejection without
    // assuming which occurred. Count every upstream byte before asserting.
    fn observe_delivery(
        &self,
        send: impl FnOnce() -> String + Send,
        check: impl Fn(&str),
    ) -> (String, Option<usize>) {
        let reply =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        thread::scope(|s| {
            let request = s.spawn(send);
            let end = Instant::now() + LIMIT;
            self.receiver.set_nonblocking(true).unwrap();
            let mut observed = None;
            loop {
                match self.receiver.accept() {
                    Ok((socket, _)) => {
                        let (bytes, total) = self.receive_socket(socket, reply, LIMIT).unwrap();
                        check(&bytes);
                        assert_eq!(total, bytes.len());
                        assert!(
                            observed.replace(total).is_none(),
                            "duplicate application data"
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if request.is_finished() {
                            break;
                        }
                        assert!(Instant::now() < end);
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => panic!("upstream observation unavailable"),
                }
            }
            let reply = request.join().unwrap();
            self.no_connection();
            (reply, observed)
        })
    }

    fn allowed_once(&self, body: &str) {
        thread::scope(|s| {
            let received = s.spawn(|| self.receive_once(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"));
            let response = self.call(&self.frame("/v1/responses", body));
            assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("{}"));
            let request = received.join().unwrap();
            assert!(request.ends_with(body));
            assert_eq!(request.matches(SECRET).count(), 1);
            assert!(request.contains(&format!(
                "Host: api.example.invalid:{}\r\n",
                self.receiver.local_addr().unwrap().port()
            )));
        });
        self.no_connection();
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for name in ["gateway.json", "policy.json"] {
            let _ = fs::remove_file(self.folder.join(name));
        }
        let _ = fs::remove_dir(&self.folder);
    }
}

#[test]
fn inspect_every_turn_before_dial_and_never_reuse_a_previous_release() {
    let lab = Lab::new();
    lab.allowed_once(SAFE);
    let tool = json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":format!("result {SECRET}")}]}).to_string();
    for _ in 0..2 {
        assert!(
            lab.call(&lab.frame("/v1/responses", &tool))
                .starts_with("HTTP/1.1 403 ")
        );
        lab.no_connection();
    }
    lab.allowed_once(&tool.replace(SECRET, "ordinary"));
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [
            Verdict::Sent,
            Verdict::Credential,
            Verdict::Credential,
            Verdict::Sent
        ]
    );
    assert!(!format!("{events:?}").contains(SECRET));
}

#[test]
fn incomplete_unknown_and_target_changes_never_connect() {
    let lab = Lab::new();
    for bad in [
        lab.frame("/v1/responses", "{}"),
        lab.frame(
            "/v1/responses",
            r#"{"model":"local-test","previous_response_id":"unknown","input":"continue"}"#,
        ),
        lab.frame("/v1/responses", SAFE)
            .replace(&lab.addr().to_string(), "another.example.invalid"),
        lab.frame("/v1/messages", SAFE),
        lab.frame("/v1/responses", SAFE)
            .replace("Content-Type:", "X-Target: other\r\nContent-Type:"),
    ] {
        assert!(lab.call(&bad).starts_with("HTTP/1.1 422 "));
        lab.no_connection();
    }
}

#[test]
fn policy_or_target_revocation_is_sticky_even_if_file_is_restored() {
    for file in ["policy.json", "gateway.json"] {
        let lab = Lab::new();
        let path = lab.folder.join(file);
        let previous = fs::read(&path).unwrap();
        let frame = lab.frame("/v1/responses", SAFE);
        let pin = &lab.endpoint.session.receiver.certificate;
        fs::write(&path, b"{}").unwrap();
        identity::stopped_before_data::<SyntheticCaller>(&lab, pin, &frame);
        fs::write(&path, previous).unwrap();
        identity::stopped_before_data::<SyntheticCaller>(&lab, pin, &frame);
        lab.no_connection();
    }
}

#[test]
fn untrusted_gateway_and_unknown_caller_cannot_receive_model_data() {
    let lab = Lab::new();
    let other = Receiver::new().unwrap();
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<SyntheticCaller>());
        assert!(connect(lab.addr(), &other).is_err());
        assert!(gateway.join().unwrap().is_err());
    });
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<Unknown>());
        assert!(connect(lab.addr(), &lab.endpoint.session.receiver).is_err());
        assert!(gateway.join().unwrap().is_err());
    });
    lab.no_connection();
    assert!(lab.events.lock().unwrap().is_empty());
    lab.allowed_once(SAFE);
}

#[test]
fn denial_is_visible_before_notification_and_close_never_resumes_the_request() {
    let lab = Lab::new();
    let (read, ack) = mpsc::sync_channel(1);
    thread::scope(|s| {
        let endpoint = &lab.endpoint;
        let gateway = s.spawn(move || {
            let (socket, _) = endpoint.listener.accept().unwrap();
            endpoint
                .session
                .handle::<SyntheticCaller>(socket, &|event| {
                    assert_eq!(event.verdict, Verdict::Privacy);
                    assert!(ack.recv_timeout(Duration::from_secs(2)).is_ok());
                })
                .unwrap();
        });
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        let body = r#"{"model":"local-test","input":"13800000001"}"#;
        client
            .write_all(lab.frame("/v1/responses", body).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let mut prefix = [0; 12];
        client.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 403");
        read.send(()).unwrap();
        gateway.join().unwrap();
    });
    lab.no_connection();
}

#[test]
fn unfinished_request_never_reaches_provider_and_pipelined_release_is_cancelled() {
    let lab = Lab::new();
    let frame = lab.frame("/v1/responses", SAFE);
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<SyntheticCaller>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client
            .write_all(&frame.as_bytes()[..frame.len() - 1])
            .unwrap();
        client.flush().unwrap();
        thread::sleep(Duration::from_millis(50));
        lab.no_connection();
        client
            .conn
            .writer()
            .write_all(&frame.as_bytes()[frame.len() - 1..])
            .unwrap();
        client.conn.send_close_notify();
        let mut records = Vec::new();
        while client.conn.wants_write() {
            client.conn.write_tls(&mut records).unwrap();
        }
        client.sock.write_all(&records).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        gateway.join().unwrap().unwrap();
        assert!(response.starts_with(b"HTTP/1.1 409 "));
        lab.no_connection();
    });
    let response = lab.call(&format!("{frame}{frame}"));
    assert!(response.starts_with("HTTP/1.1 422 "));
    lab.no_connection();
}

#[test]
fn provider_redirection_is_interrupted_once_then_the_next_submission_is_rechecked() {
    let lab = Lab::new();
    thread::scope(|s| {
        let upstream = s.spawn(|| lab.receive_once(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.example.invalid\r\nContent-Length: 0\r\n\r\n"));
        let response = lab.call(&lab.frame("/v1/responses", SAFE));
        assert!(response.starts_with("HTTP/1.1 502 ") && response.contains("delivery_interrupted"));
        assert!(!response.contains("other.example.invalid"));
        assert!(upstream.join().unwrap().ends_with(SAFE));
    });
    {
        let mut coverage = lab.endpoint.session.coverage.lock().unwrap();
        let observed = coverage.latest().unwrap().clone();
        assert_eq!(json!(observed)["complete"], true);
        assert!(!coverage.confirm(&observed, crate::gateway::coverage::Proof::DeliveredOnce));
    }
    lab.no_connection();
    let after = SAFE.replace("explain a compiler warning", "13800000001");
    assert!(
        lab.call(&lab.frame("/v1/responses", &after))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
}

#[test]
fn transfer_end_to_end_preserves_stream_delivery_and_drops_provider_headers() {
    let lab = Lab::new();
    thread::scope(|s| {
        let received = s.spawn(|| lab.receive_once(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nSet-Cookie: fixture-canary\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: A\n\n\r\n9\r\ndata: B\n\n\r\n0\r\n\r\n"));
        let body = r#"{"model":"local-test","input":"public","stream":true}"#;
        let response = lab.call(&lab.frame("/v1/responses", body));
        assert!(response.starts_with("HTTP/1.1 200 ") && response.contains("text/event-stream"));
        assert!(response.contains("data: A\n\n") && response.contains("data: B\n\n"));
        assert!(response.ends_with("0\r\n\r\n") && !response.contains("Set-Cookie"));
        let request = received.join().unwrap();
        assert!(request.contains("Accept: text/event-stream\r\n") && request.ends_with(body));
    });
    lab.no_connection();
}

#[cfg(windows)]
#[test]
fn native_windows_identity_rechecked_for_each_reviewed_tls_request() {
    let mut lab = Lab::new();
    thread::scope(|s| {
        let sent = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        let response = lab.call_as::<NativePeer>(&lab.frame("/v1/responses", SAFE));
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(sent.join().unwrap().ends_with(SAFE));
    });
    let blocked = SAFE.replace("explain a compiler warning", "13800000001");
    let response = lab.call_as::<NativePeer>(&lab.frame("/v1/responses", &blocked));
    assert!(response.starts_with("HTTP/1.1 403 "));
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    lab.no_connection();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    session.route.image.set_file_name("unlisted.exe");
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<NativePeer>());
        assert!(connect(lab.addr(), &lab.endpoint.session.receiver).is_err());
        assert!(gateway.join().unwrap().is_err());
    });
    lab.no_connection();
    assert_eq!(lab.events.lock().unwrap().len(), 2);
}
