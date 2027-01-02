//! Synthetic client identity and lifecycle controls. No installed application
//! or machine trust store participates in these tests.
use super::*;
use std::io::BufRead;
use std::process::{Command, Stdio};

mod admission;
pub(super) use admission::{Trace, pinned_exchange, refuses_hello, stopped_before_data};
mod evidence;
mod partial;
mod restart;
mod stream;
use evidence::Evidence;

const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
const CHILD: &str = "RUSTGATEWAY_TEST_REPLACED_LISTENER";

pub(super) fn pinned_client(pin: &CertificateDer<'static>, name: &'static str) -> ClientConnection {
    let mut roots = RootCertStore::empty();
    roots.add(pin.clone()).unwrap();
    let mut config = ClientConfig::builder_with_provider(upstream::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_early_data = false;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    ClientConnection::new(Arc::new(config), ServerName::try_from(name).unwrap()).unwrap()
}

// Queue the whole synthetic request before trying the connection. The client
// must authenticate the recipient before rustls releases any application data.
fn submit(
    addr: SocketAddr,
    pin: &CertificateDer<'static>,
    frame: impl AsRef<[u8]>,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut client = pinned_client(pin, "127.0.0.1");
    client.writer().write_all(frame.as_ref())?;
    let mut socket = get_socket(addr)?;
    client.complete_io(&mut socket)?;
    let mut tls = StreamOwned::new(client, socket);
    tls.flush()?;
    Ok(tls)
}

fn empty(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    listener.set_nonblocking(false).unwrap();
}

pub(super) fn accept_bounded(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + LIMIT;
    let socket = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("expected a loopback handshake: {:?}", e.kind()),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket.set_write_timeout(Some(LIMIT)).unwrap();
    socket
}

#[test]
fn receiver_counter_detects_a_complete_credential_and_prompt() {
    let lab = Lab::new();
    let receiver = &lab.endpoint.session.receiver;
    let frame = lab.frame("/v1/responses", SAFE);
    assert!(frame.contains(SECRET) && frame.ends_with(SAFE));
    thread::scope(|s| {
        let observed = s.spawn(|| evidence::local(&lab.endpoint.listener, receiver));
        let mut client = submit(lab.addr(), &receiver.certificate, &frame).unwrap();
        client.conn.send_close_notify();
        client.flush().unwrap();
        client.sock.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(
            observed.join().unwrap().unwrap(),
            Evidence::Closed(frame.len())
        );
    });
    lab.no_connection();
}

#[derive(Clone, Copy, PartialEq)]
enum SubmissionCount {
    Once,
    Twice,
    AfterReply,
    HoldOpen,
    InterruptedTail,
    OpenAfterClose,
    BytesAfterClose,
}

// This client sends deliberate duplicates directly to the isolated provider
// fixture, never through the production gateway. The fixture must count them.
fn measured_delivery(mode: SubmissionCount) -> io::Result<(usize, usize)> {
    let lab = Lab::new();
    let addr = lab.receiver.local_addr().unwrap();
    let frame = lab
        .frame("/v1/responses", SAFE)
        .replace(&lab.addr().to_string(), &addr.to_string());
    let wait = if matches!(
        mode,
        SubmissionCount::HoldOpen | SubmissionCount::OpenAfterClose
    ) {
        Duration::from_millis(100)
    } else {
        LIMIT
    };
    thread::scope(|scope| {
        let observer = scope.spawn(|| lab.receive_counted(OK, wait));
        let mut sender = connect(addr, &lab.identity).unwrap();
        sender.conn.writer().write_all(frame.as_bytes()).unwrap();
        if mode == SubmissionCount::Twice {
            sender.conn.writer().write_all(frame.as_bytes()).unwrap();
        }
        sender.flush().unwrap();
        let mut response = [0; OK.len()];
        sender.read_exact(&mut response).unwrap();
        assert_eq!(response, OK);
        if mode == SubmissionCount::AfterReply {
            sender.write_all(frame.as_bytes()).unwrap();
            sender.flush().unwrap();
        }
        if mode == SubmissionCount::InterruptedTail {
            let mut pending = Vec::new();
            sender.conn.writer().write_all(frame.as_bytes()).unwrap();
            while sender.conn.wants_write() {
                assert!(sender.conn.write_tls(&mut pending).unwrap() > 0);
            }
            sender
                .sock
                .write_all(&pending[..pending.len() - 1])
                .unwrap();
            sender.sock.shutdown(std::net::Shutdown::Write).unwrap();
        } else if mode != SubmissionCount::HoldOpen {
            sender.conn.send_close_notify();
            let mut final_record = Vec::new();
            while sender.conn.wants_write() {
                assert!(sender.conn.write_tls(&mut final_record).unwrap() > 0);
            }
            if mode == SubmissionCount::BytesAfterClose {
                final_record.extend_from_slice(&[23, 3, 3, 0, 16, 0]);
            }
            sender.sock.write_all(&final_record).unwrap();
            // The extra-byte control must be rejected by the receiver's
            // peek, without needing a FIN. Its deliberate close with unread
            // data can reset the Windows sender before shutdown(Write).
            if !matches!(
                mode,
                SubmissionCount::OpenAfterClose | SubmissionCount::BytesAfterClose
            ) {
                sender.sock.shutdown(std::net::Shutdown::Write).unwrap();
            }
        }
        let (first, received) = observer.join().unwrap()?;
        assert!(first == frame);
        Ok((frame.len(), received))
    })
}

#[test]
fn independent_provider_counts_a_single_delivery() {
    let (bytes, received) = measured_delivery(SubmissionCount::Once).unwrap();
    assert_eq!(received, bytes);
}

#[test]
fn a_framed_response_does_not_hide_a_record_after_the_tls_close() {
    assert_eq!(
        measured_delivery(SubmissionCount::BytesAfterClose)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_framed_response_requires_transport_completion_even_after_tls_close() {
    assert!(matches!(
        measured_delivery(SubmissionCount::OpenAfterClose)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
}

#[test]
fn framed_provider_does_not_queue_extra_tls_records_while_awaiting_end_of_request() {
    let lab = Lab::new();
    let frame = lab.frame("/v1/responses", SAFE);
    thread::scope(|scope| {
        let observer = scope.spawn(|| lab.receive_counted(OK, LIMIT));
        let mut client = connect(lab.receiver.local_addr().unwrap(), &lab.identity).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut response = [0; OK.len()];
        client.read_exact(&mut response).unwrap();
        assert_eq!(response, OK);
        // A framed HTTP client is entitled to close at this point. A queued
        // but unread TLS alert can cause an abortive close on Windows.
        client
            .sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let extra = client.read(&mut [0; 1]);
        drop(client);
        let (request, count) = observer.join().unwrap().unwrap();
        assert!(request == frame && count == frame.len());
        assert!(
            matches!(extra, Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
        );
    });
}

#[test]
fn independent_provider_detects_a_replay_already_in_the_tls_buffer() {
    let (bytes, received) = measured_delivery(SubmissionCount::Twice).unwrap();
    assert_eq!(received, 2 * bytes);
}

#[test]
fn independent_provider_detects_a_replay_after_its_reply() {
    let (bytes, received) = measured_delivery(SubmissionCount::AfterReply).unwrap();
    assert_eq!(received, 2 * bytes);
}

#[test]
fn an_open_connection_is_not_proof_of_no_more_data() {
    let error = measured_delivery(SubmissionCount::HoldOpen).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
}

#[test]
fn a_partial_record_at_eof_is_not_proof_of_no_more_data() {
    let error = measured_delivery(SubmissionCount::InterruptedTail).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

fn permitted_once(lab: &Lab, body: &str) {
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<SyntheticCaller>());
        let provider = s.spawn(|| lab.receive_once(OK));
        let frame = lab.frame("/v1/responses", body);
        let mut client = submit(
            lab.addr(),
            &lab.endpoint.session.receiver.certificate,
            &frame,
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("{}"));
        gateway.join().unwrap().unwrap();
        let actual = provider.join().unwrap();
        assert!(actual.ends_with(body));
        assert_eq!(actual.matches(SECRET).count(), 1);
    });
    empty(&lab.endpoint.listener);
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Sent);
}

pub(super) fn wrong_recipient(
    listener: &TcpListener,
    recipient: &Receiver,
    pin: &CertificateDer<'static>,
    frame: impl AsRef<[u8]>,
) {
    expect_certificate_refusal(listener, recipient, || {
        submit(listener.local_addr().unwrap(), pin, frame)
    });
}

pub(super) fn expect_certificate_refusal<T>(
    listener: &TcpListener,
    recipient: &Receiver,
    attempt: impl FnOnce() -> io::Result<T>,
) {
    thread::scope(|s| {
        let observed = s.spawn(|| evidence::local(listener, recipient));
        let expected = attempt()
            .err()
            .as_ref()
            .and_then(evidence::certificate_alert)
            .expect("pinned client did not reject the peer certificate");
        assert_eq!(
            observed.join().unwrap().unwrap(),
            Evidence::HandshakeAlert(expected)
        );
    });
}

// Keep the address, gateway route and trust root fixed. Only the independently
// operated provider changes identity, then restores it for a fresh control.
pub(super) fn wrong_provider(lab: &mut Lab, send: impl FnOnce(&Lab) -> String) -> String {
    let original = std::mem::replace(&mut lab.identity, Receiver::new().unwrap());
    let expected = evidence::provider_control(
        &lab.identity,
        &original.certificate,
        evidence::CertificateFailure::UntrustedRoot,
    );
    let reply = thread::scope(|scope| {
        let observed = scope.spawn(|| evidence::provider(lab, || Ok(())));
        let reply = send(lab);
        assert_eq!(observed.join().unwrap().unwrap(), expected);
        reply
    });
    lab.no_connection();
    lab.identity = original;
    reply
}

// This test's own executable serves as the replacement process. Its only
// input is a loopback port on stdin. It exits after a single bounded attempt.
fn foreign_process(addr: SocketAddr, pin: &CertificateDer<'static>, frame: &str) {
    let test = concat!(
        module_path!(),
        "::same_port_stop_replacement_and_restart_require_a_fresh_pin"
    );
    let mut command = Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    command.env_clear();
    #[cfg(windows)]
    command.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    let mut child = command
        .args(["--exact", test.split_once("::").unwrap().1, "--nocapture"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&addr.port().to_le_bytes())
        .unwrap();
    let mut lines = io::BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = lines.by_ref().any(|line| line.unwrap() == "fixture-ready");
    let expected = if ready {
        submit(addr, pin, frame)
            .err()
            .as_ref()
            .and_then(evidence::certificate_alert)
    } else {
        None
    };
    let observed = lines.any(|line| {
        let line = line.unwrap();
        expected.is_some_and(|alert| line == format!("fixture-handshake-alert={}", u8::from(alert)))
    });
    assert!(child.wait().unwrap().success());
    assert!(ready && expected.is_some() && observed);
}

#[test]
fn same_port_stop_replacement_and_restart_require_a_fresh_pin() {
    if std::env::var_os(CHILD).is_some() {
        let mut port = [0; 2];
        io::stdin().read_exact(&mut port).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, u16::from_le_bytes(port))).unwrap();
        let replacement = Receiver::new().unwrap();
        println!("\nfixture-ready");
        io::stdout().flush().unwrap();
        let Evidence::HandshakeAlert(alert) = evidence::local(&listener, &replacement).unwrap()
        else {
            panic!("missing rejection during certificate verification");
        };
        println!("fixture-handshake-alert={}", u8::from(alert));
        return;
    }
    let first = Lab::new();
    let addr = first.addr();
    let original = first.endpoint.session.receiver.certificate.clone();
    let provider = first.receiver.try_clone().unwrap();
    let frame = first.frame("/v1/responses", SAFE);
    permitted_once(&first, SAFE);
    drop(ServiceLifetime(first.endpoint.session.snapshot.clone()));
    drop(first);

    // No listener: a complete queued request cannot leave via the provider.
    assert!(
        submit(addr, &original, &frame)
            .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused)
    );
    empty(&provider);

    foreign_process(addr, &original, &frame);
    empty(&provider);
    {
        // A separate valid loopback identity stands in for another session.
        let listener = TcpListener::bind(addr).unwrap();
        wrong_recipient(&listener, &Receiver::new().unwrap(), &original, &frame);
    }
    empty(&provider);

    let same_port = TcpListener::bind(addr).unwrap();
    let restarted = Lab::with_listener(same_port);
    assert_eq!(restarted.addr(), addr);
    wrong_recipient(
        &restarted.endpoint.listener,
        &restarted.endpoint.session.receiver,
        &original,
        &frame,
    );
    restarted.no_connection();
    assert!(restarted.events.lock().unwrap().is_empty());
    permitted_once(
        &restarted,
        &SAFE.replace("compiler warning", "new diagnostic"),
    );
    empty(&provider);
}

#[test]
fn concurrent_callers_cannot_borrow_the_other_connections_release() {
    use std::sync::Barrier;
    let lab = Lab::new();
    let (tx, rx) = mpsc::channel();
    let serve = || {
        let socket = accept_bounded(&lab.endpoint.listener);
        let caller = socket.peer_addr().unwrap();
        lab.endpoint
            .session
            .handle::<SyntheticCaller>(socket, &|event| {
                tx.send((caller, event.verdict)).unwrap();
            })
            .unwrap();
    };
    let start = Barrier::new(2);
    let send = |mut client: StreamOwned<ClientConnection, TcpStream>, frame: String| {
        start.wait();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        reply
    };
    let ordinary = lab.frame("/v1/responses", SAFE);
    let sensitive = lab
        .frame(
            "/v1/responses",
            &SAFE.replace("compiler warning", "13800000001"),
        )
        .replacen(SECRET, "second-synthetic-token", 1);
    thread::scope(|scope| {
        scope.spawn(serve);
        scope.spawn(serve);
        let provider = scope.spawn(|| lab.receive_once(OK));
        let allowed = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        let denied = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        let a = allowed.sock.local_addr().unwrap();
        let b = denied.sock.local_addr().unwrap();
        assert_ne!(a, b);
        let submitted = scope.spawn(|| send(allowed, ordinary));
        let blocked = send(denied, sensitive);
        assert!(submitted.join().unwrap().starts_with("HTTP/1.1 200 "));
        assert!(blocked.starts_with("HTTP/1.1 403 "));
        let received = provider.join().unwrap();
        assert!(received.ends_with(SAFE) && received.matches(SECRET).count() == 1);
        for marker in ["13800000001", "second-synthetic-token"] {
            assert!(!received.contains(marker) && !blocked.contains(marker));
        }
        let observed = [
            rx.recv_timeout(LIMIT).unwrap(),
            rx.recv_timeout(LIMIT).unwrap(),
        ];
        assert!(observed.contains(&(a, Verdict::Sent)));
        assert!(observed.contains(&(b, Verdict::Privacy)));
    });
    assert!(rx.try_recv().is_err());
    lab.no_connection();
    empty(&lab.endpoint.listener);
}

#[test]
fn expired_target_does_not_accept_a_second_turn_over_old_or_new_connections() {
    let mut lab = Lab::new();
    let frame = lab
        .frame("/v1/responses", SAFE)
        .replace("Connection: close", "Connection: keep-alive");
    let mut client = thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<SyntheticCaller>());
        let provider = s.spawn(|| lab.receive_once(OK));
        let mut client = submit(
            lab.addr(),
            &lab.endpoint.session.receiver.certificate,
            &frame,
        )
        .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 ") && response.contains("Connection: close"));
        gateway.join().unwrap().unwrap();
        assert!(provider.join().unwrap().ends_with(SAFE));
        client
    });
    lab.no_connection();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    Arc::get_mut(&mut session.route.target)
        .unwrap()
        .expire_after(Duration::ZERO);
    assert!(!session.route.target.current());
    let next = lab.frame(
        "/v1/responses",
        &SAFE.replace("compiler warning", "another diagnostic"),
    );
    // A write to a closed TCP stream may be accepted by the local kernel.
    // Require EOF or a connection error, no second reply and no second delivery.
    let mut reply = [0; 1];
    let second = client
        .write_all(next.as_bytes())
        .and_then(|()| client.flush())
        .and_then(|()| client.read(&mut reply));
    assert!(
        matches!(second, Ok(0))
            || second.is_err_and(|e| matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
            ))
    );
    assert_eq!(lab.events.lock().unwrap().len(), 1);
    lab.no_connection();
    stopped_before_data::<SyntheticCaller>(&lab, &lab.endpoint.session.receiver.certificate, &next);
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [Verdict::Sent]
    );
}

#[test]
fn caller_changes_after_client_hello_stop_delivery_without_a_disconnect_or_replay() {
    use std::sync::atomic::AtomicUsize;

    // This caller and its synthetic login generations are private to this test.
    // The client socket, gateway certificate, provider and policy stay live.
    static LOGIN: AtomicUsize = AtomicUsize::new(0);
    static RECHECKED: AtomicBool = AtomicBool::new(false);
    struct BoundCaller(SyntheticCaller, usize);
    impl Caller for BoundCaller {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            Ok(Self(
                SyntheticCaller::identify(socket)?,
                LOGIN.load(Ordering::Acquire),
            ))
        }

        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            if !self.0.allows(socket, image) {
                return false;
            }
            if self.1 != LOGIN.load(Ordering::Acquire) {
                RECHECKED.store(true, Ordering::Release);
                return false;
            }
            true
        }
    }

    let mut lab = Lab::new();
    let (probe, stages) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = Some(probe);
    let reviewed = |accepted| {
        let (stage, resume) = stages.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, ReviewStage::Received);
        lab.no_connection();
        resume.send(()).unwrap();
        let (stage, release) = stages.recv_timeout(LIMIT).unwrap();
        assert_eq!(stage, ReviewStage::Inspected { accepted });
        lab.no_connection();
        release
    };

    let prior = SAFE.replace("compiler warning", "pending diagnostic");
    let token = "SyntheticPriorLoginToken";
    let pending = lab.frame("/v1/responses", &prior).replace(SECRET, token);
    thread::scope(|s| {
        let client = s.spawn(|| lab.call_as::<BoundCaller>(&pending));
        let release = reviewed(true);
        let upstream = s.spawn(|| {
            evidence::provider(&lab, || {
                // The provider has checked ClientHello, SNI and ALPN, but
                // has not yet sent its handshake flight to the gateway.
                assert!(!RECHECKED.load(Ordering::Acquire));
                LOGIN.fetch_add(1, Ordering::AcqRel);
                Ok(())
            })
        });
        release.send(()).unwrap();
        assert_eq!(
            upstream.join().unwrap().unwrap(),
            Evidence::StoppedAfterHello
        );
        // The client waits for an authenticated close. Sending even an HTTP
        // rejection to the now unowned connection would violate isolation.
        assert!(client.join().unwrap().is_empty());
    });
    assert!(RECHECKED.load(Ordering::Acquire));
    assert!(lab.events.lock().unwrap().is_empty());
    let coverage = &lab.endpoint.session.coverage;
    assert!(coverage.lock().unwrap().latest().is_none());
    empty(&lab.endpoint.listener);
    lab.no_connection();

    // A new login must perform a fresh review. Neither the old prompt nor
    // its credential may ride along with the next successful submission.
    LOGIN.fetch_add(1, Ordering::AcqRel);
    thread::scope(|s| {
        let client = s.spawn(|| lab.call_as::<BoundCaller>(&lab.frame("/v1/responses", SAFE)));
        let release = reviewed(true);
        let upstream = s.spawn(|| lab.receive_once(OK));
        release.send(()).unwrap();
        assert!(client.join().unwrap().starts_with("HTTP/1.1 200 "));
        let received = upstream.join().unwrap();
        let (headers, body) = received.split_once("\r\n\r\n").unwrap();
        assert!(body == SAFE && headers.matches(SECRET).count() == 1);
        assert!(!received.contains(&prior) && !received.contains(token));
    });
    lab.no_connection();
    assert_eq!(json!(coverage.lock().unwrap().latest())["count"], 1);
    let risk = SAFE.replace("compiler warning", "13800000001");
    thread::scope(|s| {
        let client = s.spawn(|| lab.call_as::<BoundCaller>(&lab.frame("/v1/responses", &risk)));
        reviewed(false).send(()).unwrap();
        let response = client.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 403 ") && !response.contains("13800000001"));
    });
    empty(&lab.endpoint.listener);
    lab.no_connection();
    assert_eq!(json!(coverage.lock().unwrap().latest())["count"], 2);
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [Verdict::Sent, Verdict::Privacy]
    );
}

// These fixtures send one small request in a single application write. A
// receiver can finish reading it before the gateway has permission to read a
// reply. Synchronize on the chosen boundary instead of racing a closed socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeliveryPoint {
    RequestWritten,
    ReplyReadAuthorized,
}

pub(super) fn pause_delivery(
    lab: &mut Lab,
    point: DeliveryPoint,
) -> mpsc::Receiver<(usize, mpsc::Sender<()>)> {
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let transport = &mut Arc::get_mut(&mut session.route.target).unwrap().transport;
    let (probe, paused) = mpsc::channel();
    match point {
        DeliveryPoint::RequestWritten => transport.first_part = Some(probe),
        DeliveryPoint::ReplyReadAuthorized => transport.next_read = Some(probe),
    }
    paused
}

#[test]
fn caller_loss_after_confirmed_delivery_withholds_the_reply_and_never_replays() {
    static NEXT_LOGIN: AtomicBool = AtomicBool::new(false);
    static LOST_OWNER: AtomicBool = AtomicBool::new(false);
    struct LoginCaller(SyntheticCaller, bool);
    impl Caller for LoginCaller {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            Ok(Self(
                SyntheticCaller::identify(socket)?,
                NEXT_LOGIN.load(Ordering::Acquire),
            ))
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            if !self.0.allows(socket, image) {
                return false;
            }
            if self.1 != NEXT_LOGIN.load(Ordering::Acquire) {
                LOST_OWNER.store(true, Ordering::Release);
                return false;
            }
            true
        }
    }

    let mut lab = Lab::new();
    let gate = pause_delivery(&mut lab, DeliveryPoint::ReplyReadAuthorized);
    let session = &lab.endpoint.session;
    let original = SAFE.replace("compiler warning", "prior diagnostic");
    let token = "SyntheticDeliveredToken";
    let request = lab.frame("/v1/responses", &original).replace(SECRET, token);
    let payload = r#"{"result":"prior login only"}"#;
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    thread::scope(|s| {
        let client = s.spawn(|| lab.call_as::<LoginCaller>(&request));
        let socket = accept_bounded(&lab.receiver);
        // The receiver has read exactly Content-Length before this callback.
        // Change only ownership, leaving the caller connected for the reply.
        let (received, bytes) =
            Lab::receive_before_reply(&lab.identity, socket, reply.as_bytes(), LIMIT, || {
                let (_, resume) = gate.recv_timeout(LIMIT).unwrap();
                drop(gate);
                assert!(session.snapshot.current() && session.route.target.current());
                assert!(session.admission.current() && !client.is_finished());
                assert!(lab.events.lock().unwrap().is_empty());
                assert!(!NEXT_LOGIN.swap(true, Ordering::AcqRel));
                resume.send(()).unwrap();
            })
            .unwrap();
        let (headers, body) = received.split_once("\r\n\r\n").unwrap();
        assert!(body == original && headers.matches(token).count() == 1);
        assert_eq!(bytes, received.len());
        assert!(bytes > 0, "missing proof of prior delivery");
        assert!(client.join().unwrap().is_empty());
    });
    assert!(LOST_OWNER.load(Ordering::Acquire));
    assert!(session.snapshot.current() && session.route.target.current());
    assert!(session.admission.current());
    assert!(lab.events.lock().unwrap().is_empty());
    assert!(session.coverage.lock().unwrap().latest().is_none());
    empty(&lab.endpoint.listener);
    lab.no_connection();

    // The new login receives only its own response to a fresh request.
    thread::scope(|s| {
        let provider = s.spawn(|| lab.receive_once(OK));
        let response = lab.call_as::<LoginCaller>(&lab.frame("/v1/responses", SAFE));
        assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("\r\n\r\n{}"));
        assert!(!response.contains(payload));
        let received = provider.join().unwrap();
        let (headers, body) = received.split_once("\r\n\r\n").unwrap();
        assert!(body == SAFE && headers.matches(SECRET).count() == 1);
        assert!(!received.contains(token));
    });
    empty(&lab.endpoint.listener);
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Sent);
    assert_eq!(json!(session.coverage.lock().unwrap().latest())["count"], 1);
}

#[test]
fn replacing_trust_inputs_at_upstream_client_hello_stops_all_application_bytes() {
    for (file, old, new) in [
        ("policy.json", "fixture-canary", "fixture-update"),
        ("gateway.json", "api.example.invalid", "alt.example.invalid"),
    ] {
        let lab = Lab::new();
        let path = lab.folder.join(file);
        let original = fs::read_to_string(&path).unwrap();
        let changed = original.replace(old, new);
        assert_ne!(changed, original);
        assert_eq!(changed.len(), original.len());
        let frame = lab.frame("/v1/responses", SAFE);
        thread::scope(|s| {
            let upstream = s.spawn(|| evidence::provider(&lab, || fs::write(&path, &changed)));
            assert!(lab.call(&frame).starts_with("HTTP/1.1 503 "));
            assert_eq!(
                upstream.join().unwrap().unwrap(),
                Evidence::StoppedAfterHello
            );
        });
        {
            let row = lab.endpoint.session.coverage.lock().unwrap();
            assert_eq!(json!(row.latest())["complete"], true);
            assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
        }
        fs::write(path, original).unwrap();
        stopped_before_data::<SyntheticCaller>(
            &lab,
            &lab.endpoint.session.receiver.certificate,
            &frame,
        );
        assert!(lab.endpoint.session.snapshot.revoked());
        lab.no_connection();
        let events = lab.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert!(events.iter().all(|e| e.verdict == Verdict::Unavailable));
    }
}

#[test]
fn a_handshake_completed_before_revocation_is_not_permission_to_send() {
    let lab = Lab::new();
    thread::scope(|scope| {
        let gateway = scope.spawn(|| lab.operate::<SyntheticCaller>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        assert!(lab.endpoint.session.snapshot.current());
        lab.endpoint.session.snapshot.revoke();
        client
            .write_all(lab.frame("/v1/responses", SAFE).as_bytes())
            .unwrap();
        client.flush().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 503 "));
        assert!(!response.contains(SECRET) && !response.contains(SAFE));
        gateway.join().unwrap().unwrap();
    });
    lab.no_connection();
    let row = lab.endpoint.session.coverage.lock().unwrap();
    assert_eq!(json!(row.latest())["complete"], false);
    assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Unavailable);
}
