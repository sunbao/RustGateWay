use super::*;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn accepts_a_named_tls_peer_only() {
    assert!(Upstream::new("api.example.invalid", 443).is_ok());
    assert!(Upstream::new("api.example.invalid", 0).is_err());
    for host in [
        "",
        "127.0.0.1",
        "::1",
        "[::1]",
        "127.1",
        "2130706433",
        "0x7f000001",
        "api.example.invalid:443",
        "https://api.example.invalid",
        "api.example.invalid.",
        "foo..invalid",
        "name@foo.invalid",
        "api.invalid\r\nX-Other: x",
    ] {
        assert!(Upstream::new(host, 443).is_err(), "accepted {host:?}");
    }
}

const LIMIT: Duration = Duration::from_secs(5);
const JSON: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: discarded\r\nX-Untrusted: discarded\r\nContent-Length: 2\r\n\r\n{}";

struct Site {
    listener: TcpListener,
    cert: CertificateDer<'static>,
    config: Arc<ServerConfig>,
}

impl Site {
    fn new() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert = pair.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            listener,
            cert,
            config: Arc::new(config),
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    fn upstream(&self) -> Upstream {
        Upstream::for_test("localhost", self.port(), self.cert.clone()).unwrap()
    }

    fn request(&self) -> Vec<u8> {
        format!("POST /v1/responses HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer synthetic-test\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}", self.port()).into_bytes()
    }

    fn accept(&self) -> StreamOwned<ServerConnection, TcpStream> {
        let end = Instant::now() + LIMIT;
        let stream = loop {
            match self.listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("expected one local connection ({:?})", e.kind()),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        stream.set_write_timeout(Some(LIMIT)).unwrap();
        StreamOwned::new(ServerConnection::new(self.config.clone()).unwrap(), stream)
    }

    fn no_other_connection(&self) {
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    fn receive(&self) -> StreamOwned<ServerConnection, TcpStream> {
        let mut tls = self.accept();
        let expected = self.request();
        let mut received = vec![0; expected.len()];
        tls.read_exact(&mut received).unwrap();
        assert!(received == expected);
        assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
        tls
    }

    fn exchange(&self, reply: &[u8]) -> (io::Result<()>, bool, Vec<u8>) {
        let mut output = vec![];
        let mut started = false;
        let result = thread::scope(|s| {
            s.spawn(|| {
                let mut tls = self.receive();
                tls.write_all(reply).unwrap();
                tls.flush().unwrap();
            });
            self.upstream().send(
                Zeroizing::new(self.request()),
                &mut output,
                &mut started,
                || Ok(()),
            )
        });
        self.no_other_connection();
        (result, started, output)
    }
}

#[test]
fn one_exact_http11_request_and_only_safe_response_headers() {
    let (result, started, response) = Site::new().exchange(JSON);
    result.unwrap();
    assert!(started);
    let response = std::str::from_utf8(&response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "));
    assert!(response.ends_with("\r\n\r\n{}"));
    assert!(!response.contains("discarded"));
}

#[test]
fn untrusted_root_or_wrong_name_writes_no_application_data() {
    // A TLS library error can also originate on this machine. The same
    // InvalidData wrapper must not turn local failures into peer failures.
    for local in [
        rustls::Error::FailedToGetCurrentTime,
        rustls::Error::FailedToGetRandomBytes,
        rustls::Error::General("local fixture".into()),
    ] {
        let error = io::Error::new(io::ErrorKind::InvalidData, local);
        assert!(!unreachable(&connection_failure(error)));
    }
    let peer = Site::new();
    let wrong = Site::new();
    for upstream in [
        Upstream::for_test("localhost", peer.port(), wrong.cert).unwrap(),
        Upstream::for_test("other.invalid", peer.port(), peer.cert.clone()).unwrap(),
    ] {
        let mut output = vec![];
        let mut started = false;
        let request = String::from_utf8(peer.request())
            .unwrap()
            .replace("localhost", &upstream.host);
        let error = thread::scope(|s| {
            s.spawn(|| {
                let mut tls = peer.accept();
                assert!(tls.read(&mut [0; 1]).is_err());
            });
            upstream
                .send(
                    Zeroizing::new(request.into_bytes()),
                    &mut output,
                    &mut started,
                    || Ok(()),
                )
                .unwrap_err()
        });
        assert!(!may_have_sent(&error));
        assert!(unreachable(&error));
        assert!(!started && output.is_empty());
        assert!(!format!("{error:?}").contains("other.invalid"));
        peer.no_other_connection();
    }
}

#[test]
fn redirect_or_interruption_never_replays_or_echoes_upstream_errors() {
    let redirect_target = Site::new();
    let redirect = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://localhost:{}/secret-path\r\nContent-Length: 0\r\n\r\n",
        redirect_target.port()
    );
    for reply in [
        redirect.as_bytes(),
        b"HTTP/1.1 500 secret-path\r\nContent-Length: 11\r\n\r\nsecret-path",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{",
        b"",
    ] {
        let (result, started, response) = Site::new().exchange(reply);
        let error = result.unwrap_err();
        assert!(may_have_sent(&error));
        assert!(!unreachable(&error));
        assert!(!format!("{error:?}").contains("secret-path"));
        assert!(!started && response.is_empty());
        redirect_target.no_other_connection();
    }
}

#[test]
fn cancellation_or_wrong_authority_or_more_than_one_request_never_connects() {
    let peer = Site::new();
    let upstream = peer.upstream();
    let original = String::from_utf8(peer.request()).unwrap();
    for request in [
        original.replace("localhost", "wrong.invalid"),
        original.replace("Host:", "Host: wrong.invalid\r\nHost:"),
        original.replace("POST /", "POST https://wrong.invalid/"),
        original.replace(
            "Content-Length:",
            "Transfer-Encoding: chunked\r\nContent-Length:",
        ),
        original.repeat(2),
    ] {
        let error = upstream
            .send(
                Zeroizing::new(request.into_bytes()),
                &mut vec![],
                &mut false,
                || Ok(()),
            )
            .unwrap_err();
        assert!(!may_have_sent(&error));
        assert!(!unreachable(&error));
        peer.no_other_connection();
    }
    let error = upstream
        .send(
            Zeroizing::new(peer.request()),
            &mut vec![],
            &mut false,
            || Err(io::Error::other("sensitive-test-value")),
        )
        .unwrap_err();
    assert!(!may_have_sent(&error));
    assert!(!unreachable(&error));
    assert!(!format!("{error:?}").contains("sensitive-test-value"));
    peer.no_other_connection();
}

#[test]
fn production_rejects_loopback_including_mapped_ipv4() {
    for ip in [
        "127.0.0.1",
        "127.4.0.2",
        "::1",
        "::ffff:127.0.0.1",
        "::",
        "0.0.0.0",
    ] {
        assert!(!usable_destination(ip.parse().unwrap()));
    }
    assert!(usable_destination("192.0.2.12".parse().unwrap()));
    assert!(usable_destination("2001:db8::2".parse().unwrap()));
}

#[test]
fn first_chunk_is_visible_before_the_next_event_arrives() {
    use std::sync::mpsc;
    struct Output(Vec<u8>, mpsc::Sender<()>);
    impl Write for Output {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.0.ends_with(b"data: 1\n\n\r\n") {
                let _ = self.1.send(());
            }
            Ok(())
        }
    }
    let peer = Site::new();
    let (tx, rx) = mpsc::channel();
    let mut output = Output(vec![], tx);
    let mut started = false;
    thread::scope(|s| {
        let remote = &peer;
        s.spawn(move || {
            let mut tls = remote.receive();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n").unwrap();
            tls.flush().unwrap();
            rx.recv_timeout(LIMIT).unwrap();
            tls.write_all(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n").unwrap();
            tls.flush().unwrap();
        });
        peer.upstream()
            .send(
                Zeroizing::new(peer.request()),
                &mut output,
                &mut started,
                || Ok(()),
            )
            .unwrap();
    });
    assert!(started);
    assert!(output.0.ends_with(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n"));
    peer.no_other_connection();
}

#[test]
fn rejects_non_model_targets_and_extra_transport_headers_before_any_io() {
    let site = Site::new();
    let upstream = site.upstream();
    let original = String::from_utf8(site.request()).unwrap();
    for request in [
        original.replace("/v1/responses", "/login"),
        original.replace("/v1/responses", "/v1/responses?account=unreviewed"),
        original.replace("Host:", "X-Forwarded-Host: wrong.invalid\r\nHost:"),
        original.replace("Host:", "Upgrade: websocket\r\nHost:"),
        original.replace("Host:", "Proxy-Authorization: ignored\r\nHost:"),
        original.replace("Host:", "Authorization: ignored\r\nHost:"),
        original.replace("Host:", "X-API-Key: ignored\r\nHost:"),
        original.replace("Host:", "Accept-Encoding: gzip\r\nHost:"),
        original.replace("Content-Type: application/json\r\n", ""),
        original.replace("Connection: close", "Connection: keep-alive"),
    ] {
        assert!(upstream.check_envelope(request.as_bytes()).is_err());
    }
    assert!(upstream.check_envelope(site.request().as_slice()).is_ok());
}

#[test]
fn reused_downstream_cannot_trigger_another_request() {
    let peer = Site::new();
    let mut started = true;
    let error = peer
        .upstream()
        .send(
            Zeroizing::new(peer.request()),
            &mut Vec::new(),
            &mut started,
            || panic!("an existing response must be rejected before authorizing another send"),
        )
        .unwrap_err();
    assert!(!may_have_sent(&error));
    assert!(started);
    peer.no_other_connection();
}

#[test]
fn lookup_expiry_discards_a_late_answer_without_connection() {
    struct Late;
    impl ToSocketAddrs for Late {
        type Iter = std::iter::Once<SocketAddr>;
        fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
            thread::sleep(Duration::from_millis(100));
            Ok(std::iter::once(([192, 0, 2, 1], 443).into()))
        }
    }
    let timeout = resolve(Late, Duration::from_millis(10)).unwrap_err();
    assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);
    assert!(unreachable(&timeout));
    let blocked = resolve(SocketAddr::from(([127, 0, 0, 1], 443)), LIMIT).unwrap_err();
    assert_eq!(blocked.kind(), io::ErrorKind::PermissionDenied);
    assert!(!unreachable(&blocked));
    let expected = SocketAddr::from(([192, 0, 2, 1], 443));
    assert_eq!(resolve(expected, LIMIT).unwrap(), expected);
}

#[test]
fn handshake_revocation_is_final_even_if_the_next_check_would_succeed() {
    for local_failure in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
        revoke_at_handshake(local_failure);
    }
}

fn revoke_at_handshake(local_failure: io::ErrorKind) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let peer = Site::new();
    let revoked = AtomicBool::new(false);
    let mut output = vec![];
    let mut started = false;
    let error = thread::scope(|s| {
        s.spawn(|| {
            let mut tls = peer.accept();
            assert!(tls.conn.read_tls(&mut tls.sock).unwrap() > 0);
            revoked.store(true, Ordering::SeqCst);
            tls.conn.process_new_packets().unwrap();
            assert!(!matches!(tls.read(&mut [0; 1]), Ok(1)));
        });
        peer.upstream()
            .send(
                Zeroizing::new(peer.request()),
                &mut output,
                &mut started,
                || {
                    if revoked.swap(false, Ordering::SeqCst) {
                        Err(local_failure.into())
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err()
    });
    assert!(!may_have_sent(&error));
    assert!(!unreachable(&error), "local check was {local_failure:?}");
    assert!(!started && output.is_empty());
    peer.no_other_connection();
}

#[test]
fn mixed_loopback_resolution_fails_closed_even_if_the_first_answer_is_external() {
    const ANSWERS: &[SocketAddr] = &[
        SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 0, 2, 1),
            443,
        )),
        SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            443,
        )),
    ];
    assert!(resolve(ANSWERS, LIMIT).is_err());
}

#[test]
fn request_header_and_body_are_separately_bounded() {
    let peer = Site::new();
    let upstream = peer.upstream();
    let request = String::from_utf8(peer.request()).unwrap();
    let oversized_head = request.replace("synthetic-test", &"x".repeat(16384));
    assert!(upstream.check_envelope(oversized_head.as_bytes()).is_err());
    let oversized_body = request.replace("Content-Length: 2", "Content-Length: 8388609");
    let mut bytes = oversized_body.into_bytes();
    bytes.resize(bytes.len() + 8388609 - 2, b' ');
    assert!(upstream.check_envelope(&bytes).is_err());
}

#[test]
fn an_echoed_credential_in_an_error_or_header_is_not_exposed() {
    let result = Site::new().exchange(b"HTTP/1.1 401 synthetic-test\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\nsynthetic-test");
    let error = result.0.unwrap_err();
    assert!(!format!("{error:?} {error}").contains("synthetic-test"));
    assert!(!result.1 && result.2.is_empty());
    let (result, started, bytes) = Site::new().exchange(b"HTTP/1.1 200 synthetic-test\r\nX-API-Key: synthetic-test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
    result.unwrap();
    assert!(started && bytes.ends_with(b"{}"));
    assert!(
        !std::str::from_utf8(&bytes)
            .unwrap()
            .contains("synthetic-test")
    );
}

#[test]
fn encrypted_wire_budgets_include_framing_and_handshake_bytes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut receiver, _) = listener.accept().unwrap();
    receiver.set_read_timeout(Some(LIMIT)).unwrap();
    let mut wire = Wire::new(&socket, &|| Ok(LIMIT), Instant::now() + LIMIT);
    wire.rx_remaining = 2;
    wire.tx_remaining = 2;
    wire.write_all(b"ab").unwrap();
    assert!(wire.write(b"c").is_err());
    let mut got = [0; 2];
    receiver.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ab");
    receiver.write_all(b"xyz").unwrap();
    wire.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"xy");
    assert!(wire.read(&mut got).is_err());
}

#[test]
fn tls_stops_at_revocation_before_the_first_or_after_a_partial_application_write() {
    for cancel_before_first in [true, false] {
        let site = Site::new();
        let upstream = site.upstream();
        let data = vec![b'x'; 128 * 1024];
        let sent = Cell::new(false);
        let observed = thread::scope(|s| {
            let receive = s.spawn(|| {
                let mut tls = site.accept();
                let mut received = vec![];
                let result = tls.read_to_end(&mut received);
                if let Err(e) = result {
                    assert!(
                        matches!(
                            e.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                        ),
                        "peer ended: {:?}, captured {}",
                        e.kind(),
                        received.len()
                    );
                }
                received
            });
            let mut tls = ClientConnection::new(
                upstream.config.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut socket = TcpStream::connect(upstream.address().unwrap()).unwrap();
            socket.set_write_timeout(Some(LIMIT)).unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            tls.complete_io(&mut socket).unwrap();
            let permit = || {
                if cancel_before_first || sent.get() {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(LIMIT)
                }
            };
            let mut wire = Wire::new(&socket, &permit, Instant::now() + LIMIT);
            let result = wire.send_request(&mut tls, Zeroizing::new(data.clone()), &sent);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            // Wait for the receiver's observation before dropping the read side:
            // unread TLS tickets can otherwise make Windows reset both directions.
            wire.socket.shutdown(std::net::Shutdown::Write).unwrap();
            receive.join().unwrap()
        });
        assert_eq!(sent.get(), !cancel_before_first);
        assert_eq!(observed.is_empty(), cancel_before_first);
        assert!(observed.len() < data.len() && data.starts_with(&observed));
        site.no_other_connection();
    }
}

#[test]
fn final_authorization_observes_socket_configuration_and_prevents_the_write() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut receiver, _) = listener.accept().unwrap();
    receiver.set_nonblocking(true).unwrap();
    assert!(socket.write_timeout().unwrap().is_none());
    let permit = || {
        if socket.write_timeout()?.is_some() {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(LIMIT)
        }
    };
    let sent = Cell::new(false);
    let mut wire = Wire::new(&socket, &permit, Instant::now() + LIMIT);
    wire.sent = Some(&sent);
    assert_eq!(
        wire.write(b"a").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!sent.get());
    assert_eq!(
        receiver.read(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn secret_frame_is_wiped_on_transmit_exit_without_waiting_for_the_first_reply() {
    struct Frame<'a>(Vec<u8>, &'a Cell<bool>);
    impl AsRef<[u8]> for Frame<'_> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Zeroize for Frame<'_> {
        fn zeroize(&mut self) {
            self.0.zeroize();
            self.1.set(true);
        }
    }
    for revoked in [false, true] {
        let peer = Site::new();
        let (tx, rx) = mpsc::channel();
        thread::scope(|scope| {
            let server = &peer;
            let observer = scope.spawn(move || {
                let mut stream = server.accept();
                let mut received = vec![0; server.request().len()];
                if revoked {
                    assert!(stream.read(&mut [0; 1]).is_err());
                } else {
                    stream.read_exact(&mut received).unwrap();
                    assert!(received == server.request());
                    // Send no response bytes until the request has been wiped.
                    rx.recv_timeout(LIMIT).unwrap();
                }
            });
            let upstream = peer.upstream();
            let mut tls = ClientConnection::new(
                upstream.config.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut socket = TcpStream::connect(upstream.address().unwrap()).unwrap();
            socket.set_write_timeout(Some(LIMIT)).unwrap();
            socket.set_read_timeout(Some(LIMIT)).unwrap();
            tls.complete_io(&mut socket).unwrap();
            let permit = || {
                if revoked {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(LIMIT)
                }
            };
            let mut wire = Wire::new(&socket, &permit, Instant::now() + LIMIT);
            let sent = Cell::new(false);
            let wiped = Cell::new(false);
            let frame = Zeroizing::new(Frame(peer.request(), &wiped));
            let result = wire.send_request(&mut tls, frame, &sent);
            assert_eq!(result.is_err(), revoked);
            assert!(
                wiped.get(),
                "the credential is still buffered when the write has finished"
            );
            wire.socket.shutdown(std::net::Shutdown::Write).unwrap();
            if !revoked {
                tx.send(()).unwrap();
            }
            observer.join().unwrap();
        });
    }
}
