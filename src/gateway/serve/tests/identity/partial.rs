//! AC-056: a real TLS receiver confirms the prefix before the next write.
use super::*;

#[test]
fn partial_delivery_stops_at_the_next_write_and_does_not_cross_logins() {
    static LOST: AtomicBool = AtomicBool::new(false);
    static RECHECKED: AtomicBool = AtomicBool::new(false);
    struct CallerAtStart(SyntheticCaller);
    impl Caller for CallerAtStart {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }

        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            if LOST.load(Ordering::Acquire) {
                RECHECKED.store(true, Ordering::Release);
                return false;
            }
            self.0.allows(socket, image)
        }
    }

    for switch_login in [false, true] {
        let mut lab = Lab::new();
        let (pause, written) = mpsc::channel();
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        Arc::get_mut(&mut session.route.target)
            .unwrap()
            .transport
            .first_part = Some(pause);
        let session = &lab.endpoint.session;
        let body = json!({"model":"local-test","input":"ordinary ".repeat(8192)}).to_string();
        let frame = lab.frame("/v1/responses", &body);
        let response = thread::scope(|s| {
            let client = s.spawn(|| lab.call_as::<CallerAtStart>(&frame));
            let socket = accept_bounded(&lab.receiver);
            let server = ServerConnection::new(lab.identity.config.clone()).unwrap();
            let mut tls = StreamOwned::new(
                server,
                RecordBoundary {
                    socket: &socket,
                    header: [0; 5],
                    filled: 0,
                    remaining: 0,
                },
            );
            tls.conn.complete_io(&mut tls.sock).unwrap();
            assert!(!tls.conn.is_handshaking());
            let (length, resume) = written.recv_timeout(LIMIT).unwrap();
            assert!(length > 0 && length < body.len());
            let mut prefix = vec![0; length];
            tls.read_exact(&mut prefix).unwrap();
            let (headers, partial) = std::str::from_utf8(&prefix)
                .unwrap()
                .split_once("\r\n\r\n")
                .unwrap();
            assert_eq!(headers.matches(SECRET).count(), 1);
            assert!(headers.contains(&format!("Content-Length: {}", body.len())));
            assert!(!partial.is_empty() && body.starts_with(partial));
            assert!(!client.is_finished() && session.snapshot.current());
            assert!(lab.events.lock().unwrap().is_empty());
            if switch_login {
                LOST.store(true, Ordering::Release);
            } else {
                session.snapshot.revoke();
            }
            resume.send(()).unwrap();
            // Require an actual end of stream, including at the record layer.
            // A timeout, a reset or a partial encrypted tail is not evidence.
            match tls.read(&mut [0; 1]) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                _ => panic!("unconfirmed end or additional application data"),
            }
            assert_eq!(socket.peek(&mut [0; 1]).unwrap(), 0);
            println!(
                "partial delivery: login_lost={switch_login} received_bytes={} body_bytes={} full_body_bytes={} further_bytes=0",
                prefix.len(),
                partial.len(),
                body.len()
            );
            client.join().unwrap()
        });
        lab.no_connection();
        empty(&lab.endpoint.listener);
        if switch_login {
            assert!(RECHECKED.load(Ordering::Acquire) && session.snapshot.current());
            assert!(response.is_empty());
            assert!(lab.events.lock().unwrap().is_empty());
            assert!(session.coverage.lock().unwrap().latest().is_none());
        } else {
            assert!(response.starts_with("HTTP/1.1 502 "));
            assert!(response.contains("delivery_interrupted") && !response.contains("not_sent"));
            let events = lab.events.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].verdict, Verdict::UpstreamError);
        }
        // A fresh session may only forward a newly submitted, reviewed input.
        let replacement = Lab::new();
        replacement.allowed_once(SAFE);
        lab.no_connection();
    }
}
