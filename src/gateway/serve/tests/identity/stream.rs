//! Independent TLS endpoints for one approved request and two SSE events.
use super::*;

fn chunk(label: &str, part: &str) -> String {
    let event = format!("data: {label}-{part}\n\n");
    format!("{:x}\r\n{event}\r\n", event.len())
}

fn tail(label: &str) -> String {
    format!("{}0\r\n\r\n", chunk(label, "second"))
}

type Reads = mpsc::Receiver<(usize, mpsc::Sender<()>)>;

// A client can see the first event while the gateway is still flushing it.
// Wait for the next authorized read, counting the exact TLS bytes sent here
// so that a short socket read cannot trigger an early change of ownership.
fn first_flight(
    provider: &mut StreamOwned<ServerConnection, RecordBoundary<'_>>,
    start: &[u8],
    reads: Option<Reads>,
) -> Option<mpsc::Sender<()>> {
    let Some(reads) = reads else {
        provider.write_all(start).unwrap();
        provider.flush().unwrap();
        return None;
    };
    let (mut remaining, mut resume) = reads.recv_timeout(LIMIT).unwrap();
    provider.conn.writer().write_all(start).unwrap();
    let mut bytes = Vec::new();
    while provider.conn.wants_write() {
        assert!(provider.conn.write_tls(&mut bytes).unwrap() > 0);
    }
    let end = remaining.checked_sub(bytes.len()).unwrap();
    provider.sock.write_all(&bytes).unwrap();
    provider.sock.flush().unwrap();
    let deadline = Instant::now() + LIMIT;
    while remaining > end {
        resume.send(()).unwrap();
        let wait = deadline.checked_duration_since(Instant::now()).unwrap();
        let (left, next) = reads.recv_timeout(wait).unwrap();
        assert!((end..remaining).contains(&left));
        remaining = left;
        resume = next;
    }
    Some(resume)
}

// Drive both peers on one thread so the provider cannot emit the second
// event until the client has read the first over its own TLS connection.
fn exchange<C: Caller>(
    lab: &Lab,
    label: &str,
    reads: Option<Reads>,
    cross_input_deadline: bool,
    between: impl FnOnce(),
) -> Vec<u8> {
    let body = json!({"model":"local-test","stream":true,"input":label}).to_string();
    let token = format!("SyntheticStream{label}");
    let frame = lab.frame("/v1/responses", &body).replace(SECRET, &token);
    let reply = thread::scope(|scope| {
        let (started, deadline) = mpsc::channel();
        let gateway = scope.spawn(move || {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            let budget = if cross_input_deadline {
                Duration::from_millis(1500)
            } else {
                INPUT_LIMIT
            };
            let end = Instant::now() + budget;
            started.send(end).unwrap();
            lab.endpoint.session.handle_with_budget::<C>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                end,
                REVIEW_LIMIT,
            )
        });
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();

        let socket = accept_bounded(&lab.receiver);
        let mut provider = StreamOwned::new(
            ServerConnection::new(lab.identity.config.clone()).unwrap(),
            RecordBoundary {
                socket: &socket,
                header: [0; 5],
                filled: 0,
                remaining: 0,
            },
        );
        let expected = format!(
            "POST /v1/responses HTTP/1.1\r\nHost: api.example.invalid:{}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\r\n{body}",
            socket.local_addr().unwrap().port(),
            body.len()
        );
        let mut delivered = vec![0; expected.len()];
        provider.read_exact(&mut delivered).unwrap();
        assert!(delivered == expected.as_bytes());

        let first = chunk(label, "first");
        let start = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{first}"
        );
        let resume = first_flight(&mut provider, start.as_bytes(), reads);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < http::MAX_HEADER);
            let mut byte = [0];
            client.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = std::str::from_utf8(&head).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 ") && head.contains("text/event-stream"));
        assert!(head.contains("Transfer-Encoding: chunked") && !head.contains(&token));
        let mut received = vec![0; first.len()];
        client.read_exact(&mut received).unwrap();
        assert!(received == first.as_bytes());
        assert!(!gateway.is_finished());
        assert!(lab.events.lock().unwrap().is_empty());
        let session = &lab.endpoint.session;
        assert!(session.coverage.lock().unwrap().latest().is_none());
        assert!(session.snapshot.current() && session.route.target.current());
        assert!(session.admission.current());

        let input_end = deadline.recv_timeout(LIMIT).unwrap();
        if cross_input_deadline {
            // Only the input budget expires. The independently authorized
            // response must remain readable by the same caller.
            assert!(Instant::now() < input_end);
            thread::sleep(input_end.saturating_duration_since(Instant::now()));
            assert!(Instant::now() >= input_end);
        }
        // For the switch case the gateway has authorization to read from
        // the provider. It must recheck ownership before writing to the client.
        between();
        provider.write_all(tail(label).as_bytes()).unwrap();
        provider.flush().unwrap();
        if let Some(resume) = resume {
            resume.send(()).unwrap();
        }
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        if cross_input_deadline {
            eprintln!(
                "stream crossed input deadline; second event and terminator bytes={}",
                rest.len()
            );
        }
        gateway.join().unwrap().unwrap();
        assert_eq!(client.sock.peek(&mut [0]).unwrap(), 0);
        // Detect an extra request even on this same TLS connection. A quiet
        // socket, reset or truncated record is not proof of a single delivery.
        match provider.read(&mut [0]) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        }
        assert_eq!(socket.peek(&mut [0]).unwrap(), 0);
        rest
    });
    empty(&lab.endpoint.listener);
    lab.no_connection();
    reply
}

#[test]
fn both_stream_events_reach_the_unchanged_caller() {
    let lab = Lab::new();
    let rest = exchange::<SyntheticCaller>(&lab, "original", None, true, || ());
    assert!(rest == tail("original").as_bytes());
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Sent);
}

#[test]
fn switching_login_after_the_first_sse_event_stops_the_old_stream_without_replay() {
    static LOGIN: AtomicBool = AtomicBool::new(false);
    static LOST: AtomicBool = AtomicBool::new(false);
    struct LoginCaller(SyntheticCaller, bool);
    impl Caller for LoginCaller {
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
                LOST.store(true, Ordering::Release);
                return false;
            }
            true
        }
    }

    fn transport(lab: &mut Lab) -> &mut Upstream {
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        &mut Arc::get_mut(&mut session.route.target).unwrap().transport
    }

    let mut lab = Lab::new();
    let (probe, reads) = mpsc::channel();
    transport(&mut lab).next_read = Some(probe);
    let rest = exchange::<LoginCaller>(&lab, "original", Some(reads), true, || {
        assert!(!LOST.load(Ordering::Acquire));
        assert!(!LOGIN.swap(true, Ordering::AcqRel));
    });
    transport(&mut lab).next_read = None;
    assert!(LOST.load(Ordering::Acquire));
    assert!(rest.is_empty(), "received bytes after loss of ownership");
    assert!(lab.events.lock().unwrap().is_empty());
    let session = &lab.endpoint.session;
    assert!(session.coverage.lock().unwrap().latest().is_none());
    assert!(session.snapshot.current() && session.route.target.current());
    assert!(session.admission.current());

    let rest = exchange::<LoginCaller>(&lab, "fresh", None, false, || ());
    assert!(rest == tail("fresh").as_bytes());
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Sent);
    assert_eq!(json!(session.coverage.lock().unwrap().latest())["count"], 1);
}
