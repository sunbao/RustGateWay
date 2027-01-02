use super::*;
use crate::gateway::serve::tests::content::{inline, message};

#[test]
fn queue_handshake_and_attachment_share_one_input_deadline_without_stopping_other_calls() {
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { fixture, .. } = &mut session.admission else {
        unreachable!()
    };
    *fixture = Some((lab.folder.clone(), key));
    lab.endpoint.listener.set_nonblocking(true).unwrap();
    let endpoint = &lab.endpoint;
    let session = &endpoint.session;
    let (notify, events) = mpsc::channel();
    let (publish, updates) = mpsc::channel();
    let data = "public test line\n".repeat(8192);
    let document =
        |text: &str| message(vec![inline("notes.txt", "text/plain", text.as_bytes())]).to_string();
    let body = document(&data);
    let frame = lab.frame("/v1/responses", &body);
    let risk = document(&format!("{data}fixture-canary"));
    let retry_token = "SyntheticBoundRetrySubmission";
    let check = |request: &str, expected: &str, token: &str| {
        assert!(
            request
                .split_once("\r\n\r\n")
                .is_some_and(|(_, b)| b == expected)
        );
        assert_eq!(request.matches("Authorization:").count(), 1);
        assert!(request.contains(&format!("Authorization: Bearer {token}\r\n")));
        assert_eq!(request.contains(SECRET), token == SECRET);
    };
    thread::scope(|scope| {
        let _stop = ServiceLifetime(session.snapshot.clone());
        let gateway = scope.spawn(move || {
            LocalGateway::dispatch(
                session.snapshot.clone(),
                std::slice::from_ref(endpoint),
                move |event| {
                    let _ = notify.send(event.verdict);
                },
                &mut |text| {
                    let _ = publish.send(text.to_owned());
                },
            )
        });
        assert_eq!(report(&updates, "已写入"), Change::Installed.disclosure());
        let target = files.address();
        let open = || connect(target, &session.receiver).unwrap();
        let held = (0..8).map(|_| open()).collect::<Vec<_>>();
        let queued_at = Instant::now();
        let mut queued = (0..24)
            .map(|_| get_socket(target).unwrap())
            .collect::<Vec<_>>();
        let mut overflow = get_socket(target).unwrap();
        assert_eq!(overflow.read(&mut [0]).unwrap(), 0);
        // Overflow proves the first socket has already been accepted. Keep
        // all eight workers busy for a known fraction of the input budget.
        let accepted_by = Instant::now();
        thread::sleep(INPUT_LIMIT / 3);
        let released = Instant::now();
        drop(held);
        let mut late = StreamOwned::new(
            identity::pinned_client(&session.receiver.certificate, "127.0.0.1"),
            queued.remove(0),
        );
        drop(queued);
        let (prefix, tail) = frame.as_bytes().split_at(frame.len() - 1);
        late.write_all(prefix).unwrap();
        late.flush().unwrap();
        lab.no_connection();

        let ordinary = |expected: &str, token: &str| {
            let (reply, received) = lab.observe_delivery(
                || {
                    exchange(
                        open(),
                        &lab.frame("/v1/responses", expected).replace(SECRET, token),
                    )
                },
                |request| check(request, expected, token),
            );
            assert!(reply.starts_with("HTTP/1.1 200 ") && received.is_some());
            assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Sent);
            received.unwrap()
        };
        let first = ordinary(SAFE, "SyntheticBoundConcurrentSubmission");
        let blocked = exchange(open(), &lab.frame("/v1/responses", &risk));
        assert!(blocked.starts_with("HTTP/1.1 403 "));
        assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Document);
        lab.no_connection();
        assert!(queued_at.elapsed() < INPUT_LIMIT);

        // A client timeout never counts as a refusal. If no reply arrives
        // after the initial deadline, supply the late byte and observe the
        // receiver through FIN while still within a reset worker budget.
        let after = accepted_by + INPUT_LIMIT + Duration::from_millis(450);
        late.sock
            .set_read_timeout(Some(after.duration_since(Instant::now())))
            .unwrap();
        let mut reply = String::new();
        let read = late.read_to_string(&mut reply);
        let (reply, received) = match read {
            Ok(_) => {
                assert!(queued_at.elapsed() >= INPUT_LIMIT);
                lab.no_connection();
                (reply, None)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                assert!(reply.is_empty() && accepted_by.elapsed() > INPUT_LIMIT);
                assert!(released.elapsed() < INPUT_LIMIT);
                late.sock.set_read_timeout(Some(LIMIT)).unwrap();
                lab.observe_delivery(
                    || exchange(late, std::str::from_utf8(tail).unwrap()),
                    |request| check(request, &body, SECRET),
                )
            }
            Err(_) => panic!("no terminal reply for the incomplete input"),
        };
        let expired = events.recv_timeout(LIMIT).unwrap();
        let elapsed = queued_at.elapsed();
        assert!(session.snapshot.current());
        let retry = ordinary(&body, retry_token);
        session.snapshot.revoke();
        assert_eq!(
            gateway.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            events.recv_timeout(LIMIT),
            Err(RecvTimeoutError::Disconnected)
        );
        lab.no_connection();
        eprintln!(
            "input_us={} body={} concurrent_safe={first} risk=0 late={received:?} verdict={expired:?} fresh={retry}",
            elapsed.as_micros(),
            body.len()
        );
        assert_eq!(received, None);
        assert!(reply.starts_with("HTTP/1.1 409 ") && !reply.contains(SECRET));
        assert_eq!(expired, Verdict::Cancelled);
    });
    let binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(files.read(), INITIAL);
}
