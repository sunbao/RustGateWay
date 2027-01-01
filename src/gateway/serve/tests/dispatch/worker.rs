use super::*;

enum Stop {
    WorkerUnwind,
    ShutdownAtCapacity,
}

#[test]
fn a_worker_unwind_stops_idle_dispatch_and_revokes_an_approved_request() {
    exercise_stop(Stop::WorkerUnwind);
}

#[test]
fn overflow_drops_only_the_excess_connection_and_shutdown_drains_the_full_queue() {
    exercise_stop(Stop::ShutdownAtCapacity);
}

fn exercise_stop(reason: Stop) {
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { fixture, .. } = &mut session.admission else {
        unreachable!()
    };
    *fixture = Some((lab.folder.clone(), key));
    let (probe, stages) = mpsc::channel();
    session.review_probe = Some(probe);
    lab.endpoint.listener.set_nonblocking(true).unwrap();
    let (notify, events) = mpsc::channel();
    let (publish, updates) = mpsc::channel();
    let (finish, terminated) = mpsc::channel();
    let session = &lab.endpoint.session;
    let endpoint = &lab.endpoint;
    thread::scope(|scope| {
        let _stop_on_failure = ServiceLifetime(session.snapshot.clone());
        let gateway = scope.spawn(move || {
            let mut report = |text: &str| {
                let _ = publish.send(text.to_owned());
            };
            let outcome = LocalGateway::dispatch(
                session.snapshot.clone(),
                std::slice::from_ref(endpoint),
                move |event| {
                    let _ = notify.send(event.verdict);
                },
                &mut report,
            );
            session.stopped(&mut report);
            let _ = finish.send(outcome);
        });
        report(&updates, "已写入");
        let target = files.address();
        assert_eq!(target, lab.addr());
        let submit = || {
            let mut client = connect(target, &session.receiver).unwrap();
            client
                .write_all(lab.frame("/v1/responses", SAFE).as_bytes())
                .unwrap();
            client.flush().unwrap();
            let (stage, resume) = stages.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, ReviewStage::Received);
            (client, resume)
        };

        let occupied = match reason {
            Stop::WorkerUnwind => 1,
            Stop::ShutdownAtCapacity => 8,
        };
        let mut pending = Vec::new();
        let mut holds = Vec::new();
        for _ in 0..occupied {
            let (client, inspect) = submit();
            inspect.send(()).unwrap();
            let (stage, release) = stages.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, ReviewStage::Inspected { accepted: true });
            pending.push(client);
            holds.push(release);
        }
        lab.no_connection();
        let mut queued = Vec::new();
        let _other_client = match reason {
            Stop::WorkerUnwind => {
                let (client, crash) = submit();
                assert!(!session.snapshot.revoked());
                // Disconnect only the second worker's test checkpoint. It panics
                // inside handle. No more connections or client actions wake dispatch.
                drop(crash);
                Some(client)
            }
            Stop::ShutdownAtCapacity => {
                // All eight workers are paused. The 25th socket must close
                // while the first 24 are still waiting for a worker.
                queued.extend((0..24).map(|_| get_socket(target).unwrap()));
                let mut overflow = get_socket(target).unwrap();
                assert_eq!(overflow.read(&mut [0]).unwrap(), 0);
                for socket in &queued {
                    socket.set_nonblocking(true).unwrap();
                    assert!(
                        socket
                            .peek(&mut [0])
                            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
                    );
                    socket.set_nonblocking(false).unwrap();
                }
                assert!(!session.snapshot.revoked());
                assert!(matches!(
                    terminated.try_recv(),
                    Err(mpsc::TryRecvError::Empty)
                ));
                session.snapshot.revoke();
                None
            }
        };
        let stopped = terminated.recv_timeout(Duration::from_secs(2));
        let revoked = session.snapshot.revoked();
        if stopped.is_err() {
            // Bound cleanup on a regression, after capturing both observations.
            session.snapshot.revoke();
        }
        for release in holds {
            release.send(()).unwrap();
        }
        assert!(revoked, "shutdown left the shared snapshot usable");
        let outcome = stopped.expect("dispatch did not stop without another request");
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        gateway.join().unwrap();
        assert!(report(&updates, "保护异常").contains("未覆盖"));

        for mut client in pending {
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 503 "));
            assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Unavailable);
        }
        assert_eq!(
            events.recv_timeout(LIMIT),
            Err(RecvTimeoutError::Disconnected)
        );
        for mut socket in queued {
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
        lab.no_connection();
        assert_eq!(files.address(), target);
    });
    let binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert!(files.read() == INITIAL);
}
