//! A server hello is already on the wire. Hold back the client's Finished
//! message so that the server cannot have made its post-handshake decision.
use super::*;

#[derive(Clone, Copy, Debug)]
enum End {
    OwnerLost,
    Abandoned,
    InvalidToken,
}

fn finish(end: End) {
    static PRESENT: AtomicBool = AtomicBool::new(true);
    struct BeforeFinished(SyntheticCaller);
    impl Caller for BeforeFinished {
        fn identify(socket: &TcpStream) -> io::Result<Self> {
            SyntheticCaller::identify(socket).map(Self)
        }
        fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
            PRESENT.load(Ordering::Acquire) && self.0.allows(socket, image)
        }
    }
    for changed in [false, true] {
        let lab = reviewable();
        let session = &lab.endpoint.session;
        let old = session.coverage.lock().unwrap().latest().unwrap().clone();
        thread::scope(|scope| {
            let worker = scope.spawn(|| match end {
                End::OwnerLost => {
                    PRESENT.store(true, Ordering::Release);
                    lab.operate::<BeforeFinished>()
                }
                _ => lab.operate::<SyntheticCaller>(),
            });
            let mut socket = get_socket(lab.addr()).unwrap();
            let mut client = identity::pinned_client(&session.receiver.certificate, "127.0.0.1");
            assert!(client.write_tls(&mut socket).unwrap() > 0);
            assert!(!client.wants_write() && client.is_handshaking());
            let mut first = [0u8; 1];
            assert_eq!(socket.peek(&mut first).unwrap(), 1);
            assert_eq!(first[0], 22);
            assert!(!session.snapshot.revoked());
            if changed {
                let path = lab.folder.join("policy.json");
                let mut bytes = fs::read(&path).unwrap();
                bytes.push(b' ');
                fs::write(path, bytes).unwrap();
            }
            match end {
                End::OwnerLost => {
                    PRESENT.store(false, Ordering::Release);
                    client.complete_io(&mut socket).unwrap();
                    assert!(!client.is_handshaking());
                    let error = worker.join().unwrap().unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(socket.read(&mut first).unwrap(), 0);
                }
                End::Abandoned => {
                    socket.shutdown(std::net::Shutdown::Write).unwrap();
                    let mut replies = Vec::new();
                    assert!(socket.read_to_end(&mut replies).unwrap() > 0);
                    let error = worker.join().unwrap().unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                }
                End::InvalidToken => {
                    client.complete_io(&mut socket).unwrap();
                    let mut tls = StreamOwned::new(client, socket);
                    let request = lab.frame("/v1/responses", SAFE).replace(
                        "Content-Type:",
                        "X-RustGateway-Token: invalid\r\nContent-Type:",
                    );
                    tls.write_all(request.as_bytes()).unwrap();
                    tls.flush().unwrap();
                    let mut response = String::new();
                    tls.read_to_string(&mut response).unwrap();
                    assert!(response.starts_with("HTTP/1.1 422 "));
                    assert!(!response.contains(SECRET) && !response.contains(SAFE));
                    worker.join().unwrap().unwrap();
                }
            }
        });
        lab.no_connection();
        assert_eq!(lab.events.lock().unwrap().len(), 2);
        let mut row = session.coverage.lock().unwrap();
        let reusable = row.confirm(&old, Proof::RiskStoppedBeforeFirstByte);
        println!(
            "server reply observed: end={end:?} policy_changed={changed} reusable={reusable} protection={:?} extra_events=0 upstream=0",
            row.status().protection
        );
        assert_eq!(reusable, !changed);
        assert_eq!(session.snapshot.revoked(), changed);
        if changed {
            assert!(row.latest().is_none());
            assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
            assert_eq!(row.status().protection, Protection::Uncovered);
        } else {
            assert_eq!(row.status().issue, None);
            assert_eq!(row.status().protection, Protection::Reviewable);
            drop(row);
            lab.allowed_once(SAFE);
            lab.no_connection();
        }
    }
}

#[test]
fn caller_loss_after_the_server_hello_cannot_hide_a_new_policy() {
    finish(End::OwnerLost);
}

#[test]
fn a_client_leaving_during_tls_cannot_hide_a_new_policy() {
    finish(End::Abandoned);
}

#[test]
fn an_unattributed_token_error_cannot_hide_a_new_policy() {
    finish(End::InvalidToken);
}
