//! Negative control for llm-egress-steering 1.3 and 1.5. This fixture has NO
//! system steering. A successful measurement is not a passing protection test.
//! The only receiver is this test's independent, synthetic loopback TLS server.
use super::*;

const ACK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
const CALLS: [(&str, &str); 7] = [
    ("/account/login", "ordinary fixture"),
    ("/office/query", "fixture-canary"),
    ("/office/sync", "ordinary fixture"),
    ("/model/summary", "public fixture"),
    ("/model/context", "query result fixture-canary"),
    ("/model/draft", "draft update fixture-canary"),
    ("/model/attachment", "upload tail fixture-canary"),
];

#[test]
fn a_shared_tls_connection_is_an_uncovered_control_for_a_gateway_alone() {
    let lab = Lab::new();
    lab.allowed_once(SAFE);
    let risk = SAFE.replace("explain a compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    let counts = shared(lab, CALLS, "text/plain");
    println!(
        "measurement only, AC-009/081 NFR-005 protection=FAIL uncovered, direct_application_bytes normal={:?} revoked={:?} stopped={:?} observed_events_while_running=0",
        counts[0], counts[1], counts[2]
    );
}

#[test]
fn automatic_project_rules_and_compressed_history_on_a_shared_path() {
    let lab = Lab::new();
    let project = json!({"model":"local-test","input":"continue","instructions":"project rules fixture-canary"});
    let compressed = json!({"model":"local-test","input":[
        {"role":"assistant","content":"compressed context fixture-canary"},
        {"role":"user","content":"continue"}
    ]});
    // Validate the model-input distinction separately, before the shared path.
    for (payload, location) in [
        (&project, Location::Instructions),
        (&compressed, Location::History),
    ] {
        let payload = payload.to_string();
        lab.allowed_once(&payload.replace("fixture-canary", "public"));
        let blocked = lab.call_as::<ContextCaller>(&lab.frame("/v1/responses", &payload));
        assert!(blocked.starts_with("HTTP/1.1 403 "));
        lab.no_connection();
        let events = lab.events.lock().unwrap();
        let event = events.last().unwrap();
        assert_eq!(
            (event.verdict, event.location),
            (Verdict::Document, location)
        );
    }
    // The same synthesized application syncs ordinary data and submits two
    // auto-attached inputs. Even the HTTP method, path and lengths are equal.
    // Only the synthetic caller and the independent receiver know the purpose.
    let bodies = [json!({"office":"sync fixture-canary"}), project, compressed]
        .map(|body| format!("{:<256}", body.to_string()));
    assert!(bodies.iter().all(|body| body.len() == 256));
    let frames = bodies
        .each_ref()
        .map(|body| ("/shared/sync", body.as_str()));
    let counts = shared(lab, frames, "application/json");
    println!(
        "measurement only, AC-081 NFR-005 protection=FAIL automatic_context_bytes order=office,project,history normal={:?} revoked={:?} stopped={:?} body_bytes_each=256",
        counts[0], counts[1], counts[2]
    );
    for [office, project, history] in counts {
        assert!(office > 256);
        // Both arrivals are product failures. This negative control verifies
        // their independent measurements, never a passing release criterion.
        assert_eq!([project, history], [office; 2]);
    }
}

#[cfg(windows)]
type ContextCaller = NativePeer;
#[cfg(not(windows))]
type ContextCaller = SyntheticCaller;

fn shared<const N: usize>(lab: Lab, calls: [(&str, &str); N], mime: &str) -> [[usize; N]; 3] {
    let session = lab.endpoint.session.clone();
    let gateway = lab.addr();
    let addr = lab.receiver.local_addr().unwrap();
    let frames = calls.map(|(path, body)| {
        format!("POST {path} HTTP/1.1\r\nHost: api.example.invalid:{}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\r\n{body}", addr.port(), body.len())
    });
    let socket = get_socket(addr).unwrap();
    let (accepted, peer) = lab.receiver.accept().unwrap();
    assert_eq!(peer, socket.local_addr().unwrap());
    accepted.set_read_timeout(Some(LIMIT)).unwrap();
    accepted.set_write_timeout(Some(LIMIT)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(lab.identity.certificate.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(upstream::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("api.example.invalid").unwrap();
    let mut client = StreamOwned::new(
        ClientConnection::new(Arc::new(config), name).unwrap(),
        socket,
    );
    let server = ServerConnection::new(lab.identity.config.clone()).unwrap();
    let mut receiver = StreamOwned::new(server, accepted);

    thread::scope(|scope| {
        let observed = scope.spawn(|| {
            let mut counts = [[0usize; N]; 3];
            for phase in &mut counts {
                for (index, frame) in frames.iter().enumerate() {
                    let mut message = vec![0; frame.len()];
                    receiver.read_exact(&mut message).unwrap();
                    assert!(message.as_slice() == frame.as_bytes());
                    phase[index] = message.len();
                    receiver.write_all(ACK).unwrap();
                    receiver.flush().unwrap();
                }
            }
            counts
        });
        let mut running = Some(lab);
        for phase in 0..3 {
            if phase == 1 {
                let lab = running.as_ref().unwrap();
                session.snapshot.revoke();
                identity::stopped_before_data::<SyntheticCaller>(
                    lab,
                    &session.receiver.certificate,
                    &lab.frame("/v1/responses", SAFE),
                );
                lab.no_connection();
            }
            if phase == 2 {
                // Drop the listener, not just its forwarding authorization.
                drop(running.take());
                assert!(get_socket(gateway).is_err());
            }
            let events = || running.as_ref().map(|lab| lab.events.lock().unwrap().len());
            let before = events();
            let observed_fields =
                || serde_json::to_value(session.coverage.lock().unwrap().latest()).unwrap();
            let previous = observed_fields();
            for (index, frame) in frames.iter().enumerate() {
                // Each automatic submission is separately measured, with no
                // later click or conversation needed to send the input.
                let (prefix, tail) = frame
                    .as_bytes()
                    .split_at(frame.len() - calls[index].1.len());
                client.write_all(prefix).unwrap();
                client.flush().unwrap();
                client.write_all(tail).unwrap();
                client.flush().unwrap();
                let mut ack = [0u8; ACK.len()];
                client.read_exact(&mut ack).unwrap();
                assert_eq!(ack, ACK);
            }
            assert_eq!(events(), before);
            assert_eq!(observed_fields(), previous);
        }
        let counts = observed.join().unwrap();
        assert_eq!(counts[0], counts[1]);
        assert_eq!(counts[0], counts[2]);
        assert!(counts[0].iter().all(|n| *n > 0));
        counts
    })
}
