//! Real TLS to the review code on loopback. The dial boundary intentionally
//! fails. No model, remote site, account, OS routing or trust setup is used.
#![cfg(feature = "tls-lab")]
use rustgateway::{
    Policy, Verdict,
    secure::{FirstHop, HttpsReview, Probe, tls_provider},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::Duration,
};
use tungstenite::Message;

const HOST: &str = "review.test";
fn exchange(probe: Arc<FirstHop>, body: Value, wss: bool, audit_down: bool) -> Vec<Value> {
    let pair = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let leaf = pair.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    let review = HttpsReview::local_test(
        HOST,
        "127.0.0.1:25551".parse().unwrap(),
        leaf.clone(),
        PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        leaf,
        Some(Policy::empty()),
    )
    .unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(server.local_addr().unwrap()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (accepted, _) = server.accept().unwrap();
    let worker = thread::spawn(move || {
        let events = std::cell::RefCell::new(Vec::new());
        review
            .serve_with_probe(
                accepted,
                |_| {
                    events.borrow_mut().push(json!("dial"));
                    Err(io::ErrorKind::ConnectionRefused.into())
                },
                || true,
                |event| events.borrow_mut().push(json!(event.verdict.label())),
                Some(Probe {
                    trial: &probe,
                    record: &|e| {
                        events.borrow_mut().push(e);
                        if audit_down {
                            Err(io::ErrorKind::BrokenPipe.into())
                        } else {
                            Ok(())
                        }
                    },
                }),
            )
            .unwrap();
        events.into_inner()
    });
    let config = ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn =
        ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, socket);
    if wss {
        let (mut ws, _) = tungstenite::client("wss://review.test/v1/responses", tls).unwrap();
        let mut body = body;
        body["type"] = json!("response.create");
        ws.send(Message::text(body.to_string())).unwrap();
        let _ = ws.read().unwrap();
        let _ = ws.close(None);
    } else {
        let bytes = serde_json::to_vec(&body).unwrap();
        write!(tls,"POST /v1/responses HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",bytes.len()).unwrap();
        tls.write_all(&bytes).unwrap();
        tls.flush().unwrap();
        tls.read_to_end(&mut Vec::new()).unwrap();
    }
    worker.join().unwrap()
}

#[test]
fn before_any_dial_https_and_wss_require_the_exact_question_and_an_effective_decision() {
    for wss in [false, true] {
        let trial = Arc::new(FirstHop::new().unwrap());
        let good = json!({"model":"test","input":trial.question()});
        let wrong = json!({"model":"test","input":"ordinary","instructions":trial.question()});
        let log = exchange(trial.clone(), wrong, wss, false);
        assert_eq!(log.len(), 2);
        assert_eq!(log[0]["question_matched"], false);
        assert_eq!(log[1], Verdict::Incomplete.label());
        let log = exchange(trial.clone(), good.clone(), wss, false);
        assert_eq!(log.len(), 3);
        assert_eq!(log[0]["question_matched"], true);
        assert_eq!(log[0]["decision"], "eligible");
        assert_eq!(log[1], "dial");
        assert_eq!(log[2], Verdict::UpstreamError.label());
        let log = exchange(trial, good, wss, false);
        assert_eq!(log.len(), 2);
        assert_eq!(log[0]["decision"], "already_used");

        let trial = Arc::new(FirstHop::new().unwrap());
        let danger = json!({"model":"test","input":[{"role":"assistant","content":"phone 13800000001"},{"role":"user","content":trial.question()}]});
        let log = exchange(trial, danger, wss, false);
        assert_eq!(log.len(), 2);
        assert_eq!(log[0]["has_history"], true);
        assert_eq!(log[1], "privacy");

        let trial = Arc::new(FirstHop::new().unwrap());
        let good = json!({"model":"test","input":trial.question()});
        let log = exchange(trial, good, wss, true);
        assert_eq!(log.len(), 2);
        assert_eq!(log[1], Verdict::Unavailable.label());
    }
}
