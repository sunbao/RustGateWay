//! A single isolated first-hop upload. Only these synthetic adapters have
//! Files authority. No JSON recipe or Responses listener can acquire it.
use super::*;
mod deadline;
mod dedicated;
mod fragments;
mod storage;

#[cfg(windows)]
type UploadCaller = NativePeer;
#[cfg(not(windows))]
type UploadCaller = SyntheticCaller;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOUNDARY: &str = "gateway-fixture-123";
const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

fn lab_for(proof: ReceiverProof, protocols: &[&str]) -> Lab {
    let mut lab = Lab::with_protocols(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        proof,
        protocols,
    );
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    Arc::get_mut(&mut session.snapshot)
        .unwrap()
        .independent_uploads = Some(true);
    let Admission::Isolated { token, .. } = &mut session.admission else {
        unreachable!()
    };
    *token = Some(zeroize::Zeroizing::new(TOKEN.to_owned()));
    lab
}

fn form(name: &str, content: &str) -> String {
    format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
         Content-Type: text/plain\r\n\r\n{content}\r\n--{BOUNDARY}--\r\n"
    )
}

fn upload(lab: &Lab, body: &str) -> String {
    lab.frame("/v1/files", body).replace(
        "Content-Type: application/json",
        &format!(
            "X-RustGateway-Token: {TOKEN}\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}"
        ),
    )
}

#[cfg(windows)]
#[test]
fn upload_rejection_survives_a_fin_without_keeping_the_name_or_position() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let frame = upload(&lab, &form("notes.txt", "tail fixture-canary"));
    super::super::notice::upload_fin(&mut lab, &frame);
}

fn assert_delivery(lab: &Lab, received: &[u8], body: &[u8]) {
    let port = lab.receiver.local_addr().unwrap().port();
    let header = format!(
        "POST /v1/files HTTP/1.1\r\nHost: api.example.invalid:{port}\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\n\
         Content-Length: {}\r\nConnection: close\r\nAuthorization: Bearer {SECRET}\r\n\r\n",
        body.len()
    );
    // Compare without printing authentication data or binary request bytes.
    assert!(received.strip_prefix(header.as_bytes()) == Some(body));
    assert!(!received.windows(TOKEN.len()).any(|s| s == TOKEN.as_bytes()));
}

fn no_conversation(lab: &Lab) {
    assert!(
        lab.endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .is_none()
    );
}

fn denied(lab: &Lab, frame: &str, verdict: Verdict) {
    let count = lab.events.lock().unwrap().len();
    let reply = lab.call_as::<UploadCaller>(frame);
    lab.no_connection();
    assert!(reply.starts_with(&format!("HTTP/1.1 {} ", verdict.status())));
    for text in [TOKEN, SECRET, "13800000001", "fixture-canary", "notes.txt"] {
        assert!(!reply.contains(text));
    }
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), count + 1);
    assert_eq!(events[count].verdict, verdict);
    no_conversation(lab);
}

pub(super) fn delayed(
    lab: &mut Lab,
    frame: &[u8],
    split: usize,
    allow: bool,
) -> (String, Option<Vec<u8>>) {
    let before = lab.events.lock().unwrap().len();
    let (probe, checkpoints) = mpsc::channel();
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = Some(probe);
    let outcome = thread::scope(|scope| {
        let gateway = scope.spawn(|| lab.operate::<UploadCaller>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client.write_all(&frame[..split]).unwrap();
        client.flush().unwrap();
        client
            .sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(matches!(client.sock.peek(&mut [0u8; 1]),
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)));
        client.sock.set_read_timeout(Some(LIMIT)).unwrap();
        assert_eq!(lab.events.lock().unwrap().len(), before);
        lab.no_connection();
        assert!(matches!(
            checkpoints.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        client.write_all(&frame[split..]).unwrap();
        client.flush().unwrap();
        // No accept thread runs until the complete request has been inspected.
        // At both boundaries the only gateway worker is paused and any
        // premature connection is still in the independent listener's backlog.
        for expected in [
            ReviewStage::Received,
            ReviewStage::Inspected { accepted: allow },
        ] {
            let (stage, resume) = checkpoints
                .recv_timeout(LIMIT)
                .expect("missing review checkpoint");
            assert_eq!(stage, expected);
            assert_eq!(lab.events.lock().unwrap().len(), before);
            lab.no_connection();
            resume.send(()).unwrap();
        }
        let provider = allow.then(|| scope.spawn(|| lab.receive_bytes_once(OK)));
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        gateway.join().unwrap().unwrap();
        let received = provider.map(|worker| worker.join().unwrap());
        lab.no_connection();
        assert_eq!(lab.events.lock().unwrap().len(), before + 1);
        if lab.endpoint.session.admission.protocol() == Protocol::Files {
            no_conversation(lab);
        }
        (reply, received)
    });
    Arc::get_mut(&mut lab.endpoint.session)
        .unwrap()
        .review_probe = None;
    assert!(matches!(
        checkpoints.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
    outcome
}

#[test]
fn provider_and_adapter_must_each_allow_the_exact_protocol() {
    let both = &["responses", "files"];
    for lab in [
        lab_for(ReceiverProof::Temporary, both),
        lab_for(ReceiverProof::FilesOnly, &["responses"]),
    ] {
        denied(
            &lab,
            &upload(&lab, &form("notes.txt", "ordinary")),
            Verdict::Incomplete,
        );
        assert_eq!(
            lab.events.lock().unwrap()[0].operation,
            crate::Operation::Request
        );
    }
    let files = lab_for(ReceiverProof::FilesOnly, both);
    let response = files.frame("/v1/responses", SAFE).replace(
        "Content-Type:",
        &format!("X-RustGateway-Token: {TOKEN}\r\nContent-Type:"),
    );
    // Even a malformed body must not count toward Responses coverage here.
    denied(
        &files,
        &response.replace(SAFE, &" ".repeat(SAFE.len())),
        Verdict::Incomplete,
    );
    denied(&files, &response, Verdict::Incomplete);
    assert!(
        files
            .events
            .lock()
            .unwrap()
            .iter()
            .all(|event| event.operation == crate::Operation::Request)
    );
}

fn assert_upload_reply(reply: &str, status: u16, delivery: &str) {
    assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
    for text in [TOKEN, SECRET, "13800000001", "first.txt", "fixture-canary"] {
        assert!(!reply.contains(text));
    }
    let (header, body) = reply.split_once("\r\n\r\n").unwrap();
    assert!(
        header
            .lines()
            .any(|s| s == format!("Content-Length: {}", body.len()))
    );
    let error = serde_json::from_str::<Value>(body).unwrap();
    assert_eq!(error["error"]["operation"], "file_upload");
    assert_eq!(error["error"]["delivery"], delivery);
    assert_eq!(error["error"]["prior_uploads"], "may_have_arrived");
}

#[test]
fn a_batch_or_unknown_scope_refuses_the_first_safe_file_and_its_retry() {
    // Both protocol permissions are present. The single-file transport
    // cannot provide an authoritative full manifest or all remaining files.
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("first.txt", "ordinary");
    let frame = upload(&lab, &body);
    for independent in [Some(false), None] {
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        Arc::get_mut(&mut session.snapshot)
            .unwrap()
            .independent_uploads = independent;
        for _ in 0..2 {
            thread::scope(|scope| {
                // A faulty release must be counted, not masked by a timeout.
                let worker = scope.spawn(|| lab.call_as::<UploadCaller>(&frame));
                let end = Instant::now() + LIMIT;
                lab.receiver.set_nonblocking(true).unwrap();
                while !worker.is_finished() && Instant::now() < end {
                    if let Ok((socket, _)) = lab.receiver.accept() {
                        let (received, _) = lab.receive_socket(socket, OK, LIMIT).unwrap();
                        assert_delivery(&lab, received.as_bytes(), body.as_bytes());
                        panic!("single-file path released before batch approval");
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                let reply = worker.join().unwrap();
                lab.no_connection();
                assert_upload_reply(&reply, 422, "not_sent");
            });
        }
    }
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 4);
    assert!(
        events.iter().all(
            |e| e.operation == crate::Operation::FileUpload && e.verdict == Verdict::Incomplete
        )
    );
    drop(events);
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    Arc::get_mut(&mut session.snapshot)
        .unwrap()
        .independent_uploads = Some(true);
    let (reply, received) = delayed(
        &mut lab,
        frame.as_bytes(),
        frame.rfind("ordinary").unwrap(),
        true,
    );
    assert!(reply.starts_with("HTTP/1.1 200 "));
    assert_delivery(&lab, &received.unwrap(), body.as_bytes());
}

#[test]
fn a_first_refusal_and_a_lost_reply_never_claim_earlier_files_were_recalled() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let risk = upload(&lab, &form("first.txt", "fixture-canary"));
    let reply = lab.call_as::<UploadCaller>(&risk);
    lab.no_connection();
    assert_upload_reply(&reply, 403, "not_sent");
    let body = form("first.txt", "ordinary");
    let safe = upload(&lab, &body);
    thread::scope(|scope| {
        let provider = scope.spawn(|| lab.receive_bytes_once(b"invalid\r\n\r\n"));
        let reply = lab.call_as::<UploadCaller>(&safe);
        assert_delivery(&lab, &provider.join().unwrap(), body.as_bytes());
        assert_upload_reply(&reply, 502, "unknown");
    });
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].verdict, Verdict::UpstreamError);
    assert!(
        events
            .iter()
            .all(|event| event.operation == crate::Operation::FileUpload)
    );
}

#[test]
fn the_first_upload_is_reviewed_before_any_reference_and_cannot_approve_the_second() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    ordinary_query(&lab);
    let safe = form("notes.txt", "ordinary attachment");
    let frame = upload(&lab, &safe);
    let (reply, received) = delayed(
        &mut lab,
        frame.as_bytes(),
        frame.rfind("attachment").unwrap(),
        true,
    );
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{}"));
    assert_delivery(&lab, &received.unwrap(), safe.as_bytes());
    ordinary_query(&lab);
    let risk = upload(&lab, &form("notes.txt", "ordinary attachment\n13800000001"));
    let (reply, _) = delayed(
        &mut lab,
        risk.as_bytes(),
        risk.rfind("000001").unwrap(),
        false,
    );
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert!(!reply.contains(TOKEN) && !reply.contains(SECRET) && !reply.contains("13800000001"));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].verdict, Verdict::Sent);
    assert_eq!(events[1].verdict, Verdict::Privacy);
    assert!(
        events
            .iter()
            .all(|e| e.operation == crate::Operation::FileUpload)
    );
    assert_eq!(events[1].location, Location::Attachment(1));
    assert_upload_reply(&reply, 403, "not_sent");
    drop(events);
    denied(&lab, &risk, Verdict::Privacy);
}

const PUBLIC: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/examples/synthetic/01-public.docx"
));

fn word_frame(lab: &Lab, data: &[u8]) -> (Vec<u8>, Vec<u8>, usize) {
    let form = form("same.docx", "").replace(
        "text/plain",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    );
    let start = form.rfind(&format!("\r\n--{BOUNDARY}--")).unwrap();
    let body = [&form.as_bytes()[..start], data, &form.as_bytes()[start..]].concat();
    let head = upload(lab, "").replace(
        "Content-Length: 0",
        &format!("Content-Length: {}", body.len()),
    );
    let frame = [head.as_bytes(), &body].concat();
    (frame, body, head.len() + start + data.len() / 2)
}

#[test]
fn a_binary_upload_has_no_application_bytes_for_either_wrong_tls_identity() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let (frame, body, split) = word_frame(&lab, PUBLIC);
    for present in [PUBLIC, TOKEN.as_bytes(), SECRET.as_bytes()] {
        assert!(memchr::memmem::find(&frame, present).is_some());
    }
    // Queue the complete binary request before starting the client handshake.
    identity::wrong_recipient(
        &lab.endpoint.listener,
        &Receiver::new().unwrap(),
        &lab.endpoint.session.receiver.certificate,
        &frame,
    );
    lab.no_connection();
    assert!(lab.events.lock().unwrap().is_empty());
    let failed =
        identity::wrong_provider(&mut lab, |lab| lab.call_bytes_as::<UploadCaller>(&frame));
    assert_upload_reply(&failed, 502, "not_sent");
    assert!(
        failed.contains("upstream_unreachable") && failed.contains("模型服务不可达，本次未发送")
    );
    assert!(!failed.contains("same.docx"));
    let (reply, received) = delayed(&mut lab, &frame, split, true);
    assert!(reply.starts_with("HTTP/1.1 200 "));
    assert_delivery(&lab, &received.unwrap(), &body);
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [Verdict::UpstreamUnreachable, Verdict::Sent]
    );
}

#[test]
fn a_returned_id_is_not_approval_to_load_remote_content_on_the_next_request() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let data = form("first.txt", "ordinary");
    let frame = upload(&lab, &data);
    let response = thread::scope(|scope| {
        let reply_body = r#"{"id":"file-independent"}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply_body}",
            reply_body.len()
        );
        let receiver = &lab;
        let provider = scope.spawn(move || receiver.receive_bytes_once(reply.as_bytes()));
        let response = lab.call_as::<UploadCaller>(&frame);
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert_delivery(&lab, &provider.join().unwrap(), data.as_bytes());
        response
    });
    lab.no_connection();
    let value: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(value["id"], "file-independent");

    // Separate model and file adapters. Keep the exact same upstream host,
    // port, credentials, receiver and certificate, without a content witness.
    let model = Lab::with_provider(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        ReceiverProof::Temporary,
        &["responses", "files"],
        lab.receiver.try_clone().unwrap(),
        Receiver {
            certificate: lab.identity.certificate.clone(),
            config: lab.identity.config.clone(),
        },
    );
    blocked(
        &model,
        message(vec![json!({"type":"input_file","file_id":value["id"]})]),
        Verdict::Incomplete,
        Location::Request,
    );
    assert_eq!(
        model.events.lock().unwrap()[0].operation,
        crate::Operation::Request
    );
    model.allowed_once(&message(vec![inline("first.txt", "text/plain", b"ordinary")]).to_string());
    lab.no_connection();
    no_conversation(&lab);
}

#[test]
fn binary_upload_never_uses_a_previous_word_files_clearance() {
    const RISK: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/synthetic/04-header-text.docx"
    ));
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    for (data, allow) in [(PUBLIC, true), (RISK, false)] {
        let (frame, body, split) = word_frame(&lab, data);
        let (reply, received) = delayed(&mut lab, &frame, split, allow);
        if allow {
            assert!(reply.starts_with("HTTP/1.1 200 "));
            assert_delivery(&lab, &received.unwrap(), &body);
        } else {
            assert!(reply.starts_with("HTTP/1.1 403 ") && !reply.contains("same.docx"));
            assert!(
                !reply.contains(SECRET) && !reply.contains(TOKEN) && !reply.contains("13800000001")
            );
        }
    }
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|e| e.verdict).collect::<Vec<_>>(),
        [Verdict::Sent, Verdict::Privacy]
    );
    assert_eq!(events[1].location, Location::Attachment(1));
    assert_eq!(events[1].part, Some(crate::Part::Header));
}

#[test]
fn a_files_grant_cannot_exempt_metadata_or_an_unseen_second_part() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let plain = form("notes.txt", "ordinary");
    denied(
        &lab,
        &upload(&lab, &form("13800000001.txt", "ordinary")),
        Verdict::Privacy,
    );
    for value in [SECRET, TOKEN] {
        for body in [
            form("notes.txt", value),
            form(&format!("{value}.txt"), "ordinary"),
        ] {
            denied(&lab, &upload(&lab, &body), Verdict::Credential);
        }
        let boundary = upload(&lab, &plain.replace(BOUNDARY, value)).replace(
            &format!("boundary={BOUNDARY}"),
            &format!("boundary={value}"),
        );
        denied(&lab, &boundary, Verdict::Credential);
    }
    let mismatched = upload(&lab, &plain).replacen(BOUNDARY, "unrelated-boundary", 1);
    denied(&lab, &mismatched, Verdict::Incomplete);
    let extra = plain.replace(
        &format!("--{BOUNDARY}--"),
        &format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"later.txt\"\r\nContent-Type: text/plain\r\n\r\nfixture-canary\r\n--{BOUNDARY}--")
    );
    denied(&lab, &upload(&lab, &extra), Verdict::Incomplete);
    denied(
        &lab,
        &upload(&lab, &plain[..plain.len() - 3]),
        Verdict::Incomplete,
    );
}
