use super::*;

fn chunked_upload(lab: &Lab, body: &str) -> String {
    let frame = upload(lab, body);
    let (head, _) = frame.split_once("\r\n\r\n").unwrap();
    let head = head.replace(
        &format!("Content-Length: {}", body.len()),
        "Transfer-Encoding: chunked",
    );
    format!("{head}\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())
}

fn interrupted(lab: &Lab, frame: &str, budget: Duration, expected: Verdict) {
    let session = &lab.endpoint.session;
    let count = lab.events.lock().unwrap().len();
    let reply = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let (socket, _) = lab.endpoint.listener.accept().unwrap();
            session.handle_with_budget::<UploadCaller>(
                socket,
                &|event| lab.events.lock().unwrap().push(event),
                Instant::now() + Duration::from_millis(1000),
                budget,
            )
        });
        let mut client = connect(lab.addr(), &session.receiver).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        worker.join().unwrap().unwrap();
        reply
    });
    lab.no_connection();
    no_conversation(lab);
    assert_upload_reply(&reply, expected.status(), "not_sent");
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), count + 1);
    let event = &events[count];
    assert_eq!(event.operation, crate::Operation::FileUpload);
    assert_eq!(event.verdict, expected);
    if expected == Verdict::Cancelled {
        assert_eq!(event.inspection_us, 0);
    }
    assert!(session.snapshot.current());
    eprintln!(
        "files: {:?} elapsed_us={} upstream=0",
        expected, event.elapsed_us
    );
}

#[test]
fn a_complete_multipart_body_needs_the_final_http_chunk_and_an_in_time_review() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("first.txt", &"public notes\n".repeat(4096));
    let full = chunked_upload(&lab, &body);
    let unfinished = full.strip_suffix("0\r\n\r\n").unwrap();
    // Local authentication must fail before body handling. No upload
    // disposition or notification is attributable to this input.
    let wrong = chunked_upload(&lab, &form("first.txt", "public input"))
        .replace(TOKEN, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let response = lab.call_as::<UploadCaller>(&wrong);
    assert!(response.starts_with("HTTP/1.1 422 "));
    assert!(!response.contains("file_upload") && !response.contains(SECRET));
    assert!(lab.events.lock().unwrap().is_empty());
    lab.no_connection();
    no_conversation(&lab);

    interrupted(&lab, unfinished, REVIEW_LIMIT, Verdict::Cancelled);
    interrupted(&lab, &full, Duration::ZERO, Verdict::Unavailable);
    let risk = chunked_upload(&lab, &form("first.txt", "public notes\nfixture-canary"));
    interrupted(&lab, &risk, Duration::ZERO, Verdict::Document);
    let (reply, bytes) = lab.observe_delivery(
        || lab.call_as::<UploadCaller>(&full),
        |request| assert_delivery(&lab, request.as_bytes(), body.as_bytes()),
    );
    assert!(reply.starts_with("HTTP/1.1 200 ") && bytes.is_some());
    no_conversation(&lab);
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(events[3].verdict, Verdict::Sent);
    assert_eq!(events[3].operation, crate::Operation::FileUpload);
    eprintln!("files: body={} timely={}", body.len(), bytes.unwrap());
}
