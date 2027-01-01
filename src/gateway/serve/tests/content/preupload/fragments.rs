//! Independent upload requests and transport chunks have distinct review boundaries.
use super::*;

fn two_chunks(lab: &Lab, body: &str, cut: usize) -> (String, usize) {
    let head = upload(lab, "").replace("Content-Length: 0", "Transfer-Encoding: chunked");
    let (first, last) = body.split_at(cut);
    assert!(!first.is_empty() && !last.is_empty());
    let prefix = format!("{head}{:x}\r\n{first}\r\n", first.len());
    let frame = format!("{prefix}{:x}\r\n{last}\r\n0\r\n\r\n", last.len());
    (frame, prefix.len())
}

#[test]
fn a_privacy_marker_split_across_http_chunks_is_blocked_as_one_file() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("notes.txt", "ordinary 13800000001");
    let (frame, split) = two_chunks(&lab, &body, body.rfind("000001").unwrap());
    assert!(
        !frame.contains("13800000001"),
        "the fixture must split the marker across HTTP chunks, not just TLS writes"
    );
    let (reply, received) = delayed(&mut lab, frame.as_bytes(), split, false);
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert!(!reply.contains("13800000001") && !reply.contains(TOKEN) && !reply.contains(SECRET));
    assert!(received.is_none());
    let events = lab.events.lock().unwrap();
    assert_eq!(events[0].verdict, Verdict::Privacy);
    assert_eq!(events[0].location, Location::Attachment(1));
}

#[test]
fn safe_http_chunks_are_reassembled_and_delivered_once() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("notes.txt", "ordinary 13800public");
    let (frame, split) = two_chunks(&lab, &body, body.rfind("public").unwrap());
    let (reply, received) = delayed(&mut lab, frame.as_bytes(), split, true);
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{}"));
    assert_delivery(&lab, &received.unwrap(), body.as_bytes());
    assert_eq!(lab.events.lock().unwrap()[0].verdict, Verdict::Sent);
}

#[test]
fn first_fragment_retry_and_later_fragment_never_leave_as_independent_files() {
    let mut lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("notes.txt", "ordinary");
    let frame = upload(&lab, &body);
    // Both fragments contain identical, harmless bytes. Only the headers
    // distinguish these requests from a complete, independent file.
    let len = body.len();
    let total = 2 * len;
    for (initial, later) in [
        (
            format!("Content-Range: bytes 0-{}/{total}", len - 1),
            format!("Content-Range: bytes {len}-{}/{total}", total - 1),
        ),
        (
            "Upload-Offset: 0".to_owned(),
            format!("Upload-Offset: {len}"),
        ),
    ] {
        for header in [&initial, &initial, &later] {
            let fragment = frame.replacen("\r\n\r\n", &format!("\r\n{header}\r\n\r\n"), 1);
            denied(&lab, &fragment, Verdict::Incomplete);
        }
    }
    let split = frame.rfind("ordinary").unwrap();
    let (reply, received) = delayed(&mut lab, frame.as_bytes(), split, true);
    assert!(reply.starts_with("HTTP/1.1 200 "));
    assert_delivery(&lab, &received.unwrap(), body.as_bytes());
    let events = lab.events.lock().unwrap();
    assert_eq!(events.last().unwrap().verdict, Verdict::Sent);
}

#[test]
fn unknown_part_routes_are_not_treated_as_identified_model_operations() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let frame = upload(&lab, &form("notes.txt", "ordinary"));
    for path in ["/v1/uploads/fixture/parts", "/v1/files?partNumber=1"] {
        let request = frame.replacen("/v1/files", path, 1);
        let reply = lab.call_as::<UploadCaller>(&request);
        lab.no_connection();
        assert!(reply.starts_with("HTTP/1.1 422 "));
        assert!(!reply.contains(TOKEN) && !reply.contains(path) && !reply.contains("notes.txt"));
        assert!(lab.events.lock().unwrap().is_empty());
        no_conversation(&lab);
    }
}

fn interrupted(lab: &Lab, unfinished: &str) {
    thread::scope(|scope| {
        let gateway = scope.spawn(|| lab.operate::<UploadCaller>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        client.write_all(unfinished.as_bytes()).unwrap();
        // End TLS input early. Only the local decision and upstream silence
        // can be asserted, not receipt of an HTTP error by the caller.
        client.conn.send_close_notify();
        client.flush().unwrap();
        gateway.join().unwrap().unwrap();
    });
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Incomplete);
    no_conversation(lab);
}

#[test]
fn an_interrupted_chunked_upload_cannot_release_even_a_complete_multipart_body() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let body = form("notes.txt", "ordinary 13800public");
    let (frame, _) = two_chunks(&lab, &body, body.rfind("public").unwrap());
    interrupted(&lab, frame.strip_suffix("0\r\n\r\n").unwrap());
}

#[test]
fn a_short_fixed_length_upload_cannot_release_the_prefix() {
    let lab = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let frame = upload(&lab, &form("notes.txt", "ordinary attachment"));
    interrupted(&lab, &frame[..frame.rfind("attachment").unwrap()]);
}

fn measure_complete_form(lab: &Lab, body: &str) -> (String, Option<usize>) {
    let frame = upload(lab, body);
    thread::scope(|s| {
        let request = s.spawn(|| lab.call_as::<UploadCaller>(&frame));
        let end = Instant::now() + LIMIT;
        lab.receiver.set_nonblocking(true).unwrap();
        let mut observed = None;
        loop {
            match lab.receiver.accept() {
                Ok((socket, _)) => {
                    let (bytes, total) = lab.receive_socket(socket, OK, LIMIT).unwrap();
                    assert_delivery(lab, bytes.as_bytes(), body.as_bytes());
                    assert_eq!(total, bytes.len());
                    assert!(
                        observed.replace(total).is_none(),
                        "duplicate application data"
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if request.is_finished() {
                        break;
                    }
                    assert!(Instant::now() < end);
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => panic!("storage observation unavailable"),
            }
        }
        let reply = request.join().unwrap();
        lab.no_connection();
        (reply, observed)
    })
}

#[test]
fn files_permission_and_independent_policy_cannot_certify_unmarked_fragments() {
    let unknown = lab_for(ReceiverProof::FilesWithoutBoundary, &["responses", "files"]);
    let complete = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    for lab in [&unknown, &complete] {
        assert_eq!(
            lab.endpoint.session.snapshot.independent_uploads,
            Some(true)
        );
        assert!(lab.endpoint.session.admits(Protocol::Files));
    }
    // Ordinary complete multipart bodies, identical names, no range or offset.
    // No span, timestamp, or client-supplied label proves they are independent.
    let first = form("notes.txt", "ordinary fixture-");
    let last = form("notes.txt", "canary");
    let whole = form("notes.txt", "ordinary fixture-canary");
    let (safe, approved) = measure_complete_form(&complete, &first);
    assert!(safe.starts_with("HTTP/1.1 200 ") && approved.is_some());
    let (tail, second) = measure_complete_form(&complete, &last);
    assert!(tail.starts_with("HTTP/1.1 200 ") && second.is_some());
    let (risk, joined) = measure_complete_form(&complete, &whole);
    assert_upload_reply(&risk, 403, "not_sent");
    assert!(joined.is_none());
    let outcomes = [&first, &first, &last].map(|body| measure_complete_form(&unknown, body));
    let measured = outcomes
        .each_ref()
        .map(|(_, received)| received.unwrap_or(0));
    println!("unknown file boundary: first/retry/tail storage bytes={measured:?}");
    assert_eq!(
        measured, [0; 3],
        "unverified fragments left before a complete review"
    );
    for (response, observed) in outcomes {
        assert!(observed.is_none());
        assert_upload_reply(&response, 422, "not_sent");
    }
    let events = unknown.events.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert!(
        events.iter().all(
            |e| e.operation == crate::Operation::FileUpload && e.verdict == Verdict::Incomplete
        )
    );
}

#[test]
fn changing_the_file_boundary_proof_invalidates_both_old_listeners() {
    for (initial, replacement) in [
        (
            ReceiverProof::FilesOnly,
            ReceiverProof::FilesWithoutBoundary,
        ),
        (
            ReceiverProof::FilesWithoutBoundary,
            ReceiverProof::FilesOnly,
        ),
    ] {
        let mut lab = lab_for(initial, &["responses", "files"]);
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        assert!(session.current_binding().is_ok());
        let Admission::Isolated { proof, .. } = &mut session.admission else {
            unreachable!()
        };
        *proof = replacement;
        assert!(
            session.current_binding().is_err(),
            "old route reused after file semantics changed"
        );
        assert!(session.snapshot.revoked());
        thread::scope(|s| {
            let gateway = s.spawn(|| lab.operate::<UploadCaller>());
            let client = connect(lab.addr(), &lab.endpoint.session.receiver);
            if let Ok(client) = &client {
                let _ = client.sock.shutdown(std::net::Shutdown::Both);
            }
            assert!(client.is_err());
            assert!(gateway.join().unwrap().is_err());
        });
        lab.no_connection();
        assert!(lab.events.lock().unwrap().is_empty());
    }
}

#[test]
fn request_fields_headers_and_local_policy_cannot_grant_a_file_boundary() {
    let lab = lab_for(ReceiverProof::FilesWithoutBoundary, &["responses", "files"]);
    let body = form("notes.txt", "ordinary");
    let original = upload(&lab, &body);
    let session = &lab.endpoint.session;
    assert!(session.admits(Protocol::Files));
    assert!(!session.current_binding().unwrap().whole_file_per_request());
    for key in ["whole_file_per_request", "independent_uploads"] {
        let claimed = body.replace(
            "name=\"purpose\"",
            &format!("name=\"{key}\"\r\n\r\ntrue\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"purpose\""),
        );
        let header = key.replace('_', "-");
        let extra = original.replacen(
            "\r\n\r\n",
            &format!("\r\nX-RustGateway-{header}: true\r\n\r\n"),
            1,
        );
        for request in [upload(&lab, &claimed), extra, original.clone()] {
            let response = lab.call_as::<UploadCaller>(&request);
            assert!(response.starts_with("HTTP/1.1 422 "));
            assert!(!response.contains(TOKEN) && !response.contains(SECRET));
            assert!(!session.current_binding().unwrap().whole_file_per_request());
            lab.no_connection();
        }
    }
    // Test the same policy loader used by the command, without modifying a
    // real policy or reusing the synthetic adapter's independent grant.
    let file = lab.folder.join("gateway.json");
    let policy = lab.folder.join("policy.json");
    let baseline = LocalGateway::load(&file, None).unwrap();
    assert_eq!(baseline.snapshot.independent_uploads, None);
    assert!(!baseline.has_verified_route());
    for key in ["whole_file_per_request", "independent_uploads"] {
        let mut invalid: Value = serde_json::from_str(POLICY).unwrap();
        invalid[key] = json!(true);
        fs::write(&policy, invalid.to_string()).unwrap();
        assert!(LocalGateway::load(&file, None).is_err());
    }
    lab.no_connection();
}
