use super::*;

#[test]
fn unsupported_model_frames_are_reported_without_ordinary_events() {
    let lab = Lab::new();
    let ordinary = lab.frame("/account/query", SAFE);
    let _ = lab.call(&ordinary);
    assert!(lab.events.lock().unwrap().is_empty());
    let malformed = lab
        .frame("/v1/responses", SAFE)
        .replace("application/json", "model/unknown");
    assert!(lab.call(&malformed).starts_with("HTTP/1.1 422 "));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::Incomplete);
    lab.no_connection();
}

#[test]
fn opaque_authentication_in_context_is_not_an_exemption() {
    let lab = Lab::new();
    let opaque = "SyntheticOpaqueValueForSameRequest22";
    for body in [
        json!({"model":"local-test","input":format!("explain {opaque}")}),
        json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":opaque}]}),
        json!({"model":"local-test","input":[{"role":"user","content":[
            {"type":"input_text","text":"SyntheticOpaque"},
            {"type":"input_text","text":"ValueForSameRequest22"}
        ]}]}),
    ] {
        let data = body.to_string().replace("Opaque", r"Op\u0061que");
        let head = lab.frame("/v1/responses", &data);
        let request = head.replacen(SECRET, opaque, 1);
        let output = lab.call(&request);
        assert!(output.starts_with("HTTP/1.1 403 "));
        assert!(!output.contains(opaque));
        lab.no_connection();
    }
}

#[test]
fn credential_observation_records_completion_separately_from_the_verdict() {
    const AUTH: &str = "SyntheticOpaqueValueForSameRequest22";
    const LOCAL: &str = "abcdefabcdefabcdefabcdefabcdefab";
    let mut lab = Lab::new();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { token, .. } = &mut session.admission else {
        unreachable!()
    };
    *token = Some(zeroize::Zeroizing::new(LOCAL.to_owned()));
    let request = |body: &str| {
        lab.frame("/v1/responses", body)
            .replacen(SECRET, AUTH, 1)
            .replace(
                "Content-Type:",
                &format!("X-RustGateway-Token: {LOCAL}\r\nContent-Type:"),
            )
    };
    let observation = |count: usize, verdict: Verdict, complete: bool| {
        let events = lab.events.lock().unwrap();
        assert_eq!(events.len(), count);
        assert_eq!(events.last().unwrap().verdict, verdict);
        let row = lab.endpoint.session.coverage.lock().unwrap();
        let record = json!(row.latest().unwrap());
        assert_eq!(record["count"], events.len());
        assert_eq!(record["complete"], complete);
        let visible = format!("{events:?} {record}");
        assert!(!visible.contains(AUTH) && !visible.contains(LOCAL) && !visible.contains(SECRET));
    };
    thread::scope(|s| {
        let received = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        assert!(lab.call(&request(SAFE)).starts_with("HTTP/1.1 200 "));
        let wire = received.join().unwrap();
        assert!(wire.ends_with(SAFE) && wire.matches(AUTH).count() == 1 && !wire.contains(LOCAL));
    });
    lab.no_connection();
    observation(1, Verdict::Sent, true);

    let text = |value: &str| json!({"type":"input_text","text":value});
    for (index, (first, last, verdict, complete)) in [
        // Same credential verdict, but an earlier policy hit interrupts inspection.
        (SECRET, text("later"), Verdict::Credential, false),
        (AUTH, text(SECRET), Verdict::Credential, false),
        (
            AUTH,
            json!({"type":"unavailable"}),
            Verdict::Incomplete,
            false,
        ),
        (AUTH, text("later"), Verdict::Credential, true),
        (LOCAL, text("later"), Verdict::Credential, true),
    ]
    .into_iter()
    .enumerate()
    {
        let body =
            json!({"model":"local-test","input":[{"role":"user","content":[text(first),last]}]})
                .to_string();
        let reply = lab.call(&request(&body));
        assert!(reply.starts_with(&format!("HTTP/1.1 {} ", verdict.status())));
        assert!(!reply.contains(AUTH) && !reply.contains(LOCAL) && !reply.contains(SECRET));
        lab.no_connection();
        observation(index + 2, verdict, complete);
    }
}

#[test]
fn a_short_bearer_disclosure_is_denied_but_a_plain_letter_is_delivered_once() {
    let lab = Lab::new();
    let request = |body: &str| lab.frame("/v1/responses", body).replacen(SECRET, "Z", 1);
    let clear = json!({"model":"local-test","input":"use Z in the formula"}).to_string();
    thread::scope(|s| {
        let peer = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        assert!(lab.call(&request(&clear)).starts_with("HTTP/1.1 200 "));
        let wire = peer.join().unwrap();
        assert_eq!(wire.matches("\r\nAuthorization: Bearer Z\r\n").count(), 1);
        assert!(wire.ends_with(&clear));
    });
    lab.no_connection();
    for input in [
        json!("Bearer Z"),
        json!([{"type":"function_call_output","call_id":"call_1","output":"copied bearer Z"}]),
    ] {
        let body = json!({"model":"local-test","input":input}).to_string();
        let answer = lab.call(&request(&body));
        assert!(answer.starts_with("HTTP/1.1 403 ") && !answer.contains("Bearer Z"));
        lab.no_connection();
        assert_eq!(
            lab.events.lock().unwrap().last().unwrap().verdict,
            Verdict::Credential
        );
    }
}

#[test]
fn short_credential_and_tool_keyword_controls_have_independent_delivery_counts() {
    let lab = Lab::new();
    let safe = json!({
        "model":"local-test","input":"check the request",
        "tools":[{"type":"function","name":"search","description":"get one row",
            "parameters":{"type":"object","properties":{"location":{"type":"string"}},"additionalProperties":false}
        }]
    });
    for token in [
        "Q7rX9zpA23",
        "description",
        "additionalProperties",
        "string",
    ] {
        let actual = |body: &str| lab.frame("/v1/responses", body).replacen(SECRET, token, 1);
        thread::scope(|s| {
            let received = s.spawn(|| {
                lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
            });
            let approved = safe.to_string();
            assert!(lab.call(&actual(&approved)).starts_with("HTTP/1.1 200 "));
            let wire = received.join().unwrap();
            let (headers, body) = wire.split_once("\r\n\r\n").unwrap();
            assert!(body == approved);
            assert_eq!(headers.matches("Authorization:").count(), 1);
            assert!(
                headers
                    .lines()
                    .any(|l| l == format!("Authorization: Bearer {token}"))
            );
        });
        lab.no_connection();
        for location in [Location::Input, Location::Tool] {
            let mut pasted = safe.clone();
            if location == Location::Input {
                pasted["input"] = json!(format!("please check {token} today"));
            } else {
                pasted["tools"][0]["description"] = json!(format!("look up ({token})"));
            }
            let reply = lab.call(&actual(&pasted.to_string()));
            assert!(reply.starts_with("HTTP/1.1 403 ") && !reply.contains(token));
            lab.no_connection();
            let events = lab.events.lock().unwrap();
            let event = events.last().unwrap();
            assert_eq!(
                (event.verdict, event.location),
                (Verdict::Credential, location)
            );
        }
    }
}

#[test]
fn metadata_and_extracted_files_cannot_reuse_the_auth_header_as_model_input() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::io::Cursor;
    use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
    const OPAQUE: &str = "OpaqueSameRequestValue42";
    // Embed a split echo inside a compressed, otherwise valid Word package.
    let sample = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/synthetic/01-public.docx"
    ));
    let mut src = ZipArchive::new(Cursor::new(sample)).unwrap();
    let mut dest = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..src.len() {
        let mut entry = src.by_index(i).unwrap();
        let path = entry.name().unwrap().into_owned();
        dest.start_file(&path, SimpleFileOptions::default())
            .unwrap();
        if path == "word/document.xml" {
            let mut xml = String::new();
            entry.read_to_string(&mut xml).unwrap();
            let added = "<w:body><w:p><w:r><w:t>OpaqueSame</w:t></w:r><w:r><w:t>RequestValue42</w:t></w:r></w:p>";
            dest.write_all(xml.replacen("<w:body>", added, 1).as_bytes())
                .unwrap();
        } else {
            io::copy(&mut entry, &mut dest).unwrap();
        }
    }
    let word = dest.finish().unwrap().into_inner();
    assert!(memchr::memmem::find(&word, OPAQUE.as_bytes()).is_none());
    let file = |name: &str, mime: &str, data: &[u8]| {
        json!({
            "model":"local-test","input":[{"role":"user","content":[{
                "type":"input_file","filename":name,"file_data":format!("data:{mime};base64,{}", STANDARD.encode(data))
            }]}]
        })
    };
    let lab = Lab::new();
    for (payload, location) in [
        (
            json!({"model":"local-test","input":"ordinary","metadata":{"type":OPAQUE}}),
            Location::Metadata,
        ),
        (
            json!({"model":"local-test","input":"ordinary","client_metadata":{(OPAQUE):"ordinary"}}),
            Location::Metadata,
        ),
        (
            file(
                "notes.txt",
                "text/plain",
                br#"{"result":"OpaqueSa\u006deRequestValue42"}"#,
            ),
            Location::Attachment(1),
        ),
        (
            file(
                "report.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                &word,
            ),
            Location::Attachment(1),
        ),
    ] {
        let body = payload.to_string();
        let frame = lab
            .frame("/v1/responses", &body)
            .replacen(SECRET, OPAQUE, 1);
        let response = lab.call(&frame);
        assert!(response.starts_with("HTTP/1.1 403 ") && !response.contains(OPAQUE));
        lab.no_connection();
        let events = lab.events.lock().unwrap();
        let event = events.last().unwrap();
        assert_eq!(
            (event.verdict, event.location),
            (Verdict::Credential, location)
        );
    }
    thread::scope(|s| {
        let received = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        let safe = lab.frame("/v1/responses", SAFE).replacen(SECRET, OPAQUE, 1);
        assert!(lab.call(&safe).starts_with("HTTP/1.1 200 "));
        let provider = received.join().unwrap();
        assert!(provider.ends_with(SAFE) && provider.matches(OPAQUE).count() == 1);
    });
    lab.no_connection();
}

#[test]
fn untrusted_host_header_and_ordinary_query_cannot_generate_owner_notices() {
    let lab = Lab::new();
    let changed = lab
        .frame("/v1/responses", SAFE)
        .replace(&lab.addr().to_string(), "other.example.invalid");
    assert!(lab.call(&changed).starts_with("HTTP/1.1 422 "));
    assert!(lab.events.lock().unwrap().is_empty());
    lab.no_connection();
}

#[test]
fn only_the_verified_recipient_and_program_can_use_a_bound_session() {
    let mut lab = Lab::new();
    // Another receiver has a valid name and an independently trusted root.
    // It must never be contacted with this application's original credential.
    let alternate = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let other = Receiver::new().unwrap();
    let port = alternate.local_addr().unwrap().port();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let target = Arc::get_mut(&mut session.route.target).unwrap();
    target.authority = format!("api.example.invalid:{port}");
    target.transport = Upstream::for_test("api.example.invalid", port, other.certificate).unwrap();
    thread::scope(|s| {
        let server = s.spawn(|| lab.operate::<SyntheticCaller>());
        assert!(connect(lab.addr(), &lab.endpoint.session.receiver).is_err());
        assert!(server.join().unwrap().is_err());
    });
    alternate.set_nonblocking(true).unwrap();
    assert!(matches!(alternate.accept(), Err(e) if e.kind()==io::ErrorKind::WouldBlock));
    assert!(lab.events.lock().unwrap().is_empty());
    lab.no_connection();
}

#[test]
fn local_authentication_is_session_bound_and_never_reaches_the_provider() {
    let mut lab = Lab::new();
    let key = "1234567890abcdef1234567890abcdef";
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { token, .. } = &mut session.admission else {
        unreachable!()
    };
    *token = Some(zeroize::Zeroizing::new(key.to_owned()));
    let base = lab.frame("/v1/responses", SAFE);
    let with_token = |token: &str| {
        base.replace(
            "Content-Type:",
            &format!("X-RustGateway-Token: {token}\r\nContent-Type:"),
        )
    };
    for frame in [
        base.clone(),
        with_token("00000000000000000000000000000000"),
        with_token(key).replace(SECRET, key),
        base.replace("Content-Type:", "X-Unverified: y\r\nContent-Type:"),
        with_token("00000000000000000000000000000000")
            .replace("Content-Type:", "X-Unverified: y\r\nContent-Type:"),
        with_token(key).replace(
            "Content-Type:",
            &format!("X-RustGateway-Token: {key}\r\nContent-Type:"),
        ),
    ] {
        let response = lab.call(&frame);
        assert!(response.starts_with("HTTP/1.1 422 ") && !response.contains(key));
        lab.no_connection();
    }
    assert!(lab.events.lock().unwrap().is_empty());
    assert!(
        lab.endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .is_none()
    );
    thread::scope(|s| {
        let received = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        assert!(lab.call(&with_token(key)).starts_with("HTTP/1.1 200 "));
        let request = received.join().unwrap();
        assert!(
            request.contains(SECRET)
                && !request.contains(key)
                && !request.contains("X-RustGateway-Token")
        );
    });
    lab.no_connection();
}

#[test]
fn simultaneous_revocation_or_expiry_during_owner_check_stops_release() {
    for expired in [false, true] {
        let mut lab = Lab::new();
        let _incoming = get_socket(lab.addr()).unwrap();
        let (socket, _) = lab.endpoint.listener.accept().unwrap();
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        if expired {
            Arc::get_mut(&mut session.route.target)
                .unwrap()
                .expire_after(Duration::from_millis(50));
        }
        let binding = session
            .admission
            .binding(&session.route, &session.receiver)
            .unwrap();
        let check = session.authorize(&socket, &binding, || {
            if expired {
                thread::sleep(Duration::from_millis(60));
            } else {
                let file = lab.folder.join("gateway.json");
                let original = fs::read(&file).unwrap();
                fs::write(&file, b"{}").unwrap();
                assert!(!session.snapshot.current());
                fs::write(&file, original).unwrap();
            }
            true
        });
        assert_eq!(check, Err(UNAVAILABLE));
        drop(binding);
        lab.no_connection();
    }
}

#[test]
fn file_replacement_during_the_last_owner_check_revokes_an_already_checked_request() {
    for name in ["gateway.json", "policy.json"] {
        let lab = Lab::new();
        let session = &lab.endpoint.session;
        let _client = get_socket(lab.addr()).unwrap();
        let (socket, _) = lab.endpoint.listener.accept().unwrap();
        let binding = session
            .admission
            .binding(&session.route, &session.receiver)
            .unwrap();
        let path = lab.folder.join(name);
        let original = fs::read(&path).unwrap();
        let mut replacement = original.clone();
        replacement[1] = b' ';
        assert!(session.authorize(&socket, &binding, || true).is_ok());
        let at_write = session.authorize(&socket, &binding, || {
            fs::write(&path, &replacement).unwrap();
            true
        });
        fs::write(&path, original).unwrap();
        assert_eq!(at_write, Err(UNAVAILABLE));
        assert_eq!(
            session.authorize(&socket, &binding, || true),
            Err(UNAVAILABLE)
        );
        lab.no_connection();
    }
}

#[test]
fn service_termination_invalidates_queued_and_in_flight_sessions() {
    let lab = Lab::new();
    let session = &lab.endpoint.session;
    let lifetime = ServiceLifetime(session.snapshot.clone());
    let _incoming = get_socket(lab.addr()).unwrap();
    let (socket, _) = lab.endpoint.listener.accept().unwrap();
    let binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    assert!(session.authorize(&socket, &binding, || true).is_ok());
    drop(lifetime);
    assert_eq!(
        session.authorize(&socket, &binding, || true),
        Err(UNAVAILABLE)
    );
    identity::stopped_before_data::<SyntheticCaller>(
        &lab,
        &session.receiver.certificate,
        &lab.frame("/v1/responses", SAFE),
    );
    lab.no_connection();
    let restarted = Lab::new();
    restarted.no_connection();
    restarted.allowed_once(SAFE);
}
