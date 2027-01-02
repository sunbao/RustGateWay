//! Synthetic model submissions only. A Responses fixture cannot establish a
//! third-party application's actual first hop or remote retrieval semantics.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

mod corpus;
mod drafts;
#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
mod mixed;
mod preupload;
mod remote;

fn blocked(lab: &Lab, payload: Value, expected: Verdict, location: Location) {
    let before = lab.events.lock().unwrap().len();
    let answer = lab.call(&lab.frame("/v1/responses", &payload.to_string()));
    lab.no_connection();
    assert!(answer.starts_with(&format!("HTTP/1.1 {} ", expected.status())));
    assert!(!answer.contains("13800000001"));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), before + 1);
    let last = &events[before];
    assert_eq!((last.verdict, last.location), (expected, location));
}

#[test]
fn drafted_text_and_automatic_context_are_separate_model_inputs() {
    let lab = Lab::new();
    let items = [
        (
            json!({"model":"local-test","input":[{"role":"user","content":[
                {"type":"input_text","text":"first draft "},{"type":"input_text","text":"13800"},
                {"type":"input_text","text":"000001"}
            ]}]}),
            Location::Input,
        ),
        (
            json!({"model":"local-test","input":"explain this","instructions":"project rules 13800000001"}),
            Location::Instructions,
        ),
        (
            json!({"model":"local-test","input":[
                {"role":"assistant","content":"compressed context 13800000001"},
                {"role":"user","content":"continue"}
            ]}),
            Location::History,
        ),
    ];
    for (payload, location) in items {
        let clean = payload.to_string().replace("13800", "public");
        lab.allowed_once(&clean);
        blocked(&lab, payload, Verdict::Privacy, location);
    }
    // This marker comes from the policy loaded before opening the test port.
    blocked(
        &lab,
        json!({"model":"local-test","input":"continue","instructions":"fixture-canary"}),
        Verdict::Document,
        Location::Instructions,
    );
}

pub(super) fn inline(name: &str, mime: &str, data: &[u8]) -> Value {
    json!({"type":"input_file","filename":name,
        "file_data":format!("data:{mime};base64,{}",STANDARD.encode(data))})
}

pub(super) fn message(parts: Vec<Value>) -> Value {
    json!({"model":"local-test","input":[{"role":"user","content":parts}]})
}

#[test]
fn a_late_attachment_or_unreadable_image_stops_the_entire_message() {
    const IMAGE: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/synthetic/number.png"
    ));
    let lab = Lab::new();
    let first = inline("public.txt", "text/plain", b"hello");
    let public = inline("notes.txt", "text/plain", b"ordinary notes");
    lab.allowed_once(&message(vec![first.clone(), public]).to_string());
    for part in [
        inline("notes.txt", "text/plain", b"ordinary notes\n13800000001"),
        inline("13800000001.txt", "text/plain", b"ordinary notes"),
    ] {
        blocked(
            &lab,
            message(vec![first.clone(), part]),
            Verdict::Privacy,
            Location::Attachment(2),
        );
    }
    // Lab::new deliberately does not load an OCR engine.
    blocked(
        &lab,
        message(vec![json!({"type":"input_image",
        "image_url":format!("data:image/png;base64,{}",STANDARD.encode(IMAGE))})]),
        Verdict::Incomplete,
        Location::Image(1),
    );
    blocked(
        &lab,
        message(vec![
            first,
            inline("incomplete.txt", "text/plain", &[0xff, 0xf0]),
        ]),
        Verdict::Incomplete,
        Location::Attachment(2),
    );
}

#[test]
fn inline_rows_match_registered_pairs_without_combining_different_records() {
    let mut lab = Lab::new();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    Arc::get_mut(&mut session.snapshot)
        .unwrap()
        .policy
        .register_csv("姓名,部门\n示例甲,北区\n示例乙,南区\n", &["姓名", "部门"])
        .unwrap();
    let report = |rows: &str| message(vec![inline("members.csv", "text/csv", rows.as_bytes())]);
    lab.allowed_once(&report("姓名,部门\n示例甲,南区\n示例乙,北区\n").to_string());
    blocked(
        &lab,
        report("姓名,部门\n示例甲,南区\n示例乙,南区\n"),
        Verdict::SameRecord,
        Location::Attachment(1),
    );
}

#[test]
fn responses_recipe_refuses_independent_uploads_before_any_provider_connection() {
    let lab = Lab::new();
    // This recipe grants no Files scope, even for a complete public upload.
    // This exercises refusal only, not an authorized third-party upload.
    for data in ["ordinary", "ordinary\n13800000001"] {
        let body = format!(
            "--fixture123\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n\
             --fixture123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n{data}\r\n--fixture123--\r\n"
        );
        let frame = lab.frame("/v1/files", &body).replace(
            "application/json",
            "multipart/form-data; boundary=fixture123",
        );
        let answer = lab.call(&frame);
        lab.no_connection();
        assert!(answer.starts_with("HTTP/1.1 422 "));
        assert!(!answer.contains("13800000001"));
    }
    let reports = lab.events.lock().unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|e| e.verdict == Verdict::Incomplete));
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

#[test]
fn structured_tool_result_does_not_bypass_attachment_and_image_checks() {
    let lab = Lab::new();
    let tool = |part: Value| {
        json!({
            "model":"local-test", "input":[
                {"role":"user","content":[inline("public.txt","text/plain",b"hello")]},
                {"type":"function_call_output","call_id":"call_1","output":[part]}
            ]
        })
    };
    lab.allowed_once(&tool(inline("summary.txt", "text/plain", b"ordinary")).to_string());
    blocked(
        &lab,
        tool(inline("summary.txt", "text/plain", b"result 13800000001")),
        Verdict::Privacy,
        Location::Attachment(2),
    );
    let with_image = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/synthetic/03-header-image.docx"
    ));
    let word = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    blocked(
        &lab,
        tool(inline("report.docx", word, with_image)),
        Verdict::Incomplete,
        Location::Attachment(2),
    );
    assert_eq!(
        lab.events.lock().unwrap().last().unwrap().part,
        Some(crate::Part::HeaderImage)
    );
}

// A separate synthetic business service receives this request directly. This
// control measures the two independent listeners, not system-wide steering.
fn ordinary_query(lab: &Lab) {
    let count = lab.events.lock().unwrap().len();
    let office = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut user = get_socket(office.local_addr().unwrap()).unwrap();
    let (mut service, _) = office.accept().unwrap();
    service.set_read_timeout(Some(LIMIT)).unwrap();
    let query = b"ordinary sync 13800000001";
    user.write_all(query).unwrap();
    let mut received = vec![0; query.len()];
    service.read_exact(&mut received).unwrap();
    assert!(received.as_slice() == query);
    service.write_all(b"ok").unwrap();
    let mut status = [0; 2];
    user.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"ok");
    assert_eq!(lab.events.lock().unwrap().len(), count);
    lab.no_connection();
}

#[test]
fn business_queries_remain_separate_from_tool_models_fallback_and_late_output() {
    let lab = Lab::new();
    ordinary_query(&lab);
    assert!(
        lab.endpoint
            .session
            .coverage
            .lock()
            .unwrap()
            .latest()
            .is_none()
    );
    lab.allowed_once(SAFE);
    for model in ["tool-model", "backup-model"] {
        lab.allowed_once(&json!({"model":model,"input":"explain this"}).to_string());
        blocked(
            &lab,
            json!({"model":model,"input":"explain this 13800000001"}),
            Verdict::Privacy,
            Location::Input,
        );
        ordinary_query(&lab);
    }
    let tool = |tail: &str| {
        json!({"model":"local-test","input":[
            {"type":"function_call","call_id":"call_1","name":"sum","arguments":"{}"},
            {"type":"function_call_output","call_id":"call_1","output":[
                {"type":"input_text","text":"ordinary output"},
                {"type":"input_text","text":tail}
            ]}
        ]})
    };
    blocked(&lab, tool(SECRET), Verdict::Credential, Location::Tool);
    ordinary_query(&lab);
    lab.allowed_once(&tool("corrected").to_string());
}

#[test]
fn routing_key_is_inspected_but_cannot_clear_an_unverified_remote_reference() {
    let lab = Lab::new();
    let reference = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    reference.set_nonblocking(true).unwrap();
    let url = format!("https://{}/project", reference.local_addr().unwrap());
    let route = json!({"model":"local-test","input":"continue","prompt_cache_key":"fixture-route"});
    lab.allowed_once(&route.to_string());
    let mut sensitive = route.clone();
    sensitive["prompt_cache_key"] = json!("13800000001");
    blocked(&lab, sensitive, Verdict::Privacy, Location::Metadata);
    for (key, value) in [
        ("previous_response_id", json!("fixture-history")),
        ("conversation", json!({"id":"fixture-history"})),
        ("memory_id", json!("revision-a")),
        ("memory_id", json!("revision-b")),
        (
            "tools",
            json!([{"type":"file_search","vector_store_ids":["fixture-store"]}]),
        ),
        ("tools", json!([{"type":"mcp","server_url":url}])),
    ] {
        let mut payload = route.clone();
        payload[key] = value;
        blocked(&lab, payload, Verdict::Incomplete, Location::Request);
    }
    for file in [
        json!({"type":"input_file","file_id":"remote-file"}),
        json!({"type":"input_file","file_url":url}),
    ] {
        blocked(
            &lab,
            message(vec![file]),
            Verdict::Incomplete,
            Location::Request,
        );
    }
    blocked(
        &lab,
        message(vec![json!({"type":"input_image","image_url":url})]),
        Verdict::Incomplete,
        Location::Image(1),
    );
    assert!(matches!(reference.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn first_chunk_of_model_draft_is_not_sent_before_the_sensitive_tail() {
    let lab = Lab::new();
    thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<SyntheticCaller>());
        let mut client = connect(lab.addr(), &lab.endpoint.session.receiver).unwrap();
        let prefix = r#"{"model":"local-test","input":"draft 13800"#;
        let tail = r#"000001"}"#;
        let header = lab
            .frame("/v1/responses", "")
            .replace("Content-Length: 0", "Transfer-Encoding: chunked");
        write!(client, "{header}{:x}\r\n{prefix}\r\n", prefix.len()).unwrap();
        client.flush().unwrap();
        client
            .sock
            .set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        assert!(matches!(client.sock.peek(&mut [0u8;1]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)));
        client.sock.set_read_timeout(Some(LIMIT)).unwrap();
        assert!(lab.events.lock().unwrap().is_empty());
        lab.no_connection();
        write!(client, "{:x}\r\n{tail}\r\n0\r\n\r\n", tail.len()).unwrap();
        client.flush().unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        gateway.join().unwrap().unwrap();
        lab.no_connection();
        assert!(answer.starts_with("HTTP/1.1 403 "));
        assert!(!answer.contains(SECRET) && !answer.contains("13800000001"));
        let events = lab.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].verdict, Verdict::Privacy);
    });
}

#[cfg(any(target_os = "macos", all(windows, target_arch = "x86_64")))]
#[test]
#[ignore = "requires the platform distribution's local OCR engine and model"]
fn offline_ocr_checks_pasted_images_word_headers_and_retained_history_over_tls() {
    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/examples/synthetic/",
                $file
            ))
        };
    }
    let mut lab = Lab::new();
    // A copied offline harness must check its own engine. A missing or
    // damaged copy must not silently pass using the developer's directory.
    let ocr = if let Some(local) = std::env::var_os("RUSTGATEWAY_CHECK_LOCAL_OCR") {
        assert!(local == "1");
        std::env::current_exe().unwrap().with_file_name("ocr")
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(if cfg!(target_os = "macos") {
            "dist/RustGateway-macOS/ocr"
        } else {
            "dist/RustGateway/ocr"
        })
    };
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let policy = &mut Arc::get_mut(&mut session.snapshot).unwrap().policy;
    policy.enable_ocr(&ocr).unwrap();
    policy
        .register_visual(fixture!("ordinary.png"), "示例说明书\n请检查编译错误")
        .unwrap();
    let image = |png: &[u8]| json!({"type":"input_image","image_url":format!("data:image/png;base64,{}", STANDARD.encode(png))});
    let ask = json!({"type":"input_text","text":"review this report"});
    let pasted = image(fixture!("contact.png"));
    blocked(
        &lab,
        message(vec![ask.clone(), pasted.clone()]),
        Verdict::Privacy,
        Location::Image(1),
    );

    let word = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    let documents = |third: &[u8]| {
        vec![
            ask.clone(),
            inline("first.docx", word, fixture!("01-public.docx")),
            inline("second.docx", word, fixture!("02-public.docx")),
            inline("third.docx", word, third),
        ]
    };
    blocked(
        &lab,
        message(documents(fixture!("03-header-image.docx"))),
        Verdict::Privacy,
        Location::Attachment(3),
    );
    assert_eq!(
        lab.events.lock().unwrap().last().unwrap().part,
        Some(crate::Part::HeaderImage)
    );

    let corrected = documents(fixture!("05-reviewed-image.docx"));
    let history = |previous: Value| {
        json!({
            "model":"local-test","input":[
                {"role":"user","content":[previous]},
                {"role":"assistant","content":"please review the new version"},
                {"role":"user","content":corrected}
            ]
        })
    };
    blocked(&lab, history(pasted), Verdict::Privacy, Location::Image(1));
    lab.allowed_once(&history(image(fixture!("ordinary.png"))).to_string());
    let events = lab.events.lock().unwrap();
    assert_eq!(
        events.iter().map(|event| event.verdict).collect::<Vec<_>>(),
        [
            Verdict::Privacy,
            Verdict::Privacy,
            Verdict::Privacy,
            Verdict::Sent
        ]
    );
    drop(events);
    mixed::check(
        &mut lab,
        image(fixture!("ordinary.png")),
        documents,
        fixture!("05-reviewed-image.docx"),
        fixture!("03-header-image.docx"),
    );
}
