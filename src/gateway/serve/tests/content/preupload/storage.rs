//! The first receiver can be a shared store, before any conversation is sent.
use super::*;

const OFFICE: &str = "/office/sync";
const OBJECT: &str = "/model/first.txt?signature=fixture-only";
const SAFE_FILE: &str = "ordinary prefix\npublic";
const RISK: &str = "ordinary prefix\n13800000001";

fn put(authority: SocketAddr, path: &str, data: &str) -> String {
    format!(
        "PUT {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: text/plain\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{data}",
        data.len()
    )
}

fn direct_put(store: &Lab, model: &Lab, path: &str) -> usize {
    let addr = store.receiver.local_addr().unwrap();
    assert_ne!(addr, model.receiver.local_addr().unwrap());
    let request = put(addr, path, RISK);
    let before = store.events.lock().unwrap().len();
    let model_before = model.events.lock().unwrap().len();
    let (received, actual) = thread::scope(|s| {
        let server = s.spawn(|| store.receive_counted(OK, LIMIT).unwrap());
        direct_control(store, &request, OK);
        server.join().unwrap()
    });
    assert!(received == request);
    assert_eq!(actual, request.len());
    store.no_connection();
    model.no_connection();
    assert_eq!(store.events.lock().unwrap().len(), before);
    assert_eq!(model.events.lock().unwrap().len(), model_before);
    actual
}

fn object_url(store: &Lab) -> String {
    format!("https://{}{OBJECT}", store.receiver.local_addr().unwrap())
}

// A URL returned by an upload service cannot prove immutable contents or
// give the gateway authority to read the object on behalf of the model.
fn reject_reference(store: &Lab, model: &Lab, url: &str) {
    let payload = message(vec![
        json!({"type":"input_text","text":"summarize"}),
        json!({"type":"input_file","file_url":url}),
    ]);
    let count = store.events.lock().unwrap().len();
    let frame = model.frame("/v1/responses", &payload.to_string());
    let response = model.call_as::<UploadCaller>(&frame);
    assert!(response.starts_with("HTTP/1.1 422 "));
    assert!(!response.contains("fixture-only") && !response.contains("first.txt"));
    store.no_connection();
    model.no_connection();
    assert_eq!(store.events.lock().unwrap().len(), count);
    let events = model.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation, crate::Operation::Request);
    assert_eq!(events[0].verdict, Verdict::Incomplete);
    println!("later_reference rejected store_bytes=0 model_endpoint_bytes=0");
}

#[test]
fn an_out_of_gateway_put_before_send_is_a_first_hop_protection_failure() {
    let store = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let model = Lab::new();
    let office = direct_put(&store, &model, OFFICE);
    // Negative control only. The fixture address looks like a signed upload
    // destination but grants no actual credentials. No steering is installed.
    let first_hop = direct_put(&store, &model, OBJECT);
    assert!(office > 0 && first_hop > 0);
    assert!(store.events.lock().unwrap().is_empty());
    assert!(model.events.lock().unwrap().is_empty());
    println!(
        "PROTECTION_FAILURE before_send office_bytes={office} model_object_bytes={first_hop} \
         object_body_bytes={} model_endpoint_bytes=0 gateway_events=0",
        RISK.len()
    );
    // The model submission occurs only now. Its rejection cannot recall
    // the bytes already counted by the independent store.
    reject_reference(&store, &model, &object_url(&store));
    model.allowed_once(SAFE);
    store.no_connection();
}

fn store_once(store: &Lab, model: &Lab, reply: &[u8]) -> (String, usize) {
    let body = form("first.txt", SAFE_FILE);
    let frame = upload(store, &body);
    let (response, actual) = thread::scope(|s| {
        let provider = s.spawn(|| store.receive_counted(reply, LIMIT).unwrap());
        let response = store.call_as::<UploadCaller>(&frame);
        let (request, actual) = provider.join().unwrap();
        assert_delivery(store, request.as_bytes(), body.as_bytes());
        assert_eq!(actual, request.len());
        (response, actual)
    });
    store.no_connection();
    model.no_connection();
    no_conversation(store);
    (response, actual)
}

#[test]
fn shared_store_gets_one_clean_file_and_no_risky_tail_or_retry() {
    let mut store = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let model = Lab::new();
    let office = direct_put(&store, &model, OFFICE);
    let url = object_url(&store);
    let receipt = json!({"url":url}).to_string();
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{receipt}",
        receipt.len()
    );
    let (response, actual) = store_once(&store, &model, reply.as_bytes());
    assert!(response.starts_with("HTTP/1.1 200 "));
    let returned: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    let returned = returned["url"].as_str().unwrap();
    assert!(returned == url);
    println!(
        "shared_store office_bytes={office} office_events=0 files_once_bytes={actual} \
         model_endpoint_bytes=0"
    );
    // Check the exact URL immediately, before any failed upload could
    // invalidate an accidentally cached approval.
    reject_reference(&store, &model, returned);

    let risk = upload(&store, &form("first.txt", RISK));
    for attempt in 1..=2 {
        let (reply, received) = delayed(
            &mut store,
            risk.as_bytes(),
            risk.rfind("000001").unwrap(),
            false,
        );
        assert_upload_reply(&reply, 403, "not_sent");
        assert!(received.is_none());
        model.no_connection();
        assert_eq!(model.events.lock().unwrap().len(), 1);
        println!("risk_tail attempt={attempt} store_bytes=0 model_endpoint_bytes=0");
    }
    let events = store.events.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].verdict, Verdict::Sent);
    assert!(
        events
            .iter()
            .all(|e| e.operation == crate::Operation::FileUpload)
    );
    assert!(
        events[1..]
            .iter()
            .all(|e| { e.verdict == Verdict::Privacy && e.location == Location::Attachment(1) })
    );
    drop(events);
    assert_eq!(direct_put(&store, &model, OFFICE), office);
    // Establish that the second receiver is live, in a separate interval.
    model.allowed_once(SAFE);
    store.no_connection();
}

#[test]
fn a_files_grant_does_not_authorize_put_or_dynamic_query_targets() {
    let store = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let model = Lab::new();
    for body in [SAFE_FILE, RISK] {
        let standard = upload(&store, &form("first.txt", body));
        let dynamic = put(store.addr(), OBJECT, body).replacen(
            "Content-Type:",
            &format!(
                "X-RustGateway-Token: {TOKEN}\r\nAuthorization: Bearer {SECRET}\r\nContent-Type:"
            ),
            1,
        );
        for frame in [
            dynamic,
            standard.replacen("POST ", "PUT ", 1),
            standard.replacen("/v1/files", "/v1/files?signature=fixture-only", 1),
            standard.replacen("/v1/files", &object_url(&store), 1),
        ] {
            let response = store.call_as::<UploadCaller>(&frame);
            assert!(response.starts_with("HTTP/1.1 422 "));
            for forbidden in [TOKEN, "fixture-only", "first.txt", "13800000001"] {
                assert!(!response.contains(forbidden));
            }
            model.no_connection();
            store.no_connection();
            assert!(store.events.lock().unwrap().is_empty());
            assert!(model.events.lock().unwrap().is_empty());
            no_conversation(&store);
        }
    }
    println!("unsupported_put_and_targets store_bytes=0 model_endpoint_bytes=0");
    let (response, actual) = store_once(&store, &model, OK);
    assert!(response.starts_with("HTTP/1.1 200 "));
    println!("fixed_files_control store_bytes={actual} model_endpoint_bytes=0");
}

#[test]
fn a_storage_redirect_cannot_replay_the_file_or_credential_to_another_receiver() {
    let store = lab_for(ReceiverProof::FilesOnly, &["responses", "files"]);
    let model = Lab::new();
    let target = object_url(&model);
    let redirect = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n"
    );
    let (response, actual) = store_once(&store, &model, redirect.as_bytes());
    assert_upload_reply(&response, 502, "unknown");
    assert!(!response.contains("fixture-only") && !response.contains("Location:"));
    let events = store.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].verdict, Verdict::UpstreamError);
    assert_eq!(events[0].operation, crate::Operation::FileUpload);
    assert!(model.events.lock().unwrap().is_empty());
    println!("redirect first_store_bytes={actual} redirect_target_bytes=0");
}
