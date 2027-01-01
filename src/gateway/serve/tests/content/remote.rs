//! AC-045/082. A mutable synthetic history store is test-side only. The
//! gateway cannot read that store or attest what a remote service would load.
use super::*;
use std::collections::HashMap;

const ID: &str = "fixture-session";
const OTHER_ACCOUNT: &str = "synthetic-second-account";
const PRIVATE: &str = "earlier note 13800000001";
const QUESTION: &str = "continue";
type Histories = HashMap<(&'static str, &'static str), &'static str>;

fn route() -> Value {
    json!({"model":"local-test","input":QUESTION,"prompt_cache_key":ID})
}

fn reference() -> String {
    let mut payload = route();
    payload["previous_response_id"] = json!(ID);
    payload.to_string()
}

fn inline(store: &Histories, account: &str) -> String {
    json!({
        "model":"local-test", "prompt_cache_key":ID,
        "input":[
            {"role":"assistant","content":store[&(account, ID)]},
            {"role":"user","content":QUESTION}
        ]
    })
    .to_string()
}

fn frame(lab: &Lab, account: &str, body: &str) -> String {
    lab.frame("/v1/responses", body)
        .replacen(SECRET, account, 1)
}

// Receiving the exact body and credential once distinguishes an accepted
// account from a refusal caused by a malformed header or a broken listener.
fn delivered(lab: &Lab, account: &str, body: &str) {
    thread::scope(|s| {
        let provider = s.spawn(|| {
            lab.receive_once(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
        });
        let answer = lab.call(&frame(lab, account, body));
        assert!(answer.starts_with("HTTP/1.1 200 ") && !answer.contains(account));
        let request = provider.join().unwrap();
        let (head, received) = request.split_once("\r\n\r\n").unwrap();
        let mut auth = head
            .lines()
            .filter_map(|s| s.strip_prefix("Authorization: Bearer "));
        assert!(
            auth.next() == Some(account) && auth.next().is_none(),
            "unexpected provider account"
        );
        assert!(
            received == body,
            "the complete approved history must reach the receiver"
        );
    });
    lab.no_connection();
}

fn rejected(lab: &Lab, account: &str, body: &str, expected: (Verdict, Location)) {
    let before = lab.events.lock().unwrap().len();
    let request = frame(lab, account, body);
    // Monitor the independent socket during the attempt as well as afterwards.
    // An accidental dial fails the test without waiting on a TLS timeout.
    let answer = thread::scope(|s| {
        let client = s.spawn(|| lab.call(&request));
        while !client.is_finished() {
            lab.no_connection();
            thread::sleep(Duration::from_millis(1));
        }
        client.join().unwrap()
    });
    lab.no_connection();
    assert!(answer.starts_with(&format!("HTTP/1.1 {} ", expected.0.status())));
    assert!(!answer.contains(account) && !answer.contains(ID) && !answer.contains("13800000001"));
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), before + 1);
    assert_eq!((events[before].verdict, events[before].location), expected);
}

#[test]
fn stable_reference_never_inherits_permission_when_its_contents_change() {
    let lab = Lab::new();
    let mut store = Histories::from([((SECRET, ID), "first public note")]);
    let opaque = reference();
    let unknown = (Verdict::Incomplete, Location::Request);
    delivered(&lab, SECRET, &route().to_string());
    delivered(&lab, SECRET, &inline(&store, SECRET));
    rejected(&lab, SECRET, &opaque, unknown);

    store.insert((SECRET, ID), PRIVATE);
    rejected(&lab, SECRET, &opaque, unknown);
    rejected(
        &lab,
        SECRET,
        &inline(&store, SECRET),
        (Verdict::Privacy, Location::History),
    );

    store.insert((SECRET, ID), "corrected public note");
    delivered(&lab, SECRET, &inline(&store, SECRET));
    rejected(&lab, SECRET, &opaque, unknown);
}

#[test]
fn a_second_account_cannot_reuse_clearance_for_the_same_identifier() {
    let lab = Lab::new();
    let store = Histories::from([
        ((SECRET, ID), "public note"),
        ((OTHER_ACCOUNT, ID), PRIVATE),
    ]);
    let opaque = reference();
    for account in [SECRET, OTHER_ACCOUNT] {
        delivered(&lab, account, &route().to_string());
    }
    delivered(&lab, SECRET, &inline(&store, SECRET));
    for account in [SECRET, OTHER_ACCOUNT, SECRET] {
        rejected(
            &lab,
            account,
            &opaque,
            (Verdict::Incomplete, Location::Request),
        );
    }
    rejected(
        &lab,
        OTHER_ACCOUNT,
        &inline(&store, OTHER_ACCOUNT),
        (Verdict::Privacy, Location::History),
    );
}

// Only this independent control client knows the synthetic file server's TLS
// pin. It checks the live response at the unchanged URL. The gateway receives
// no proof, file contents or authority to fetch anything from that address.
fn read_control_file(origin: &Lab, revision: &str) -> String {
    let addr = origin.receiver.local_addr().unwrap();
    let fetch = format!(
        "GET /{ID} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{revision}",
        revision.len()
    );
    thread::scope(|s| {
        let file_service = s.spawn(|| origin.receive_once(reply.as_bytes()));
        let received = direct_control(origin, &fetch, reply.as_bytes());
        assert!(file_service.join().unwrap() == fetch);
        received.split_once("\r\n\r\n").unwrap().1.to_owned()
    })
}

#[test]
fn unchanged_file_url_with_new_bytes_is_neither_fetched_nor_forwarded() {
    let lab = Lab::new();
    let origin = Lab::new();
    let url = format!("https://{}/{ID}", origin.receiver.local_addr().unwrap());
    let prompt = json!({"type":"input_text","text":QUESTION});
    let opaque = message(vec![
        prompt.clone(),
        json!({"type":"input_file","file_url":url}),
    ])
    .to_string();
    for revision in ["public revision", PRIVATE, "corrected revision"] {
        let bytes = read_control_file(&origin, revision);
        assert!(
            bytes == revision,
            "the control file did not change at the fixed URL"
        );
        origin.no_connection();
        rejected(
            &lab,
            SECRET,
            &opaque,
            (Verdict::Incomplete, Location::Request),
        );
        origin.no_connection();
        let complete = message(vec![
            prompt.clone(),
            super::inline("history.txt", "text/plain", bytes.as_bytes()),
        ])
        .to_string();
        if revision == PRIVATE {
            rejected(
                &lab,
                SECRET,
                &complete,
                (Verdict::Privacy, Location::Attachment(1)),
            );
        } else {
            delivered(&lab, SECRET, &complete);
        }
        origin.no_connection();
    }
}
