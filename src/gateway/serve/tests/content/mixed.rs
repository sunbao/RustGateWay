//! AC-046 / AC-029 at the synthetic Responses listener only.
use super::*;

pub(super) fn check(
    lab: &mut Lab,
    screenshot: Value,
    documents: impl Fn(&[u8]) -> Vec<Value>,
    public: &[u8],
    header_risk: &[u8],
) {
    let before = lab.events.lock().unwrap().len();
    // Damage the Word package, keeping the JSON, base64 and HTTP framing valid.
    let damaged = &public[..public.len() / 2];
    for (third, status) in [(public, 200), (header_risk, 403), (damaged, 422)] {
        let mut content = documents(third);
        content.insert(1, screenshot.clone());
        let body = json!({
            "model": "local-test",
            "input": [
                {"type":"function_call","call_id":"call_1","name":"query","arguments":"{}"},
                {"type":"function_call_output","call_id":"call_1","output":"region,total\nnorth,7\nsouth,5"},
                {"role":"user","content":content}
            ]
        })
        .to_string();
        let frame = lab.frame("/v1/responses", &body);
        // Hold back part of the last document, not just the JSON terminator.
        let encoded = STANDARD.encode(third);
        let split = frame.rfind(&encoded).unwrap() + encoded.len() / 2;
        let (reply, received) = preupload::delayed(lab, frame.as_bytes(), split, status == 200);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
        assert!(!reply.contains(SECRET) && !reply.contains(&encoded));
        if status == 200 {
            let port = lab.receiver.local_addr().unwrap().port();
            let expected = format!(
                "POST /v1/responses HTTP/1.1\r\nHost: api.example.invalid:{port}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\
                 Authorization: Bearer {SECRET}\r\n\r\n{body}",
                body.len()
            );
            assert!(received.as_deref() == Some(expected.as_bytes()));
            assert!(reply.ends_with("{}"));
        } else {
            assert!(received.is_none());
        }
    }
    let events = lab.events.lock().unwrap();
    let mixed = &events[before..];
    assert_eq!(mixed.len(), 3);
    assert!(
        mixed
            .iter()
            .all(|e| e.operation == crate::Operation::Request)
    );
    // The screenshot is object 1. The last Word document is object 4.
    assert_eq!(
        mixed
            .iter()
            .map(|e| (e.verdict, e.location, e.part))
            .collect::<Vec<_>>(),
        [
            (Verdict::Sent, Location::Request, None),
            (
                Verdict::Privacy,
                Location::Attachment(4),
                Some(crate::Part::HeaderImage),
            ),
            (Verdict::Incomplete, Location::Attachment(4), None),
        ]
    );
}
