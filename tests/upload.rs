mod support;
use rustgateway::{Event, Gateway, Location, Policy, Verdict};
use std::{io::Write, sync::Arc, time::Duration};
use support::{Probe, begin, finish};
const PUBLIC: &[u8] = include_bytes!("../examples/synthetic/01-public.docx");
const RISK: &[u8] = include_bytes!("../examples/synthetic/04-header-text.docx");
const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const B: &str = "RG-local-Boundary-2026";
fn form(name: &str, mime: &str, data: &[u8]) -> Vec<u8> {
    let mut out=format!("--{B}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n--{B}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n").into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{B}--\r\n").as_bytes());
    out
}
fn send(rx: &Probe, body: &[u8], late: bool) -> (String, Event) {
    let g = Arc::new(Gateway::with_policy(
        rx.port,
        Policy::demonstration(None).unwrap(),
    ));
    let (mut client, job, port) = begin(g);
    write!(client,"POST /v1/files HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary={B}\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();
    if late {
        let tail = body.len() - B.len() - 10;
        client.write_all(&body[..tail]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rx.counts(), (0, 0));
        client.write_all(&body[tail..]).unwrap()
    } else {
        client.write_all(body).unwrap()
    }
    finish(client, job)
}
#[test]
fn first_upload_hop_approved_exactly_once_after_last_part() {
    let rx = Probe::start();
    let data = form("公开.docx", WORD, PUBLIC);
    let (out, e) = send(&rx, &data, true);
    assert_eq!(e.verdict, Verdict::Sent);
    assert_eq!(e.operation, rustgateway::Operation::FileUpload);
    assert!(out.contains(support::REPLY));
    let received = rx.raw();
    assert_eq!(rx.counts().0, 1);
    assert!(received.starts_with(b"POST /v1/files HTTP/1.1\r\n") && received.ends_with(&data));
    assert!(
        String::from_utf8_lossy(&received)
            .contains(&format!("multipart/form-data; boundary={B}\r\n"))
    );
}
#[test]
fn initial_upload_denied_before_any_external_object_or_message() {
    let rx = Probe::start();
    for (body, v) in [
        (form("doc.docx", WORD, RISK), Verdict::Privacy),
        (
            form("x.txt", "text/plain", b"late secret=synthetic-example"),
            Verdict::Credential,
        ),
        (
            form(
                "sample.tsv",
                "text/tab-separated-values",
                include_bytes!("../examples/synthetic/rows.tsv"),
            ),
            Verdict::SameRecord,
        ),
        (
            form(
                "x.png",
                "image/png",
                include_bytes!("../examples/synthetic/contact.png"),
            ),
            Verdict::Incomplete,
        ),
        (
            form("sample.pdf", "application/pdf", b"%PDF"),
            Verdict::Incomplete,
        ),
    ] {
        let (response, e) = send(&rx, &body, true);
        assert_eq!((e.verdict, e.location), (v, Location::Attachment(1)));
        assert_eq!(e.operation, rustgateway::Operation::FileUpload);
        assert!(!response.contains("prior_uploads"));
        assert!(response.contains(r#""item":1"#) && !response.contains("secret"));
        assert_eq!(rx.counts(), (0, 0));
    }
}
#[test]
fn multipart_with_extra_field_or_missing_terminator_never_passes() {
    let rx = Probe::start();
    let ok = String::from_utf8(form("notes.txt", "text/plain", b"test")).unwrap();
    for bad in [
        ok.replace("user_data", "unknown"),
        ok.replace("purpose", "file"),
        ok.replace(
            "Content-Type: text/plain",
            "Content-Type: text/plain\r\nX-Test: hidden",
        ),
        ok.replace("notes.txt", "test%20hidden.txt"),
        ok.replace("test\r\n", "test\r\n--RG-local-Boundary-2026\r\nMore\r\n"),
        ok[..ok.len() - 6].to_string(),
        format!("{ok}trailing"),
    ] {
        assert_eq!(
            send(&rx, bad.as_bytes(), false).1.verdict,
            Verdict::Incomplete
        );
    }
    assert_eq!(rx.counts(), (0, 0))
}
