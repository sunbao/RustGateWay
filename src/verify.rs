//! The local verifier checks the independent process, never a computed
//! length from the policy engine. Only case names and counters are printed.
use crate::receiver::{Counts, Receiver};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustgateway::{Gateway, Policy, Verdict};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    time::Duration,
};
use tungstenite::{
    Message,
    client::IntoClientRequest,
    protocol::frame::{
        Frame,
        coding::{Data, OpCode},
    },
};

const GOOD: &str = r#"{"model":"local-test","input":"How do I sort a list?"}"#;
const PRIVATE: &str = r#"{"model":"local-test","input":"mobile number 13800000001"}"#;
const TOOL: &str = r#"{"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":"result: sk-proj-SYNTHETIC00000000000000000"}]}"#;
const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const FIRST: &[u8] = include_bytes!("../examples/synthetic/01-public.docx");
const SECOND: &[u8] = include_bytes!("../examples/synthetic/02-public.docx");
const THIRD: &[u8] = include_bytes!("../examples/synthetic/04-header-text.docx");
const RESP: &str = "/v1/responses";
const JSON: &str = "application/json";
fn check(v: bool) -> io::Result<()> {
    if v {
        Ok(())
    } else {
        Err(io::Error::other("evidence mismatch"))
    }
}
fn other<T>(_: T) -> io::Error {
    io::Error::other("isolated check")
}
fn file(name: &str, mime: &str, bytes: &[u8]) -> Value {
    json!({"type":"input_file","filename":name,"file_data":format!("data:{mime};base64,{}",STANDARD.encode(bytes))})
}
fn with_files(items: Vec<Value>) -> String {
    let mut content = vec![json!({"type":"input_text","text":"Please review these examples."})];
    content.extend(items);
    json!({"model":"local-test","input":[{"role":"user","content":content}]}).to_string()
}
fn three(last: &[u8]) -> String {
    with_files(vec![
        file("one.docx", WORD, FIRST),
        file("two.docx", WORD, SECOND),
        file("three.docx", WORD, last),
    ])
}
struct Suite {
    rx: Receiver,
    gateway: Arc<Gateway>,
    listen: TcpListener,
    desktop: bool,
    passed: u64,
    denied: u64,
}
impl Suite {
    fn pair(&self) -> io::Result<(TcpStream, TcpStream)> {
        let client = TcpStream::connect(self.listen.local_addr()?)?;
        client.set_read_timeout(Some(Duration::from_secs(20)))?;
        let (peer, addr) = self.listen.accept()?;
        check(client.local_addr()? == addr)?;
        Ok((client, peer))
    }
    fn pending(&mut self, before: Counts, label: &str) -> io::Result<()> {
        std::thread::sleep(Duration::from_millis(120));
        let p = self.rx.counts()?.since(before);
        println!("{label} WAIT 0 {} {}", p.connections, p.bytes);
        check(p == Counts::default())
    }
    fn outcome(
        &mut self,
        label: &str,
        expected: Verdict,
        status: u16,
        before: Counts,
        valid: bool,
    ) -> io::Result<()> {
        let counts = self.rx.counts()?.since(before);
        let allow = expected == Verdict::Sent;
        let pass = valid
            && status == expected.status()
            && if allow {
                counts.requests == 1 && counts.connections == 1 && counts.bytes > 0
            } else {
                counts == Counts::default()
            };
        let action = if !pass {
            "FAIL"
        } else if allow {
            "ALLOW"
        } else {
            "BLOCK"
        };
        println!(
            "{label} {action} {status} {} {} {}",
            counts.connections,
            counts.bytes,
            expected.label()
        );
        check(pass)?;
        if allow {
            self.passed += 1
        } else {
            self.denied += 1
        }
        Ok(())
    }
    fn json(&mut self, label: &str, body: &str, want: Verdict) -> io::Result<()> {
        self.test(label, RESP, JSON, body.as_bytes(), want)
    }
    fn test(
        &mut self,
        label: &str,
        path: &str,
        mime: &str,
        body: &[u8],
        want: Verdict,
    ) -> io::Result<()> {
        let before = self.rx.counts()?;
        let g = match label {
            "unavailable" => Arc::new(Gateway::unavailable(self.rx.port)),
            "expired" => Arc::new(Gateway::new(self.rx.port).with_inspection_limit(Duration::ZERO)),
            "destination-lost" => {
                Arc::new(Gateway::new(self.rx.port).with_destination_check(|| false))
            }
            _ => self.gateway.clone(),
        };
        let addr = self.listen.local_addr()?;
        let (mut input, peer) = self.pair()?;
        let (tx, rx) = std::sync::mpsc::channel();
        let task = std::thread::spawn(move || {
            let _ = rx.recv();
            g.serve_one(peer)
        });
        if label != "cancelled" {
            tx.send(()).map_err(other)?
        }
        write!(
            input,
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        if matches!(label, "late" | "tool" | "upload-privacy") {
            let end = body.len() - if label == "tool" { 24 } else { 5 };
            input.write_all(&body[..end])?;
            self.pending(
                before,
                if label == "late" {
                    "pending"
                } else if label == "tool" {
                    "tool-pending"
                } else {
                    "upload-pending"
                },
            )?;
            input.write_all(&body[end..])?;
        } else {
            input.write_all(body)?
        }
        if label == "cancelled" {
            input.shutdown(std::net::Shutdown::Write)?;
            tx.send(()).map_err(other)?
        }
        let mut response = String::new();
        input.read_to_string(&mut response)?;
        let evt = task.join().map_err(other)?;
        let status = response
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_default();
        let good = evt.verdict == want
            && if want == Verdict::Sent {
                match path {
                    "/v1/files" => response.contains("file-local-"),
                    "/v1/embeddings" => response.contains("embedding"),
                    _ => response.contains("Local receiver OK"),
                }
            } else {
                ![
                    "138000",
                    "SYNTHETIC",
                    "@example",
                    "示例甲",
                    "docx",
                    "sk-proj",
                ]
                .iter()
                .any(|v| response.contains(v))
            };
        self.outcome(label, want, status, before, good)?;
        if self.desktop && label == "history" {
            #[cfg(windows)]
            {
                let card = crate::notice::Card {
                    operation: evt.operation,
                    verdict: evt.verdict,
                    location: evt.location,
                    part: evt.part,
                    source: "本机入口",
                    times: 1,
                };
                check(crate::win_notice::probe(card))?;
                self.pending(before, "notice-closed")?;
            }
        }
        Ok(())
    }
    fn upload(&mut self, label: &str, data: &[u8], want: Verdict) -> io::Result<()> {
        let mut bytes=format!("--RG-isolated-boundary\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n--RG-isolated-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.docx\"\r\nContent-Type: {WORD}\r\n\r\n").into_bytes();
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(b"\r\n--RG-isolated-boundary--\r\n");
        self.test(
            label,
            "/v1/files",
            "multipart/form-data; boundary=RG-isolated-boundary",
            &bytes,
            want,
        )
    }
    fn socket(&mut self) -> io::Result<()> {
        let (client, peer) = self.pair()?;
        let gateway = self.gateway.clone();
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(other)?;
        let token = format!("{:032x}", u128::from_be_bytes(bytes));
        let mut req = format!("ws://{}/v1/responses", self.listen.local_addr()?)
            .into_client_request()
            .map_err(other)?;
        req.headers_mut().insert(
            "Authorization",
            format!("Bearer {token}").parse().map_err(other)?,
        );
        let task = std::thread::spawn(move || gateway.serve_session(peer, &token, || None, |_| {}));
        let (mut ws, _) = tungstenite::client(req, client).map_err(other)?;
        for (label, raw, want) in [
            ("socket-normal", GOOD, Verdict::Sent),
            ("socket-late", TOOL, Verdict::Credential),
            ("socket-retry", TOOL, Verdict::Credential),
            ("socket-corrected", GOOD, Verdict::Sent),
        ] {
            let data = format!(r#"{{"type":"response.create",{}"#, &raw[1..]);
            let before = self.rx.counts()?;
            if label == "socket-late" {
                let (a, b) = data.split_at(data.len() - 24);
                ws.send(Message::Frame(Frame::message(
                    a.to_owned(),
                    OpCode::Data(Data::Text),
                    false,
                )))
                .map_err(other)?;
                self.pending(before, "socket-pending")?;
                ws.send(Message::Frame(Frame::message(
                    b.to_owned(),
                    OpCode::Data(Data::Continue),
                    true,
                )))
                .map_err(other)?;
            } else {
                ws.send(Message::text(data)).map_err(other)?
            }
            let reply = ws.read().map_err(other)?.into_text().map_err(other)?;
            let resp: Value = serde_json::from_str(&reply).map_err(other)?;
            let (status, ok) = if resp["type"] == "response.completed" {
                (200, reply.contains("Local receiver OK"))
            } else {
                (
                    resp["error"]["status"].as_u64().unwrap_or_default() as u16,
                    resp["error"]["code"] == want.label() && !reply.contains("SYNTHETIC"),
                )
            };
            self.outcome(label, want, status, before, ok)?;
        }
        let _ = ws.close(None);
        drop(ws);
        task.join().map_err(other)?;
        Ok(())
    }
}
pub fn run(desktop: bool) -> io::Result<()> {
    use Verdict::*;
    let exe = std::env::current_exe()?;
    let folder = exe.parent().ok_or(io::ErrorKind::NotFound)?.join("ocr");
    let has_model = folder.try_exists()?;
    let policy = Policy::demonstration(has_model.then_some(folder.as_path())).map_err(other)?;
    let rx = Receiver::start()?;
    let gateway = Arc::new(Gateway::with_policy(rx.port, policy));
    let mut s = Suite {
        rx,
        gateway,
        listen: TcpListener::bind(("127.0.0.1", 0))?,
        desktop,
        passed: 0,
        denied: 0,
    };
    println!("RustGateway | isolated local receiver, synthetic data only");
    println!("case decision status upstream_connections upstream_bytes reason");
    for (label, body, expected) in [
        ("normal", GOOD, Sent),
        (
            "clean-tools",
            r#"{"model":"local-test","input":[{"role":"user","content":"Use the result"},{"type":"function_call","name":"lookup","call_id":"call_1","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"public"}],"stream":true}"#,
            Sent,
        ),
        ("late", PRIVATE, Privacy),
        ("tool", TOOL, Credential),
        ("retry", TOOL, Credential),
        (
            "history",
            r#"{"model":"local-test","input":[{"role":"assistant","content":"a@example.invalid"},{"role":"user","content":"clean"}]}"#,
            Privacy,
        ),
        (
            "unknown",
            r#"{"model":"local-test","input":"ok","opaque":{}}"#,
            Incomplete,
        ),
        (
            "malformed",
            r#"{"model":"local-test","input":"unfinished"#,
            Incomplete,
        ),
        ("unavailable", GOOD, Unavailable),
        ("expired", GOOD, Unavailable),
        ("destination-lost", GOOD, Unavailable),
        ("cancelled", GOOD, Cancelled),
        (
            "numeric-control",
            r#"{"model":"local-test","input":"ok","max_output_tokens":13800000001}"#,
            Privacy,
        ),
        (
            "embedded-tool",
            r#"{"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":"Result: {\"note\":\"138\\u00300000001\"}"}]}"#,
            Privacy,
        ),
        ("corrected", GOOD, Sent),
        (
            "protected-document",
            r#"{"model":"local-test","input":"每月第三个工作日同时核验蓝色仓库和绿色仓库的出货数量并记录差额"}"#,
            Document,
        ),
        (
            "single-column",
            r#"{"model":"local-test","input":"客户号 0007"}"#,
            SingleColumn,
        ),
        (
            "same-record",
            r#"{"model":"local-test","input":"部门\t姓名\n北区\t示例甲"}"#,
            SameRecord,
        ),
        (
            "different-record",
            r#"{"model":"local-test","input":"部门\t姓名\n南区\t示例甲"}"#,
            Sent,
        ),
        (
            "opaque-reference",
            r#"{"model":"local-test","input":[{"role":"user","content":[{"type":"input_file","file_id":"file-local-1"}]}]}"#,
            Incomplete,
        ),
    ] {
        s.json(label, body, expected)?
    }
    for (label, text, expected) in [
        ("encoding-control", "如何使用 Base64 编码和解码？", Sent),
        (
            "key-assignment",
            "演示密钥：synthetic-test-only",
            Credential,
        ),
        (
            "password-assignment",
            "口令=synthetic-test-only",
            Credential,
        ),
        (
            "pasted-auth",
            "Authorization: Basic dGVzdDpzeW50aGV0aWM=",
            Credential,
        ),
        ("mobile-spaces", "联系方式 1 38 0000 0001", Privacy),
        ("mobile-hyphen", "联系方式 13-80000-0001", Privacy),
        (
            "wide-escapes",
            "％31％33％38％30％30％30％30％30％30％30％31",
            Privacy,
        ),
        ("opaque-encoding", "base64:MTM4MDAwMDAwMDE=", Incomplete),
        (
            "encoded-object",
            r#"{"encoding":"base64","data":"MTM4MDAwMDAwMDE="}"#,
            Incomplete,
        ),
    ] {
        let payload = json!({"model":"local-test","input":text});
        s.json(label, &payload.to_string(), expected)?;
    }
    s.test(
        "chat",
        "/v1/chat/completions",
        JSON,
        br#"{"model":"local-test","messages":[{"role":"user","content":"ok"}],"stream":true}"#,
        Sent,
    )?;
    s.test(
        "messages",
        "/v1/messages",
        JSON,
        br#"{"model":"local-test","messages":[{"role":"user","content":"ok"}],"max_tokens":20}"#,
        Sent,
    )?;
    s.test(
        "embeddings",
        "/v1/embeddings",
        JSON,
        br#"{"model":"local-test","input":["one","13800000001"]}"#,
        Privacy,
    )?;
    s.upload("upload-ok", FIRST, Sent)?;
    s.upload("upload-privacy", THIRD, Privacy)?;
    for (label, data, v) in [
        ("tool-batch", SECOND, Sent),
        ("tool-batch-risk", THIRD, Privacy),
    ] {
        let request = json!({
            "model":"local-test",
            "input":[
                {"role":"user","content":"Inspect two documents"},
                {"type":"function_call","call_id":"a","name":"read","arguments":"{}"},
                {"type":"function_call_output","call_id":"a","status":"completed",
                "output":[{"type":"input_text","text":"Results"},file("one.docx",WORD,FIRST),file("two.docx",WORD,data)]}
            ]
        });
        s.json(label, &request.to_string(), v)?;
    }
    s.json(
        "two-word",
        &with_files(vec![
            file("one.docx", WORD, FIRST),
            file("two.docx", WORD, SECOND),
        ]),
        Sent,
    )?;
    for (label, last, v) in [
        ("last-header", THIRD, Privacy),
        (
            "revision",
            include_bytes!("../examples/synthetic/06-revision.docx") as &[u8],
            Privacy,
        ),
        (
            "comment",
            include_bytes!("../examples/synthetic/07-comment.docx"),
            Privacy,
        ),
        (
            "incomplete-file",
            include_bytes!("../examples/synthetic/08-embedded.docx"),
            Incomplete,
        ),
        (
            "same-word-row",
            include_bytes!("../examples/synthetic/09-same-row.docx"),
            SameRecord,
        ),
        (
            "different-word-row",
            include_bytes!("../examples/synthetic/10-different-row.docx"),
            Sent,
        ),
    ] {
        s.json(label, &three(last), v)?
    }
    const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    for (label, data, expected) in [
        (
            "spreadsheet",
            include_bytes!("../examples/synthetic/11-public.xlsx") as &[u8],
            Sent,
        ),
        (
            "hidden-sheet",
            include_bytes!("../examples/synthetic/12-hidden-row.xlsx"),
            SameRecord,
        ),
        (
            "hidden-cell",
            include_bytes!("../examples/synthetic/13-hidden-cell.xlsx"),
            Privacy,
        ),
        (
            "formula",
            include_bytes!("../examples/synthetic/14-formula.xlsx"),
            Incomplete,
        ),
        (
            "leading-zeros",
            include_bytes!("../examples/synthetic/15-identifier.xlsx"),
            SingleColumn,
        ),
    ] {
        s.json(
            label,
            &with_files(vec![file("report.xlsx", XLSX, data)]),
            expected,
        )?;
    }
    let image = |data: &[u8]| with_files(vec![file("sample.png", "image/png", data)]);
    s.json(
        "image-unknown",
        &image(include_bytes!("../examples/synthetic/empty.png")),
        Incomplete,
    )?;
    if has_model {
        s.json(
            "approved-visual",
            &image(include_bytes!("../examples/synthetic/ordinary.png")),
            Sent,
        )?;
        s.json(
            "pixels-privacy",
            &image(include_bytes!("../examples/synthetic/contact.png")),
            Privacy,
        )?;
        s.json(
            "last-header-image",
            &three(include_bytes!("../examples/synthetic/03-header-image.docx")),
            Privacy,
        )?;
        s.json(
            "approved-header-image",
            &three(include_bytes!(
                "../examples/synthetic/05-reviewed-image.docx"
            )),
            Sent,
        )?;
    } else {
        println!("OCR SKIPPED local assets absent. Images denied.")
    }
    s.socket()?;
    let totals = s.rx.counts()?;
    check(totals.requests == s.passed && totals.connections == s.passed)?;
    println!(
        "VERIFIED {} allowed, {} rejected, blocked upstream bytes = 0",
        s.passed, s.denied
    );
    Ok(())
}
