mod support;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use support::{PRIVATE, Probe, SAFE};

#[test]
fn redirected_regular_startup_does_not_expose_a_launch_secret() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .args(["demo", "--quiet"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let started = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(4) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty() && !String::from_utf8_lossy(&output.stderr).contains("/#"));
}
#[test]
fn changed_or_removed_profile_inputs_freeze_the_session_until_reenrolled() {
    let root = std::env::temp_dir().join(format!("rg-profile-change-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let rules = root.join("policy.json");
    let source = root.join("data.csv");
    let original = "客户号\n0007\n";
    std::fs::write(&source, original).unwrap();
    std::fs::write(
        &rules,
        r#"{"tables":[{"file":"data.csv","columns":["客户号"]}]}"#,
    )
    .unwrap();
    let params = ["demo", "--quiet", "--policy", rules.to_str().unwrap()];
    let server = Server::start(&params);
    let ask = || server.request("/v1/responses", Some(SAFE), true);
    assert!(ask().starts_with("HTTP/1.1 200"));
    std::fs::write(&source, "客户号\n0008\n").unwrap();
    let changed = ask();
    std::fs::write(&source, original).unwrap();
    let reverted = ask();
    let metrics = server.request("/metrics", None, true);
    let fresh = Server::start(&params);
    std::fs::remove_file(&rules).unwrap();
    let deleted = fresh.request("/v1/responses", Some(SAFE), true);
    std::fs::remove_file(source).unwrap();
    std::fs::remove_dir(root).unwrap();
    for reply in [changed, reverted, deleted] {
        assert!(reply.starts_with("HTTP/1.1 503") && reply.contains("review_unavailable"));
        assert!(!reply.contains("data.csv"))
    }
    assert!(metrics.contains("\"requests\":1"));
    assert!(
        fresh
            .request("/metrics", None, true)
            .contains("\"requests\":0")
    );
}
use tungstenite::{
    Message, WebSocket,
    client::IntoClientRequest,
    protocol::frame::{
        Frame,
        coding::{Data, OpCode},
    },
};

fn websocket(server: &Server) -> WebSocket<TcpStream> {
    let stream = TcpStream::connect(&server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    let mut req = format!("ws://{}/v1/responses", server.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", server.token).parse().unwrap(),
    );
    let (ws, response) =
        tungstenite::client(req, stream).expect("authenticated loopback websocket");
    assert_eq!(response.status().as_u16(), 101);
    ws
}
const CREATE: &str =
    r#"{"type":"response.create","model":"local-test","input":"Explain iteration."}"#;
fn next(ws: &mut WebSocket<TcpStream>) -> serde_json::Value {
    let msg = ws.read().unwrap();
    let text = msg.into_text().unwrap();
    assert!(!text.contains("138000") && !text.contains("SYNTHETIC"));
    serde_json::from_str(&text).unwrap()
}
#[test]
fn websocket_holds_all_fragments_and_reviews_each_message_on_same_connection() {
    let rx = Probe::start();
    let server = Server::start(&["serve", &rx.port.to_string(), "--quiet"]);
    let mut ws = websocket(&server);
    ws.send(Message::text(CREATE)).unwrap();
    assert_eq!(next(&mut ws)["type"], "response.completed");
    let initial = rx.counts();
    assert_eq!(initial.0, 1);
    let a = r#"{"type":"response.create","model":"local-test","input":[{"type":"function_call_output","call_id":"test","output":"sk-proj-SYNT"#;
    let b = r#"HETIC0000000000000"}]}"#;
    ws.send(Message::Frame(Frame::message(
        a,
        OpCode::Data(Data::Text),
        false,
    )))
    .unwrap();
    std::thread::sleep(Duration::from_millis(90));
    assert_eq!(rx.counts(), initial);
    ws.send(Message::Frame(Frame::message(
        b,
        OpCode::Data(Data::Continue),
        true,
    )))
    .unwrap();
    let blocked = next(&mut ws);
    assert_eq!(blocked["error"]["code"], "credential");
    assert_eq!(blocked["error"]["location"], "tool_result");
    ws.send(Message::text(format!("{a}{b}"))).unwrap();
    assert_eq!(next(&mut ws)["error"]["code"], "credential");
    assert_eq!(rx.counts(), initial);
    ws.send(Message::text(CREATE)).unwrap();
    assert_eq!(next(&mut ws)["type"], "response.completed");
    assert_eq!(rx.counts().0, 2);
    assert!(!String::from_utf8_lossy(&rx.raw()).contains(&server.token));
}
#[test]
fn websocket_and_non_http_traffic_never_inherit_a_prior_decision() {
    let rx = Probe::start();
    let server = Server::start(&["serve", &rx.port.to_string(), "--quiet"]);
    let mut ws = websocket(&server);
    for frame in [
        Message::binary(vec![0, 1, 2]),
        Message::text("unknown"),
        Message::text(
            r#"{"type":"response.create","model":"m","input":"x","previous_response_id":"hidden"}"#,
        ),
    ] {
        ws.send(frame).unwrap();
        assert_eq!(next(&mut ws)["error"]["code"], "incomplete");
    }
    ws.send(Message::Frame(Frame::message(
        CREATE,
        OpCode::Data(Data::Text),
        false,
    )))
    .unwrap();
    ws.close(None).unwrap();
    drop(ws);
    let mut opaque = TcpStream::connect(&server.addr).unwrap();
    opaque.write_all(b"\x00\x01\x02\x03\r\n\r\n").unwrap();
    let _ = opaque.shutdown(Shutdown::Write);
    let mut out = String::new();
    let _ = opaque.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 422"));
    assert_eq!(rx.counts(), (0, 0))
}

#[test]
fn installed_demo_and_explicit_profile_both_use_the_enrolled_snapshot() {
    for args in [
        vec!["demo", "--quiet"],
        vec![
            "demo",
            "--policy",
            "examples/synthetic/policy.json",
            "--quiet",
        ],
    ] {
        let server = Server::start(&args);
        for (text, code) in [
            ("姓名,部门\n示例甲,北区", "same_record"),
            ("客户号 0007", "protected_column"),
            (
                "每月第三个工作日同时核验蓝色仓库和绿色仓库的出货数量并记录差额",
                "protected_document",
            ),
            ("青柠试制计划", "protected_document"),
        ] {
            let data = serde_json::json!({"model":"local","input":text}).to_string();
            let reply = server.request("/v1/responses", Some(&data), true);
            assert!(reply.starts_with("HTTP/1.1 403") && reply.contains(code));
            assert!(!reply.contains(text))
        }
        assert!(
            server
                .request("/metrics", None, true)
                .contains("\"bytes\":0")
        );
        let cleared =
            serde_json::json!({"model":"local","input":"姓名,部门\n示例甲,南区"}).to_string();
        assert!(
            server
                .request("/v1/responses", Some(&cleared), true)
                .contains("Local receiver OK")
        );
    }
}
#[test]
fn missing_source_never_activates_partial_policy_or_prints_file_paths() {
    let out = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .args([
            "demo",
            "--policy",
            "_missing_synthetic_policy_.json",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("profile") && !error.contains("_missing_"));
}
#[test]
fn rejects_unknown_fields_duplicates_paths_and_failed_batch_registration() {
    let dir = std::env::temp_dir().join(format!("rustgateway-test-policy-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let profile = dir.join("profile.json");
    let word = dir.join("source.docx");
    std::fs::write(
        &word,
        include_bytes!("../examples/synthetic/protected.docx"),
    )
    .unwrap();
    for text in [
        r#"{}"#,
        r#"{"documents":["source.docx"],"documents":[]}"#,
        r#"{"documents":["source.docx"],"allowUnknown":true}"#,
        r#"{"documents":["source.docx","missing.docx"]}"#,
        r#"{"documents":["../source.docx"]}"#,
        r#"{"documents":["\\\\invalid-host\\source.docx"]}"#,
        r#"{"tables":[{"file":"source.docx","columns":["ID"]}]}"#,
    ] {
        std::fs::write(&profile, text).unwrap();
        assert!(rustgateway::Policy::load_profile(&profile, None).is_err());
    }
    std::fs::write(&profile, r#"{"documents":["source.docx"]}"#).unwrap();
    assert!(rustgateway::Policy::load_profile(&profile, None).is_ok());
    std::fs::remove_file(profile).unwrap();
    std::fs::remove_file(word).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

struct Server {
    child: Child,
    addr: String,
    token: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    fn start(args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
            .args(args)
            .arg("--private-pipe")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let Some(url) = line.trim().strip_prefix("http://127.0.0.1:") else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no isolated launch URL")
        };
        let (port, token) = url.split_once("/#").unwrap();
        assert!(token.len() >= 32);
        Self {
            child,
            addr: format!("127.0.0.1:{port}"),
            token: token.to_owned(),
        }
    }
    fn request(&self, route: &str, body: Option<&str>, auth: bool) -> String {
        let mut sock = TcpStream::connect(&self.addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let headers = if auth {
            format!("Authorization: Bearer {}\r\n", self.token)
        } else {
            String::new()
        };
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.unwrap_or_default();
        let frame = format!(
            "{method} {route} HTTP/1.1\r\nHost: {}\r\n{headers}Content-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        sock.write_all(frame.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = sock.read_to_string(&mut out);
        out
    }
}
#[test]
fn interactive_demo_measures_its_real_upstream_and_never_exposes_inputs() {
    let server = Server::start(&["demo", "--quiet"]);
    let page = server.request("/", None, false);
    assert!(
        page.starts_with("HTTP/1.1 200")
            && page.contains("RustGateway")
            && page.contains("type=\"file\"")
            && page.contains("multiple")
            && page.contains("Content-Security-Policy:")
    );
    assert!(!page.contains(&server.token));
    let denied = server.request("/v1/responses", Some(SAFE), false);
    assert!(denied.starts_with("HTTP/1.1 401"));
    assert!(
        server
            .request("/metrics", None, false)
            .starts_with("HTTP/1.1 401")
    );
    assert!(
        server
            .request("/v1/responses", Some(PRIVATE), true)
            .starts_with("HTTP/1.1 403")
    );
    let zero = server.request("/metrics", None, true);
    assert!(zero.contains("\"requests\":0") && zero.contains("\"bytes\":0"));
    assert!(!zero.contains("138000") && !zero.contains(&server.token));
    let allow = server.request("/v1/responses", Some(SAFE), true);
    assert!(allow.contains("Local receiver OK"));
    let one = server.request("/metrics", None, true);
    assert!(one.contains("\"requests\":1"));
    assert!(
        server
            .request("/v1/responses", Some(PRIVATE), true)
            .starts_with("HTTP/1.1 403")
    );
    assert_eq!(one, server.request("/metrics", None, true));
}
#[test]
fn the_current_launch_credential_cannot_be_submitted_as_content() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    let rx = Probe::start();
    let server = Server::start(&["serve", &rx.port.to_string(), "--quiet"]);
    let token = &server.token;
    for input in [
        json!(format!("http://{}/#{token}", server.addr)),
        json!([{"type":"function_call_output","call_id":"a","output":token}]),
        json!([{"role":"user","content":[{"type":"input_file","filename":"a.txt","file_data":format!("data:text/plain;base64,{}",STANDARD.encode(token))}]}]),
    ] {
        let msg = json!({"model":"x","input":input}).to_string();
        let reply = server.request("/v1/responses", Some(&msg), true);
        assert!(reply.starts_with("HTTP/1.1 403") && !reply.contains(token));
    }
    let mut ws = websocket(&server);
    ws.send(Message::text(
        json!({"type":"response.create","model":"x","input":token}).to_string(),
    ))
    .unwrap();
    assert_eq!(next(&mut ws)["error"]["status"], 403);
    assert_eq!(rx.counts(), (0, 0));
    assert!(
        server
            .request("/v1/responses", Some(SAFE), true)
            .contains(support::REPLY)
    );
    assert!(!String::from_utf8(rx.raw()).unwrap().contains(token));
}
#[test]
fn a_ten_request_burst_can_queue_while_eight_reviews_are_waiting_for_a_tail() {
    let rx = Probe::start();
    let server = Server::start(&["serve", &rx.port.to_string(), "--quiet"]);
    let head = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        server.addr,
        server.token,
        SAFE.len()
    );
    let mut callers = Vec::new();
    for i in 0..18 {
        let mut conn = TcpStream::connect(&server.addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
        if i < 8 {
            conn.write_all(head.as_bytes()).unwrap()
        } else {
            conn.write_all(format!("{head}{SAFE}").as_bytes()).unwrap()
        }
        callers.push(conn);
    }
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(rx.counts(), (0, 0));
    for waiting in &mut callers[..8] {
        waiting.write_all(SAFE.as_bytes()).unwrap()
    }
    let replies = callers
        .into_iter()
        .filter_map(|mut conn| {
            let mut s = String::new();
            let _ = conn.read_to_string(&mut s);
            s.starts_with("HTTP/1.1 200 ").then_some(())
        })
        .count();
    assert_eq!(replies, 18);
    assert_eq!(rx.counts().0, 18);
}
#[test]
fn page_submits_the_full_message_or_explicitly_rejects_it() {
    let server = Server::start(&["demo", "--quiet"]);
    let page = server.request("/", None, false);
    assert!(!page.to_ascii_lowercase().contains("maxlength="));
    assert!(page.contains("TextEncoder") && page.contains("整次请求超过"));
}
#[test]
fn explicit_local_adapter_uses_only_the_fixed_port_and_strips_the_local_access_token() {
    let rx = Probe::start();
    let server = Server::start(&["serve", &rx.port.to_string(), "--quiet"]);
    assert!(
        server
            .request("/v1/responses", Some(SAFE), true)
            .contains(support::REPLY)
    );
    assert_eq!(rx.counts().0, 1);
    assert!(!String::from_utf8(rx.raw()).unwrap().contains(&server.token));
    assert!(
        server
            .request("/v1/responses", Some(PRIVATE), true)
            .starts_with("HTTP/1.1 403")
    );
    assert_eq!(rx.counts().0, 1);
}
