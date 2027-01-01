//! AC-066: native ownership in the current session. The two Windows
//! processes share one synthetic executable and a test-only recipe.
use super::*;
use std::{
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
};

const TOOL_CHILD: &str = "RUSTGATEWAY_FIXTURE_TOOL_CHILD";
const MARKER: &str = "fixture-canary";
const QUERY: &[u8] = b"get total";
const ANSWER: &[u8] = b"42";
const TOOL_REPLY: &str = r#"{"result":"total 42"}"#;

fn prompt(model: &str, text: &str) -> String {
    json!({"model": model, "input": text}).to_string()
}

fn output(first: &str, tail: &str) -> serde_json::Value {
    json!([
        {"type":"input_text","text":first},
        {"type":"input_text","text":tail}
    ])
}

fn returned(parts: &serde_json::Value) -> String {
    json!({"model":"local-test", "input":[
        {"type":"function_call","call_id":"call_1","name":"sum","arguments":"{}"},
        {"type":"function_call_output","call_id":"call_1","output":parts}
    ]})
    .to_string()
}

fn response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn isolated_provider_can_count_both_sensitive_samples() {
    for body in [
        prompt("tool-model", &format!("total 42 {MARKER}")),
        returned(&output("total 42", MARKER)),
    ] {
        let lab = Lab::new();
        let frame = lab.frame("/v1/responses", &body);
        // Deliberate direct control to a separate isolated TLS fixture only.
        thread::scope(|s| {
            let observed = s.spawn(|| lab.receive_once(response("{}").as_bytes()));
            let reply = direct_control(&lab, &frame, response("{}").as_bytes());
            assert!(reply.ends_with("{}"));
            let received = observed.join().unwrap();
            assert!(received == frame && received.matches(MARKER).count() == 1);
        });
        lab.no_connection();
        assert!(lab.events.lock().unwrap().is_empty());
    }
}

#[track_caller]
fn accept_with_deadline(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + LIMIT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("expected a connection from the test tool"),
        }
    };
    listener.set_nonblocking(false).unwrap();
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket.set_write_timeout(Some(LIMIT)).unwrap();
    socket
}

struct Tool(Child);

impl Drop for Tool {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Tool {
    fn launch(business: &TcpListener, lab: &Lab) -> Self {
        let test = concat!(
            module_path!(),
            "::independent_subprocess_model_and_late_return"
        );
        let mut child = Self(
            Command::new(std::env::current_exe().unwrap())
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
                .args(["--exact", test.split_once("::").unwrap().1])
                .env_clear()
                // Winsock still needs its provider path in the isolated process.
                .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
                .env(TOOL_CHILD, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        assert_ne!(child.0.id(), std::process::id());
        // Private anonymous pipe. Addresses are fixed to IPv4 loopback at
        // both ends; no hostname, private key or user data crosses here.
        let mut input = child.0.stdin.take().unwrap();
        let pin = lab.endpoint.session.receiver.certificate.as_ref();
        assert!(pin.len() < 1024);
        for n in [
            business.local_addr().unwrap().port(),
            lab.addr().port(),
            pin.len() as u16,
        ] {
            input.write_all(&n.to_le_bytes()).unwrap();
        }
        input.write_all(pin).unwrap();
        child
    }

    fn result(mut self) -> serde_json::Value {
        let end = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "synthetic tool did not complete");
                break;
            }
            assert!(Instant::now() < end, "synthetic tool did not exit");
            thread::sleep(Duration::from_millis(2));
        }
        // The child writes a bounded synthetic return over its private pipe.
        // Discard any diagnostics instead of echoing them on test failures.
        let mut result = Vec::new();
        self.0
            .stderr
            .take()
            .unwrap()
            .take(256)
            .read_to_end(&mut result)
            .unwrap();
        let value = serde_json::from_slice(&result).unwrap();
        assert!(value == output("total 42", MARKER));
        value
    }
}

fn idle(lab: &Lab, count: usize) {
    lab.no_connection();
    let listener = &lab.endpoint.listener;
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    listener.set_nonblocking(false).unwrap();
    let events = lab.events.lock().unwrap();
    assert_eq!(events.len(), count);
    let history = format!("{events:?}");
    assert!(!history.contains(MARKER) && !history.contains(SECRET));
    let coverage = lab.endpoint.session.coverage.lock().unwrap();
    let observed = coverage
        .latest()
        .map(|item| json!(item)["count"].as_u64().unwrap());
    assert_eq!(observed.unwrap_or_default(), count as u64);
}

#[track_caller]
fn ordinary(business: &TcpListener, main: &Lab, tool: &Lab, fallback: &Lab, tool_count: usize) {
    let mut socket = accept_with_deadline(business);
    let mut query = [0; QUERY.len()];
    socket.read_exact(&mut query).unwrap();
    assert!(query == QUERY);
    // The tool synchronously waits for this application-specific result.
    idle(main, 1);
    idle(tool, tool_count);
    idle(fallback, 0);
    socket.write_all(ANSWER).unwrap();
}

#[track_caller]
fn handle_child(lab: &Lab) {
    let socket = accept_with_deadline(&lab.endpoint.listener);
    lab.endpoint
        .session
        .handle::<NativePeer>(socket, &|event| {
            lab.events.lock().unwrap().push(event);
        })
        .unwrap();
}

fn delivered(lab: &Lab, body: &str, reply: &str, run: impl FnOnce()) {
    thread::scope(|s| {
        let first_hop = s.spawn(|| lab.receive_once(response(reply).as_bytes()));
        run();
        let request = first_hop.join().unwrap();
        let (headers, received) = request.split_once("\r\n\r\n").unwrap();
        assert!(received == body && !request.contains(MARKER));
        assert!(headers.starts_with("POST /v1/responses HTTP/1.1\r\n"));
        assert_eq!(headers.matches(SECRET).count(), 1);
        let host = format!(
            "Host: api.example.invalid:{}",
            lab.receiver.local_addr().unwrap().port()
        );
        assert!(headers.lines().any(|line| line == host));
    });
    lab.no_connection();
    assert_eq!(
        lab.events.lock().unwrap().last().unwrap().verdict,
        Verdict::Sent
    );
}

fn submit(lab: &Lab, body: &str) -> String {
    lab.call_as::<NativePeer>(&lab.frame("/v1/responses", body))
}

fn rejected(lab: &Lab, location: Location) {
    lab.no_connection();
    let events = lab.events.lock().unwrap();
    let event = events.last().unwrap();
    assert_eq!(
        (event.verdict, event.location),
        (Verdict::Document, location)
    );
}

fn run_child() {
    let mut input = io::stdin().lock();
    let mut number = || {
        let mut bytes = [0; 2];
        input.read_exact(&mut bytes).unwrap();
        u16::from_le_bytes(bytes)
    };
    let business = SocketAddr::from((Ipv4Addr::LOCALHOST, number()));
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, number()));
    let n = usize::from(number());
    assert!((1..1024).contains(&n));
    let mut pin = vec![0; n];
    input.read_exact(&mut pin).unwrap();
    let pin = CertificateDer::from(pin);

    let query = || {
        let mut service = get_socket(business).unwrap();
        service.write_all(QUERY).unwrap();
        let mut answer = [0; ANSWER.len()];
        service.read_exact(&mut answer).unwrap();
        assert!(answer == ANSWER);
        format!("total {}", std::str::from_utf8(&answer).unwrap())
    };

    let invoke = |text: &str| {
        let mut client = connect_pinned(endpoint, &pin).unwrap();
        let body = prompt("tool-model", text);
        write!(
            client,
            "POST /v1/responses HTTP/1.1\r\n\
             Host: {endpoint}\r\n\
             Authorization: Bearer {SECRET}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        client.flush().unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(!reply.contains(MARKER) && !reply.contains(SECRET));
        reply
    };

    assert!(invoke(&format!("{} {MARKER}", query())).starts_with("HTTP/1.1 403 "));
    let answer = invoke(&query());
    assert!(answer.starts_with("HTTP/1.1 200 ") && answer.ends_with(TOOL_REPLY));
    let payload: serde_json::Value =
        serde_json::from_str(answer.split_once("\r\n\r\n").unwrap().1).unwrap();
    let first = payload["result"].as_str().unwrap();
    assert!(first == query());
    let parts = output(first, MARKER);
    io::stderr()
        .write_all(parts.to_string().as_bytes())
        .unwrap();
}

#[test]
fn independent_subprocess_model_and_late_return() {
    if std::env::var_os(TOOL_CHILD).is_some() {
        run_child();
        return;
    }
    let main = Lab::new();
    let tool = Lab::new();
    let fallback = Lab::new();
    let business = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();

    let call =
        r#"{"output":[{"type":"function_call","call_id":"call_1","name":"sum","arguments":"{}"}]}"#;
    delivered(&main, SAFE, call, || {
        let out = submit(&main, SAFE);
        assert!(out.starts_with("HTTP/1.1 200 ") && out.ends_with(call));
    });
    let child = Tool::launch(&business, &tool);
    ordinary(&business, &main, &tool, &fallback, 0);
    handle_child(&tool);
    rejected(&tool, Location::Input);
    ordinary(&business, &main, &tool, &fallback, 1);
    delivered(&tool, &prompt("tool-model", "total 42"), TOOL_REPLY, || {
        handle_child(&tool)
    });
    ordinary(&business, &main, &tool, &fallback, 2);

    let mut result = child.result();
    assert!(submit(&main, &returned(&result)).starts_with("HTTP/1.1 403 "));
    rejected(&main, Location::Tool);
    idle(&main, 2);
    result[1]["text"] = json!("corrected");
    let clean = returned(&result);
    delivered(&main, &clean, "{}", || {
        assert!(submit(&main, &clean).starts_with("HTTP/1.1 200 "));
    });

    // Client-selected fallback uses a third endpoint with its own receiver.
    idle(&fallback, 0);
    let blocked = prompt("backup-model", &format!("total 42 {MARKER}"));
    assert!(submit(&fallback, &blocked).starts_with("HTTP/1.1 403 "));
    rejected(&fallback, Location::Input);
    idle(&fallback, 1);
    let clean = prompt("backup-model", "total 42");
    delivered(&fallback, &clean, "{}", || {
        assert!(submit(&fallback, &clean).starts_with("HTTP/1.1 200 "));
    });
    idle(&main, 3);
    idle(&tool, 2);
    idle(&fallback, 2);
}
