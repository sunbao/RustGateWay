//! A separate, synthetic upstream process. Counts only wire bytes and messages.
//! Its control channel is a private pipe, never an endpoint on the ingress port.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub connections: u64,
    pub bytes: u64,
    pub requests: u64,
}
impl Counts {
    pub fn since(self, old: Self) -> Self {
        Self {
            connections: self.connections.saturating_sub(old.connections),
            bytes: self.bytes.saturating_sub(old.bytes),
            requests: self.requests.saturating_sub(old.requests),
        }
    }
}
#[derive(Default)]
pub(crate) struct Counters {
    connections: AtomicU64,
    pub(crate) bytes: AtomicU64,
    pub(crate) requests: AtomicU64,
}

fn receive(socket: TcpStream, c: &Counters) -> io::Result<()> {
    receive_with(socket, c, None)
}
#[cfg(feature = "workbuddy-agent")]
#[allow(dead_code)] // Used only by the dedicated Windows Agent entry point.
pub fn tool_child() -> io::Result<()> {
    // The test peer may ask only for the fixture from its dedicated directory.
    let sample = std::env::current_dir()?.join("sample.txt");
    if !sample.is_file() {
        return Err(invalid());
    }
    run("", move |socket, c| receive_with(socket, c, Some(&sample)))
}
fn receive_with(
    mut socket: TcpStream,
    c: &Counters,
    tool: Option<&std::path::Path>,
) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0; 8192];
    let mut head = Vec::new();
    let mut body_left = None;
    let mut chat = false;
    let mut messages = false;
    let mut embeddings = false;
    let mut upload = false;
    let mut streaming = false;
    loop {
        let n = socket.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        c.bytes.fetch_add(n as u64, Ordering::SeqCst);
        if let Some(left) = body_left {
            if n > left {
                return Ok(());
            }
            body_left = Some(left - n);
        } else {
            head.extend_from_slice(&buf[..n]);
            if head.len() > 24576 {
                return Ok(());
            }
            let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let Ok(h) = std::str::from_utf8(&head[..pos]) else {
                return Ok(());
            };
            chat = h.starts_with("POST /v1/chat/completions ");
            messages = h.starts_with("POST /v1/messages ");
            embeddings = h.starts_with("POST /v1/embeddings ");
            upload = h.starts_with("POST /v1/files ");
            streaming = h.lines().any(|s| s == "Accept: text/event-stream");
            let Some(len) = h
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|s| s.parse::<usize>().ok())
            else {
                return Ok(());
            };
            let Some(left) = len.checked_sub(head.len() - pos - 4) else {
                return Ok(());
            };
            body_left = Some(left);
            head.clear();
        }
        if body_left == Some(0) {
            break;
        }
    }
    let id = c.requests.fetch_add(1, Ordering::SeqCst) + 1;
    if chat
        && streaming
        && id == 1
        && let Some(path) = tool
    {
        use serde_json::json;
        let input = json!({"file_path":path}).to_string();
        return simulated_reply(socket, true, json!({"id":"local-1","read_fixture":input}));
    }
    let value = if messages {
        serde_json::json!({"id":format!("msg_local_{id}"),"type":"message","role":"assistant",
            "model":"local-test","content":[{"type":"text","text":"Local receiver OK"}],
            "stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}})
    } else if embeddings {
        serde_json::json!({"object":"list","model":"local-test","data":[{"object":"embedding","index":0,"embedding":[0.0]}],
            "usage":{"prompt_tokens":0,"total_tokens":0}})
    } else if upload {
        serde_json::json!({"id":format!("file-local-{id}"),"object":"file","created_at":0,"filename":"synthetic","bytes":0,"purpose":"user_data","status":"processed"})
    } else if chat {
        serde_json::json!({"id":format!("local-{id}"),"object":"chat.completion","created":0,"model":"local-test",
            "choices":[{"index":0,"message":{"role":"assistant","content":"Local receiver OK"},"finish_reason":"stop"}]})
    } else {
        serde_json::json!({"id":format!("local-{id}"),"object":"response","model":"local-test","status":"completed",
            "output":[{"id":"msg_local","type":"message","role":"assistant","status":"completed",
            "content":[{"type":"output_text","text":"Local receiver OK","annotations":[]}]}]})
    };
    if streaming {
        return simulated_reply(socket, chat, value);
    }
    let data = value.to_string();
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
        data.len()
    );
    socket.write_all(reply.as_bytes())
}
fn simulated_reply(mut socket: TcpStream, chat: bool, reply: serde_json::Value) -> io::Result<()> {
    use serde_json::json;
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    let mut send = |data: String| {
        let event = format!("data: {data}\n\n");
        write!(socket, "{:x}\r\n{event}\r\n", event.len())
    };
    if reply.get("type").is_some_and(|v| v == "message") {
        let mut initial = reply.clone();
        initial["content"] = json!([]);
        initial["stop_reason"] = json!(null);
        for msg in [
            json!({"type":"message_start","message":initial}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Local receiver OK"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":0}}),
            json!({"type":"message_stop"}),
        ] {
            let name = msg["type"].as_str().ok_or_else(invalid)?;
            let event = format!("event: {name}\ndata: {msg}\n\n");
            write!(socket, "{:x}\r\n{event}\r\n", event.len())?;
        }
    } else if chat {
        let (delta, stop) = match reply.get("read_fixture") {
            Some(args) => (
                json!({"role":"assistant","content":null,
                "tool_calls":[{"index":0,"id":"call_rgwo1","type":"function",
                    "function":{"name":"Read","arguments":args}}]}),
                "tool_calls",
            ),
            None => (
                json!({"role":"assistant","content":"Local receiver OK"}),
                "stop",
            ),
        };
        for choice in [
            json!({"index":0,"delta":delta,"finish_reason":null}),
            json!({"index":0,"delta":{},"finish_reason":stop}),
        ] {
            send(json!({"id":reply["id"],"object":"chat.completion.chunk","created":0,"model":"local-test","choices":[choice]}).to_string())?;
        }
        send("[DONE]".to_owned())?
    } else {
        let item = &reply["output"][0];
        let part = &item["content"][0];
        let id = &item["id"];
        let text = &part["text"];
        let mut initial = reply.clone();
        initial["status"] = json!("in_progress");
        initial["output"] = json!([]);
        for (seq,mut event) in [
            json!({"type":"response.created","response":initial}),
            json!({"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":id,"status":"in_progress","role":"assistant","content":[]}}),
            json!({"type":"response.content_part.added","item_id":id,"output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
            json!({"type":"response.output_text.delta","item_id":id,"output_index":0,"content_index":0,"delta":text,"logprobs":[]}),
            json!({"type":"response.output_text.done","item_id":id,"output_index":0,"content_index":0,"text":text,"logprobs":[]}),
            json!({"type":"response.content_part.done","item_id":id,"output_index":0,"content_index":0,"part":part}),
            json!({"type":"response.output_item.done","output_index":0,"item":item}),
            json!({"type":"response.completed","response":reply})
        ].into_iter().enumerate(){
            event["sequence_number"]=json!(seq);
            send(event.to_string())?;
        }
    }
    socket.write_all(b"0\r\n\r\n")
}

pub fn child() -> io::Result<()> {
    run("", receive)
}
pub(crate) fn run(
    public_hello: &str,
    mut receive: impl FnMut(TcpStream, &Counters) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    // Hold the binding for the complete lifetime of the control pipe.
    let _binding = listener.try_clone()?;
    let port = listener.local_addr()?.port();
    let shared = Arc::new(Counters::default());
    let observed = shared.clone();
    let worker = std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            observed.connections.fetch_add(1, Ordering::SeqCst);
            let _ = receive(socket, &observed);
        }
    });
    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "{port}")?;
    if !public_hello.is_empty() {
        writeln!(output, "{public_hello}")?;
    }
    output.flush()?;
    for line in io::stdin().lock().lines() {
        if line? != "counts" || worker.is_finished() {
            break;
        }
        writeln!(
            output,
            "{} {} {}",
            shared.connections.load(Ordering::SeqCst),
            shared.bytes.load(Ordering::SeqCst),
            shared.requests.load(Ordering::SeqCst)
        )?;
        output.flush()?;
    }
    Ok(())
}

pub struct Receiver {
    pub port: u16,
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
impl Receiver {
    pub fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    pub fn start() -> io::Result<Self> {
        Self::launch("__receiver")
    }
    #[cfg(feature = "tls-lab")]
    pub fn tls() -> io::Result<(Self, String)> {
        let mut child = Self::launch("__tls-receiver")?;
        let mut hello = String::new();
        child.output.read_line(&mut hello)?;
        Ok((child, hello.trim().to_owned()))
    }
    #[cfg(any(feature = "tls-lab", feature = "workbuddy-agent"))]
    #[allow(dead_code)]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }
    fn launch(arg: &str) -> io::Result<Self> {
        Self::launch_in(arg, None)
    }
    #[cfg(feature = "workbuddy-agent")]
    #[allow(dead_code)]
    pub fn with_fixture(dir: &std::path::Path) -> io::Result<Self> {
        Self::launch_in("__agent-receiver", Some(dir))
    }
    fn launch_in(arg: &str, dir: Option<&std::path::Path>) -> io::Result<Self> {
        let mut command = Command::new(std::env::current_exe()?);
        if let Some(directory) = dir {
            command.current_dir(directory);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command
            .arg(arg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let input = child.stdin.take().ok_or_else(invalid)?;
        let output = BufReader::new(child.stdout.take().ok_or_else(invalid)?);
        let mut receiver = Self {
            port: 0,
            child,
            input,
            output,
        };
        let mut text = String::new();
        receiver.output.read_line(&mut text)?;
        receiver.port = text.trim().parse().map_err(|_| invalid())?;
        Ok(receiver)
    }
    pub fn counts(&mut self) -> io::Result<Counts> {
        self.input.write_all(b"counts\n")?;
        self.input.flush()?;
        let mut text = String::new();
        self.output.read_line(&mut text)?;
        let mut parts = text.split_whitespace();
        let mut next = || {
            parts
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(invalid)
        };
        Ok(Counts {
            connections: next()?,
            bytes: next()?,
            requests: next()?,
        })
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        let _ = self.input.write_all(b"quit\n");
        let _ = self.input.flush();
        let _ = self.child.wait();
    }
}
