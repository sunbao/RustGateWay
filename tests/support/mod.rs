#![allow(dead_code)]
use rustgateway::{Event, Gateway};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const REPLY: &str = r#"{"id":"local-test","output_text":"reply-from-receiver"}"#;
pub const SAFE: &str = r#"{"model":"local-test","input":"explain a compiler warning"}"#;
pub const PRIVATE: &str = r#"{"model":"local-test","input":"联系测试人员 13800000001"}"#;

// The receiver counts raw TCP bytes independently of the gateway. It never
// takes a declared request size, a decision, or a byte count from the SUT.
#[derive(Default)]
struct Received {
    all: Vec<u8>,
    connections: usize,
}
pub struct Probe {
    pub port: u16,
    received: Arc<Mutex<Received>>,
    running: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Probe {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Received::default()));
        let counts = received.clone();
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = running.clone();
        let thread = thread::spawn(move || {
            for conn in listener.incoming() {
                let mut conn = conn.unwrap();
                if !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                counts.lock().unwrap().connections += 1;
                conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    counts.lock().unwrap().all.extend_from_slice(&buf[..n]);
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    REPLY.len(),
                    REPLY
                );
            }
        });
        Self {
            port,
            received,
            running,
            thread: Some(thread),
        }
    }
    pub fn counts(&self) -> (usize, usize) {
        let r = self.received.lock().unwrap();
        (r.connections, r.all.len())
    }
    pub fn raw(&self) -> Vec<u8> {
        self.received.lock().unwrap().all.clone()
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        self.thread.take().unwrap().join().unwrap();
    }
}

pub fn begin(gateway: Arc<Gateway>) -> (TcpStream, thread::JoinHandle<Event>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let job = thread::spawn(move || gateway.serve_one(listener.accept().unwrap().0));
    let conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    (conn, job, addr.port())
}
pub fn header(port: u16, path: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
}
pub fn finish(mut conn: TcpStream, job: thread::JoinHandle<Event>) -> (String, Event) {
    let mut bytes = Vec::new();
    if let Err(err) = conn.read_to_end(&mut bytes) {
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    }
    (String::from_utf8(bytes).unwrap(), job.join().unwrap())
}
pub fn post(gateway: Arc<Gateway>, path: &str, body: &str) -> (String, Event) {
    let (mut conn, job, port) = begin(gateway);
    let msg = header(port, path, body.len()) + body;
    conn.write_all(msg.as_bytes()).unwrap();
    finish(conn, job)
}
