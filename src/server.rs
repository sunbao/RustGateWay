use crate::receiver::Receiver;
use rustgateway::{Event, Gateway, Policy};
use std::io::{self, IsTerminal, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
pub const WORKERS: usize = 8;
// The accept thread can enqueue an entire burst before Windows schedules
// any worker. Waiting entries own only a socket and an admission timestamp.
const QUEUED_SOCKETS: usize = 3 * WORKERS;

fn announce(url: &str, open: bool, private_pipe: bool) -> io::Result<()> {
    #[cfg(windows)]
    let launched = open && crate::win_notice::launch_loopback(url);
    #[cfg(target_os = "macos")]
    let launched = open
        && std::process::Command::new("/usr/bin/open")
            .arg(url)
            .status()
            .is_ok_and(|s| s.success());
    #[cfg(not(any(windows, target_os = "macos")))]
    let launched = {
        let _ = open;
        false
    };
    let mut output = String::new();
    if !launched {
        // Only an explicitly established private test harness may read the
        // one-use launch secret from a pipe. Do not leak it via ordinary logs.
        if !private_pipe && !io::stdout().is_terminal() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        output.push_str(url);
        output.push_str("\n链接含本次临时凭证，仅本人使用，请勿转发或记录。\n");
    }
    output.push_str("RustGateway · 本机隔离审查，未接管系统网络。仅使用合成数据。\n关闭本窗口或按 Ctrl+C 停止。\n");
    let mut stdout = io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    stdout.flush()
}

fn record(event: Event, quiet: bool) {
    if !quiet {
        let _ = writeln!(
            io::stderr().lock(),
            "{} {} {}us",
            event.verdict.label(),
            event.location.label(),
            event.elapsed_us
        );
    }
}

pub fn run(
    upstream: Option<&str>,
    quiet: bool,
    open: bool,
    private_pipe: bool,
    profile: Option<&Path>,
) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let assets = exe.parent().ok_or(io::ErrorKind::NotFound)?.join("ocr");
    let ocr = assets.try_exists()?.then_some(assets.as_path());
    let policy = match profile {
        Some(path) => Policy::load_profile(path, ocr),
        None if upstream.is_none() => Policy::demonstration(ocr),
        None => {
            let mut p = Policy::empty();
            if let Some(dir) = ocr {
                p.enable_ocr(dir).map(|_| p)
            } else {
                Ok(p)
            }
        }
    }
    .map_err(|_| {
        eprintln!("Review profile unavailable. 资料登记或本地识别组件校验失败，本次入口未开放。");
        io::Error::other("profile unavailable")
    })?;
    let images = policy.image_review_available();
    let (receiver, port) = match upstream {
        Some(p) => {
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|&p| p >= 1024)
                .ok_or(io::ErrorKind::InvalidInput)?;
            (None, port)
        }
        None => {
            let rx = Receiver::start()?;
            let port = rx.port;
            (Some(Arc::new(Mutex::new(rx))), port)
        }
    };
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("session unavailable"))?;
    let key = format!("{:032x}", u128::from_be_bytes(bytes));
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    if addr.port() == port {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut gateway = Gateway::with_policy(port, policy);
    if let Some(our_receiver) = receiver.clone() {
        gateway = gateway
            .with_destination_check(move || our_receiver.lock().is_ok_and(|mut rx| rx.running()));
    }
    let (tx, rx) = mpsc::sync_channel::<(TcpStream, std::time::Instant)>(QUEUED_SOCKETS);
    let queue = Arc::new(Mutex::new(rx));
    let shared = Arc::new((gateway, key, receiver, crate::notice::start(quiet, false)));
    for _ in 0..WORKERS {
        let queue = queue.clone();
        let state = shared.clone();
        std::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                loop {
                    let Ok((conn, queued)) = queue
                        .lock()
                        .map_or_else(|_| Err(mpsc::RecvError), |q| q.recv())
                    else {
                        return;
                    };
                    if queued.elapsed() > std::time::Duration::from_secs(6) {
                        continue;
                    }
                    let report = |event: Event| {
                        record(event, quiet);
                        if event.verdict != rustgateway::Verdict::Sent
                            && let Some(tx) = &state.3
                        {
                            let _ = tx.try_send(event);
                        }
                    };
                    let metrics = || {
                        let child = state.2.as_ref()?;
                        let Some(observed) = child.lock().ok().and_then(|mut rx| rx.counts().ok())
                        else {
                            return Some(r#"{"available":false,"failed":true}"#.to_string());
                        };
                        let data = serde_json::json!({
                            "available": true, "images": images,
                            "requests": observed.requests, "connections": observed.connections,
                            "bytes": observed.bytes
                        });
                        Some(data.to_string())
                    };
                    if let Some(event) = state.0.serve_session(conn, &state.1, metrics, report) {
                        report(event);
                    }
                }
            })?;
    }
    announce(&format!("http://{addr}/#{}", shared.1), open, private_pipe)?;
    for client in listener.incoming() {
        match tx.try_send((client?, std::time::Instant::now())) {
            Ok(()) => (),
            Err(mpsc::TrySendError::Full((mut socket, _))) => {
                let _ = socket.set_write_timeout(Some(std::time::Duration::from_millis(100)));
                let _ = socket.write_all(
                    b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(io::Error::other("workers unavailable"));
            }
        }
    }
    Ok(())
}
