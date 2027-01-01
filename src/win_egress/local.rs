//! A signed-browser source test only. The browser deliberately visits a
//! loopback page. No WorkBuddy account, model, configuration or TLS override.
use super::*;
use crate::receiver::{Counts, Receiver};
use rustgateway::{Gateway, Location, Verdict};
use std::{
    io::Read,
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn prefix(socket: &TcpStream) -> io::Result<Vec<u8>> {
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut prefix = [0; 64];
    let start = Instant::now();
    loop {
        let n = socket.peek(&mut prefix)?;
        if n == 0 || n >= 19 || prefix[..n].contains(&b'\n') {
            return Ok(prefix[..n].to_vec());
        }
        if start.elapsed() > Duration::from_secs(2) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn owner(s: &TcpStream) -> io::Result<u32> {
    let pid = source::client_pid(s)?;
    if pid == std::process::id()
        || !identity::image_path(pid).is_some_and(|p| identity::approved_path(&p))
    {
        return Err(denied());
    }
    Ok(pid)
}
pub fn foreign() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut caller = TcpStream::connect(listener.local_addr()?)?;
    let (accepted, _) = listener.accept()?;
    caller.write_all(b"synthetic-control")?;
    accepted.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut byte = [0];
    if source::client_pid(&accepted)? != std::process::id()
        || owner(&accepted).is_ok()
        || accepted.peek(&mut byte)? != 1
        || byte[0] != b's'
    {
        return Err(denied());
    }
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({"foreign_source":"rejected_before_read",
        "application_bytes":0,"protected":false})
    )
}

fn local_page(s: &mut TcpStream, path: &str, body: &str) -> io::Result<()> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 16384 {
            return Err(denied());
        }
        let mut b = [0];
        s.read_exact(&mut b)?;
        bytes.push(b[0]);
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Request::new(&mut headers);
    if !r.parse(&bytes).map_err(|_| denied())?.is_complete()
        || r.method != Some("GET")
        || r.path != Some(path)
        || r.version != Some(1)
    {
        return Err(denied());
    }
    let mut host = r
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    if host.next().map(|h| h.value) != Some(s.local_addr()?.to_string().as_bytes())
        || host.next().is_some()
        || r.headers.iter().any(|h| {
            matches!(
                h.name.to_ascii_lowercase().as_str(),
                "authorization" | "content-length" | "transfer-encoding" | "upgrade"
            )
        })
    {
        return Err(denied());
    }
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'self'\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

pub fn browser() -> io::Result<()> {
    let target = Arc::new(Target::discover().map_err(|_| denied())?);
    let mut receiver = Receiver::start()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let key = format!(
        "{:016x}{:016x}",
        getrandom::u64().map_err(|_| denied())?,
        getrandom::u64().map_err(|_| denied())?
    );
    let notice = crate::notice::start_as(false, false, "WorkBuddy 内置浏览器");
    let start = Instant::now();
    println!(
        "仅供 WorkBuddy 内置浏览器访问 http://{}/check ，不会测试真实云端模型。",
        listener.local_addr()?
    );
    io::stdout().flush()?;
    let cases = [
        ("normal", Verdict::Sent, Location::Request),
        ("risk", Verdict::Privacy, Location::Input),
        ("retry", Verdict::Privacy, Location::Input),
        ("history", Verdict::Privacy, Location::History),
        ("tool", Verdict::Credential, Location::Tool),
        ("edited", Verdict::Sent, Location::Request),
    ];
    let mut served = false;
    let mut i = 0;
    while start.elapsed() < Duration::from_secs(600) {
        let (mut s, _) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e),
        };
        let Ok(pid) = owner(&s) else {
            println!("source_not_approved");
            continue;
        };
        if !target.matches_sender(pid) {
            println!("image_not_approved");
            continue;
        }
        let bytes = match prefix(&s) {
            Ok(b) => b,
            Err(e) => {
                println!("prefix_unavailable {:?}", e.kind());
                continue;
            }
        };
        if !served && bytes.starts_with(b"GET /check ") {
            local_page(
                &mut s,
                "/check",
                &include_str!("../../assets/workbuddy-check.html").replace("@SESSION@", &key),
            )?;
            served = true;
            println!("signed_workbuddy_page_served");
            continue;
        }
        if served && i == cases.len() && bytes.starts_with(b"GET /complete ") {
            let counts = receiver.counts()?;
            if counts.requests != 2 || counts.connections != 2 {
                return Err(denied());
            }
            local_page(&mut s, "/complete", "ok")?;
            println!(
                "{}",
                serde_json::json!({"scope":"WorkBuddy_embedded_browser_only","protected":false,
                "signed_image_verified":true,"browser_receipts_verified":true,"requests":counts.requests,
                "application_bytes":counts.bytes,"cases":i,"passed":true})
            );
            return Ok(());
        }
        if !served || i >= cases.len() || !bytes.starts_with(b"POST /v1/responses ") {
            println!("other_local_request");
            continue;
        }
        let before = receiver.counts()?;
        let input = s.try_clone()?;
        let expected = target.clone();
        let gateway = Gateway::new(receiver.port).with_destination_check(move || {
            owner(&input).is_ok_and(|v| v == pid) && expected.matches_sender(pid)
        });
        let event = gateway
            .serve_session(s, &key, || None, |_| {})
            .ok_or_else(denied)?;
        drop(gateway);
        let delta = receiver.counts()?.since(before);
        let (name, want, where_) = cases[i];
        let pass = event.verdict == want
            && event.location == where_
            && if want == Verdict::Sent {
                delta.connections == 1 && delta.requests == 1 && delta.bytes > 0
            } else {
                delta == Counts::default()
            };
        println!(
            "{}",
            serde_json::json!({"scope":"WorkBuddy_embedded_browser_only","case":name,
            "signed_image_verified":true,"source_pid":pid,"decision":event.verdict.label(),
            "location":event.location.label(),"application_bytes":delta.bytes,
            "requests":delta.requests,"passed":pass})
        );
        if !pass {
            return Err(denied());
        }
        if let Some(tx) = &notice
            && event.verdict != Verdict::Sent
        {
            let _ = tx.try_send(event);
        }
        i += 1;
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_preconnected_before_the_post_is_not_dropped() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(110));
            browser
                .write_all(b"POST /v1/responses HTTP/1.1\r\n")
                .unwrap();
        });
        let bytes = prefix(&socket);
        worker.join().unwrap();
        assert!(
            bytes
                .as_ref()
                .is_ok_and(|b| b.starts_with(b"POST /v1/responses ")),
            "preconnect result {:?}",
            bytes.err().map(|e| e.kind())
        );
    }
}
