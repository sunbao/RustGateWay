//! Independent process. Counts decrypted HTTP and WS application bytes
//! before parsing them, even if the message will subsequently be rejected.
use super::*;
use crate::receiver::Counters;
use rustls::{ServerConfig, ServerConnection};
use std::io::{BufRead, BufReader};
use std::sync::atomic::Ordering::SeqCst;
use tungstenite::{WebSocket, protocol::Role};

struct Counted<'a> {
    tls: StreamOwned<ServerConnection, TcpStream>,
    counters: &'a Counters,
}
impl Read for Counted<'_> {
    fn read(&mut self, dest: &mut [u8]) -> io::Result<usize> {
        let n = self.tls.read(dest)?;
        self.counters.bytes.fetch_add(n as u64, SeqCst);
        Ok(n)
    }
}
impl Write for Counted<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.tls.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }
}
fn receive(socket: TcpStream, c: &Counters, server: Arc<ServerConfig>) -> io::Result<()> {
    check(socket.peer_addr()?.ip().is_loopback())?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let conn = ServerConnection::new(server).map_err(failed)?;
    let wire = Counted {
        tls: StreamOwned::new(conn, socket),
        counters: c,
    };
    let mut r = BufReader::new(wire);
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let left = 16384 - header.len();
        check((&mut r).take(left as u64).read_until(b'\n', &mut header)? > 0)?;
    }
    let mut fields = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut fields);
    check(request.parse(&header).map_err(failed)?.is_complete())?;
    let field = |name: &str| {
        request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .ok_or_else(|| failed(()))
    };
    check(field("Host")? == HOST && field("Authorization")? == AUTH)?;
    check(request.path == Some("/v1/responses"))?;
    if request.method == Some("GET") {
        check(r.buffer().is_empty() && field("Upgrade")?.eq_ignore_ascii_case("websocket"))?;
        let accept =
            tungstenite::handshake::derive_accept_key(field("Sec-WebSocket-Key")?.as_bytes());
        let mut wire = r.into_inner();
        write!(
            wire,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )?;
        wire.flush()?;
        let mut ws = WebSocket::from_raw_socket(wire, Role::Server, None);
        while let Ok(Message::Text(text)) = ws.read() {
            let n = c.requests.fetch_add(1, SeqCst) + 1;
            let obj: Value = serde_json::from_str(&text).map_err(failed)?;
            check(
                obj["type"] == "response.create"
                    && (obj["input"] == "ordinary" || obj["input"] == "edited"),
            )?;
            ws.send(Message::text(
                json!({"type":"response.completed","receipt":n}).to_string(),
            ))
            .map_err(failed)?;
        }
        return Ok(());
    }
    check(request.method == Some("POST") && field("Content-Type")? == "application/json")?;
    let len = field("Content-Length")?.parse::<usize>().map_err(failed)?;
    check(len <= 65536)?;
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    let n = c.requests.fetch_add(1, SeqCst) + 1;
    check(body == GOOD.as_bytes() || body == EDITED.as_bytes())?;
    let data = json!({"receipt":n}).to_string();
    let mut wire = r.into_inner();
    write!(
        wire,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
        data.len()
    )?;
    wire.tls.conn.send_close_notify();
    wire.flush()
}
pub fn child() -> io::Result<()> {
    let (cert, key) = identity()?;
    let public = STANDARD.encode(cert.as_ref());
    let mut server = ServerConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(failed)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(failed)?;
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.send_tls13_tickets = 0;
    let server = Arc::new(server);
    crate::receiver::run(&public, move |socket, c| receive(socket, c, server.clone()))
}
