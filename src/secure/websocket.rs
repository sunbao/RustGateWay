//! Strict, sequential /v1/responses WSS. No upstream handshake until the
//! first complete frame passes. Denial never calls send on the upstream.
use super::*;
use tungstenite::{
    Message, WebSocket,
    client::{IntoClientRequest, client_with_config},
    protocol::{Role, WebSocketConfig},
};

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .max_message_size(Some(http::MAX_BODY))
        .max_frame_size(Some(http::MAX_BODY))
        .accept_unmasked_frames(false)
}

impl HttpsReview {
    fn upgrade(
        &self,
        upstream: Outbound,
        auth: &http::ServiceAuth,
    ) -> Result<WebSocket<Outbound>, Finding> {
        let mut request = format!("wss://{}{}", self.host(), crate::protocol::RESPONSES)
            .into_client_request()
            .map_err(|_| BAD)?;
        if let Some(bearer) = auth.bearer().map_err(|_| BAD)? {
            let mut header = tungstenite::http::HeaderValue::from_str(bearer).map_err(|_| BAD)?;
            header.set_sensitive(true);
            request.headers_mut().insert("Authorization", header);
        }
        let (socket, response) =
            client_with_config(request, upstream, Some(config())).map_err(|_| LOST)?;
        if response.headers().contains_key("Sec-WebSocket-Extensions")
            || response.headers().contains_key("Sec-WebSocket-Protocol")
        {
            return Err(LOST);
        }
        Ok(socket)
    }

    pub(super) fn web_socket(
        &self,
        mut stream: Inbound,
        accept: &str,
        mut auth: http::ServiceAuth,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
        active: impl Fn() -> bool,
        observed: Observers<'_>,
    ) -> io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )?;
        stream.flush()?;
        let mut client = WebSocket::from_raw_socket(stream, Role::Server, Some(config()));
        let mut upstream = None;
        let mut open = Some(connect);
        for _ in 0..256 {
            client.get_mut().sock.until = Instant::now() + Duration::from_secs(60);
            let frame = match client.read() {
                Ok(Message::Close(_)) => {
                    let _ = client.flush();
                    break;
                }
                Ok(Message::Pong(_) | Message::Ping(_)) => {
                    if client.flush().is_err() {
                        break;
                    }
                    continue;
                }
                Ok(message) => message,
                Err(_) => break,
            };
            let start = Instant::now();
            let mut inspection = 0;
            let result = (|| -> Result<(), Finding> {
                let Message::Text(text) = frame else {
                    return Err(BAD);
                };
                let policy = self.policy.as_ref().ok_or(DOWN)?;
                let review = auth.during(|| {
                    crate::ws::request(policy, &text)
                        .and_then(|request| observed.review(policy, &request))
                });
                inspection = start.elapsed().as_micros();
                review?;
                self.current(client.get_mut(), start, &active)?;
                if upstream.is_none() {
                    let wire = self.open(open.take().ok_or(LOST)?).map_err(|_| LOST)?;
                    self.current(client.get_mut(), start, &active)?;
                    upstream = Some(self.upgrade(wire, &auth)?);
                }
                let remote = upstream.as_mut().ok_or(LOST)?;
                self.current(client.get_mut(), start, &active)?;
                remote.get_mut().sock.until = Instant::now() + Duration::from_secs(90);
                remote.send(Message::Text(text)).map_err(|_| LOST)?;
                let mut budget = http::MAX_BODY;
                for _ in 0..16384 {
                    match remote.read().map_err(|_| LOST)? {
                        Message::Text(data) => {
                            budget = budget.checked_sub(data.len()).ok_or(LOST)?;
                            let reply = crate::protocol::json(data.as_bytes()).map_err(|_| LOST)?;
                            let kind = reply.get("type").and_then(|v| v.as_str()).ok_or(LOST)?;
                            let complete = kind == "response.completed";
                            if !kind.starts_with("response.")
                                || matches!(kind, "response.failed" | "response.incomplete")
                            {
                                return Err(LOST);
                            }
                            client.send(Message::Text(data)).map_err(|_| LOST)?;
                            if complete {
                                return Ok(());
                            }
                        }
                        Message::Ping(_) | Message::Pong(_) => remote.flush().map_err(|_| LOST)?,
                        _ => return Err(LOST),
                    }
                }
                Err(LOST)
            })();
            let f = result.err().unwrap_or(OK);
            (observed.completed)(event(start, inspection, f));
            if f != OK {
                let msg = serde_json::json!({"type":"error","error":{"type":"review","code":f.verdict.label(),
                    "status":f.verdict.status(),"location":f.location.label()}});
                if client.send(Message::text(msg.to_string())).is_err()
                    || matches!(
                        f.verdict,
                        Verdict::UpstreamError | Verdict::Unavailable | Verdict::Cancelled
                    )
                {
                    break;
                }
            }
        }
        // Do not write automatic reconnects, retries, or close frames to
        // the remote service on a denied message. Drop this session.
        Ok(())
    }
}
