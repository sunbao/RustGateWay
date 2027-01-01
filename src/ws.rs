//! A local, authenticated Responses WebSocket adapter, with independent
//! review for each complete message. The upstream remains the fixed HTTP peer.
use crate::{Event, Finding, Gateway, Location, Verdict, http, protocol};
use serde_json::{Value, json};
use std::{
    io::Write,
    net::TcpStream,
    time::{Duration, Instant},
};
use tungstenite::{
    Message, WebSocket,
    protocol::{Role, WebSocketConfig},
};
const BAD: Finding = Finding::invalid(Location::Request);
const LOST: Finding = Finding::new(Verdict::UpstreamError, Location::Request);

pub(crate) fn request(policy: &crate::Policy, message: &str) -> Result<http::Request, Finding> {
    let mut value = protocol::json(message.as_bytes())?;
    protocol::numbers(policy, message.as_bytes(), Location::Metadata)?;
    let obj = value.as_object_mut().ok_or(BAD)?;
    if obj.remove("type").as_ref().and_then(Value::as_str) != Some("response.create")
        || obj.get("stream").is_some_and(|v| v != false)
    {
        return Err(BAD);
    }
    // No previous_response_id or connection-carried permission. The HTTP
    // payload is reconstructed first and inspected exactly as transmitted.
    let body = serde_json::to_vec(&value).map_err(|_| BAD)?;
    if body.len() > http::MAX_BODY {
        return Err(BAD);
    }
    Ok(http::Request {
        path: protocol::RESPONSES.into(),
        body,
        boundary: None,
        websocket: None,
    })
}
impl Gateway {
    fn socket_message(
        &self,
        origin: &TcpStream,
        message: &str,
        state: &mut crate::Transfer,
    ) -> Result<Value, Finding> {
        let request = request(&self.policy, message)?;
        let mut http_response = Vec::new();
        self.handle(&mut http_response, origin, request, state)?;
        let header = memchr::memmem::find(&http_response, b"\r\n\r\n").ok_or(LOST)?;
        let response = protocol::json(&http_response[header + 4..]).map_err(|_| LOST)?;
        Ok(json!({"type":"response.completed","response":response}))
    }
    pub(crate) fn socket_session(
        &self,
        mut stream: TcpStream,
        accept: &str,
        observed: impl Fn(Event),
    ) {
        if stream.set_read_timeout(Some(Duration::from_secs(12))).is_err() ||
            write!(stream,"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").is_err(){return}
        let config = WebSocketConfig::default()
            .read_buffer_size(16 * 1024)
            .max_message_size(Some(http::MAX_BODY))
            .max_frame_size(Some(http::MAX_BODY))
            .accept_unmasked_frames(false);
        let mut ws = WebSocket::from_raw_socket(stream, Role::Server, Some(config));
        for _ in 0..256 {
            let message = ws.read();
            let start = Instant::now();
            let mut state = crate::Transfer::default();
            let result = match message {
                Ok(Message::Close(_)) => {
                    let _ = ws.flush();
                    return;
                }
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                    if ws.flush().is_err() {
                        return;
                    }
                    continue;
                }
                Ok(Message::Text(text)) => self.socket_message(ws.get_ref(), &text, &mut state),
                Ok(_) => Err(BAD),
                Err(_) => return,
            };
            let (found, response) = match result {
                Ok(value) => (Finding::new(Verdict::Sent, Location::Request), value),
                Err(f) => (
                    f,
                    json!({"type":"error","error":{"type":"review","status":f.verdict.status(),"code":f.verdict.label(),"location":f.location.label(),"item":f.location.item(),"part":f.part.map(crate::Part::label)}}),
                ),
            };
            observed(Event {
                operation: crate::Operation::Request,
                verdict: found.verdict,
                location: found.location,
                part: found.part,
                elapsed_us: start.elapsed().as_micros(),
                inspection_us: state.inspection_us,
            });
            if ws.send(Message::text(response.to_string())).is_err() {
                return;
            }
        }
        let _ = ws.close(None);
    }
}
