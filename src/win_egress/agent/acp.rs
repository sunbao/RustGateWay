//! A minimal external client for the bundled Agent's documented ACP stdio
//! entry. All output is consumed privately; no account, filesystem API,
//! external MCP server, tool permission, or resume operation is provided.
use super::*;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{ChildStdin, ChildStdout};

const LIMIT: u64 = 1024 * 1024;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn issued_turn_is_a_real_time_based_uuid_v7() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let a = id().unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(&a[12..13], "7");
        assert!(b"89ab".contains(&a.as_bytes()[16]));
        assert!(u128::from_str_radix(&a[..12], 16).unwrap().abs_diff(now) < 10000);
        assert_ne!(a, id().unwrap());
    }
}
fn next(r: &mut BufReader<ChildStdout>) -> io::Result<Value> {
    let mut line = Zeroizing::new(Vec::new());
    let length = r.by_ref().take(LIMIT).read_until(b'\n', &mut line)?;
    if length == 0 || line.last() != Some(&b'\n') {
        eprintln!("ACP premature EOF or interrupted line, bytes={length}");
        return Err(denied());
    }
    serde_json::from_slice(&line).map_err(|_| {
        eprintln!("ACP invalid line, bytes={length}");
        denied()
    })
}
fn send(w: &mut ChildStdin, value: &Value) -> io::Result<()> {
    writeln!(w, "{value}")?;
    w.flush()
}

#[derive(Default)]
struct Responses {
    accepted: bool,
    rejected: bool,
    denied_permission: bool,
}
impl Responses {
    fn observe(&mut self, message: &Value) {
        let value = Zeroizing::new(message.to_string());
        let failed = value.contains("403")
            && (value.contains("credential")
                || value.contains("privacy")
                || value.contains("blocked"));
        self.rejected |= failed;
        if message["method"] == "session/update" {
            let update = &message["params"]["update"];
            self.accepted |= update["sessionUpdate"] == "agent_message_chunk"
                && update["content"]["text"]
                    .as_str()
                    .is_some_and(|s| s.contains("Local receiver OK"));
        }
    }
    fn call(
        &mut self,
        writer: &mut ChildStdin,
        r: &mut BufReader<ChildStdout>,
        id: u32,
        method: &str,
        params: Value,
    ) -> io::Result<Value> {
        send(
            writer,
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
        )?;
        for _ in 0..1024 {
            let m = next(r).inspect_err(|_| eprintln!("ACP failed during {method}"))?;
            if m["jsonrpc"] != "2.0" {
                eprintln!("Unexpected protocol during {method}");
                return Err(denied());
            }
            self.observe(&m);
            if m.get("method").is_some() {
                if let Some(req) = m.get("id") {
                    let reply = if m["method"] == "session/request_permission" {
                        self.denied_permission = true;
                        json!({"jsonrpc":"2.0","id":req,"result":{"outcome":{"outcome":"cancelled"}}})
                    } else {
                        json!({"jsonrpc":"2.0","id":req,"error":{"code":-32601,"message":"Not supported"}})
                    };
                    send(writer, &reply)?;
                }
                continue;
            }
            if m["id"] != id {
                eprintln!("Unexpected response ID during {method}");
                return Err(denied());
            }
            if let Some(err) = m.get("error") {
                if id == 3 {
                    return Ok(Value::Null);
                }
                eprintln!(
                    "ACP call {id} failed, error code {:?}",
                    err.get("code").and_then(|x| x.as_i64())
                );
                return Err(denied());
            }
            return m.get("result").cloned().ok_or_else(denied);
        }
        Err(denied())
    }
}
pub(super) fn id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| denied())?;
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| denied())?
        .as_millis();
    if ms >= (1u128 << 48) {
        return Err(denied());
    }
    bytes[..6].copy_from_slice(&ms.to_be_bytes()[10..]);
    bytes[6] = (bytes[6] & 15) | 0x70;
    bytes[8] = (bytes[8] & 63) | 0x80;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub(super) fn drive(
    mut stdin: ChildStdin,
    stdout: ChildStdout,
    work: PathBuf,
    prompt: String,
    turn: String,
) -> io::Result<(bool, bool)> {
    let mut incoming = BufReader::new(stdout);
    let mut responses = Responses::default();
    let init = responses.call(
        &mut stdin,
        &mut incoming,
        1,
        "initialize",
        json!({"protocolVersion":1,
        "clientInfo":{"name":"RustGateway","version":"0.1.0"},"clientCapabilities":{}}),
    )?;
    if init["protocolVersion"] != 1 {
        eprintln!(
            "ACP reported protocol {:?}",
            init["protocolVersion"].as_u64()
        );
        return Err(denied());
    }
    let session = responses.call(
        &mut stdin,
        &mut incoming,
        2,
        "session/new",
        json!({"cwd":work,"mcpServers":[]}),
    )?;
    let sid = session["sessionId"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(denied)?;
    let result=responses.call(&mut stdin,&mut incoming,3,"session/prompt",
        json!({"sessionId":sid,"prompt":[{"type":"text","text":prompt}],"_meta":{"codebuddy.ai/conversationRequestId":turn}}))?;
    let ended = result["stopReason"] == "end_turn";
    println!(
        "{}",
        json!({"acp_prompt_completed":true,"end_turn":ended,"acp_received_reply":responses.accepted,
        "acp_received_denial":responses.rejected,"permission_requested":responses.denied_permission})
    );
    Ok((
        ended && responses.accepted && !responses.denied_permission,
        responses.rejected,
    ))
}
