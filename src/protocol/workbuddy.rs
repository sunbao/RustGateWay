//! The gateway receives a Chat Completions request from the installed runtime.
//! WorkBuddy adds its own envelope and may insert blocks ahead of the question.
//! Validate additions separately; the public API parser stays unchanged.
use super::*;
use crate::{Policy, Verdict};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Attempt {
    pub event: crate::Event,
    pub stats: Summary,
    pub body_bytes: usize,
    pub marker_received: bool,
}

/// The producer has already been authenticated via its socket PID. The URL and
/// the test key are single-run capabilities. An approved test request is sent
/// to a separate local receiver only; no user credential is passed on.
pub struct LocalReview<'a> {
    pub path: &'a str,
    pub marker: &'a str,
    pub synthetic_key: &'a str,
    pub receiver: u16,
    pub policy: &'a Policy,
}
/// Optional proof of the concrete ACP turn and the file read in the previous
/// round. Neither value is derived from the request being verified.
#[derive(Default, Clone, Copy)]
pub struct Witness<'a> {
    pub turn: Option<&'a str>,
    pub result: Option<&'a str>,
}
impl LocalReview<'_> {
    pub fn handle(
        &self,
        mut wire: TcpStream,
        witness: Witness<'_>,
        live: impl Fn() -> bool,
    ) -> Attempt {
        let start = Instant::now();
        let mut summary = Summary::default();
        let mut length = 0;
        let mut inspection_us = 0;
        let mut started = false;
        let lost = Finding::new(Verdict::UpstreamError, Location::Request);
        let unavailable = Finding::new(Verdict::Unavailable, Location::Request);
        let result = (|| {
            require(
                live()
                    && self.receiver >= 1024
                    && self.path.starts_with('/')
                    && self.path.ends_with("/v1/chat/completions")
                    && wire
                        .local_addr()
                        .is_ok_and(|addr| addr.port() != self.receiver),
            )?;
            let packet =
                crate::http::agent_packet(&wire, self.path, Some(self.synthetic_key), witness.turn)
                    .map_err(|_| BAD)?;
            length = packet.body.len();
            let check = Instant::now();
            let review = examine(
                self.policy,
                &packet.body,
                self.marker,
                self.synthetic_key,
                witness,
                &mut summary,
            );
            inspection_us = check.elapsed().as_micros();
            review?;
            let current = || {
                if !live()
                    || check.elapsed() >= Duration::from_secs(15)
                    || self.policy.sources.as_ref().is_some_and(|p| !p.valid())
                {
                    return Err(unavailable);
                }
                if !crate::http::waiting(&wire) {
                    return Err(Finding::new(Verdict::Cancelled, Location::Request));
                }
                Ok(())
            };
            current()?;
            let upstream = crate::http::connect(self.receiver).map_err(|_| lost)?;
            current()?;
            crate::http::forward(&mut wire, upstream, packet, summary.streaming, &mut started)
                .map_err(|_| lost)
        })();
        let finding = result
            .err()
            .unwrap_or(Finding::new(Verdict::Sent, Location::Request));
        if finding.verdict != Verdict::Sent && !started {
            let _ = crate::http::reject(&mut wire, finding);
        }
        Attempt {
            event: crate::Event {
                verdict: finding.verdict,
                location: finding.location,
                part: finding.part,
                inspection_us,
                elapsed_us: start.elapsed().as_micros(),
            },
            stats: summary,
            body_bytes: length,
            marker_received: summary.marker_in_user,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Summary {
    pub messages: usize,
    pub user_blocks: usize,
    pub context_bytes: usize,
    pub system_bytes: usize,
    pub tool_results: usize,
    pub marker_in_user: bool,
    pub streaming: bool,
    pub turn_matched: bool,
    pub fixture_matched: bool,
}

const META: Finding = Finding::invalid(Location::Metadata);
fn extra(policy: &Policy, v: &Value) -> Check {
    scan(policy, v, Location::Metadata, 0)?;
    let m = v.as_object().ok_or(META)?;
    keys(m, &["harnessMetadata", "initiator", "interactionType"])?;
    for k in ["initiator", "interactionType"] {
        if let Some(x) = m.get(k) {
            require(x.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 96))?;
        }
    }
    if let Some(field) = m.get("harnessMetadata") {
        let text = field.as_str().ok_or(META)?;
        require(text.len() <= 4096)?;
        let data = json(text.as_bytes())?;
        scan(policy, &data, Location::Metadata, 0)?;
        let inner = data.as_object().ok_or(META)?;
        keys(
            inner,
            &[
                "schemaVersion",
                "stepIndex",
                "harnessVersion",
                "agent",
                "contextWindowId",
                "previous",
            ],
        )?;
        for k in ["stepIndex", "schemaVersion"] {
            require(
                inner
                    .get(k)
                    .is_none_or(|v| v.as_u64().is_some_and(|n| n <= 100000)),
            )?;
        }
        for k in ["harnessVersion", "contextWindowId"] {
            require(
                inner
                    .get(k)
                    .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128)),
            )?;
        }
        if let Some(a) = inner.get("agent") {
            let a = a.as_object().ok_or(META)?;
            keys(a, &["depth"])?;
            require(
                a.get("depth")
                    .is_some_and(|v| v.as_u64().is_some_and(|n| n <= 128)),
            )?;
        }
        if let Some(previous) = inner.get("previous") {
            let m = previous.as_object().ok_or(META)?;
            keys(m, &["conversationMessageId"])?;
            let id = string(m, "conversationMessageId")?;
            require(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))?;
        }
    }
    Ok(())
}
fn message_extension(
    policy: &Policy,
    value: &Value,
    summary: &mut Summary,
    files: &mut crate::attachments::Batch,
) -> Check {
    let mut msg = value.as_object().ok_or(BAD)?.clone();
    let continuation = matches!(string(&msg, "role")?, "assistant" | "tool");
    if let Some(applied)=msg.remove("contextStatusApplied"){
        // The producer's own status flag can never waive inspection.
        require(string(&msg,"role")?=="tool" && applied.is_boolean())?;
    }
    if let Some(step) = msg.remove("stepSeq") {
        require(continuation && step.as_u64().is_some_and(|n| n <= 100000))?;
    }
    if let Some(id) = msg.remove("entryId") {
        let entry=id.as_str().ok_or(META)?;
        policy.inspect(entry, Location::Metadata)?;
        require(continuation && entry.len() == 36 && entry.bytes().enumerate().all(|(i,b)|{
            if matches!(i,8|13|18|23) {b==b'-'}else{b.is_ascii_hexdigit()}
        }))?;
    }
    for name in [
        "agent",
        "conversationRequestId",
        "messageId",
        "traceId",
        "model",
        "requestModelId",
        "requestModelName",
    ] {
        if let Some(x) = msg.remove(name) {
            let s = x.as_str().ok_or(META)?;
            policy.inspect(s, Location::Metadata)?;
            require(continuation || matches!(name, "agent" | "conversationRequestId"))?;
            if matches!(name, "messageId" | "traceId") {
                require(s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))?;
            }
            require(
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            )?;
        }
    }
    let role = string(&msg, "role")?;
    if let Some(content) = msg.get("content") {
        match role {
            "system" | "developer" => summary.system_bytes += content.as_str().map_or(0, str::len),
            "user" => {
                if content.is_string() {
                    summary.user_blocks += 1;
                } else if let Some(list) = content.as_array() {
                    summary.user_blocks += list.len();
                    if let Some((_, context)) = list.split_last() {
                        summary.context_bytes += context
                            .iter()
                            .filter_map(|b| b.get("text")?.as_str())
                            .map(str::len)
                            .sum::<usize>();
                    }
                }
            }
            "tool" => summary.tool_results += 1,
            _ => {}
        }
    }
    message(policy, &msg, true, files)
}
pub(crate) fn examine(
    policy: &Policy,
    body: &[u8],
    marker: &str,
    secret: &str,
    witness: Witness<'_>,
    stats: &mut Summary,
) -> Check {
    require(
        !body.is_empty()
            && body.len() <= crate::http::MAX_BODY
            && !marker.is_empty()
            && !secret.is_empty(),
    )?;
    let packet = json(body)?;
    // Repeat checking after JSON escape decoding. Do not add transport keys
    // to any shared application policy, output record or retained structure.
    if memchr::memmem::find(body, secret.as_bytes()).is_some()
        || packet.to_string().contains(secret)
    {
        return Err(Finding::new(Verdict::Credential, Location::Request));
    }
    numbers(policy, body, Location::Metadata)?;
    let obj = packet.as_object().ok_or(BAD)?;
    let items = obj.get("messages").and_then(Value::as_array).ok_or(BAD)?;
    stats.messages = items.len();
    // Use the exact same decoded final user block for decisions and evidence.
    // History, system instructions and tool output cannot identify the trial.
    let user = items
        .iter()
        .rev()
        .find(|m| m["role"] == "user")
        .ok_or(BAD)?;
    let visible = &user["content"];
    stats.marker_in_user = visible
        .as_str()
        .or_else(|| {
            let block = visible.as_array()?.last()?;
            if block["type"] != "text" {
                return None;
            }
            block["text"].as_str()
        })
        .is_some_and(|s| s.contains(marker));
    if let Some(turn) = witness.turn {
        stats.turn_matched = !turn.is_empty() && user["conversationRequestId"] == turn;
        require(stats.turn_matched)?;
    }
    if let Some(tag) = witness.result {
        let tool = items.last().ok_or(BAD)?;
        stats.fixture_matched = !tag.is_empty()
            && tool["role"] == "tool"
            && tool["content"].as_str().is_some_and(|s| s.contains(tag));
        require(stats.fixture_matched)?;
    }
    let model = string(obj, "model")?;
    policy.inspect(model, Location::Request)?;
    require(
        model.len() <= 160
            && model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:_/-".contains(&b)),
    )?;
    for (name, val) in obj {
        match name.as_str() {
            "model" | "messages" => (),
            "extra_vars" => extra(policy, val)?,
            "stream" => {
                stats.streaming = val.as_bool().ok_or(BAD)?;
            }
            "stream_options" => {
                let m = val.as_object().ok_or(BAD)?;
                keys(m, &["include_usage"])?;
                require(m.get("include_usage").is_some_and(Value::is_boolean))?;
            }
            "cache_retention" => require(matches!(
                val.as_str(),
                Some("none" | "short" | "long" | "24h" | "5m" | "1h")
            ))?,
            "max_tokens" | "max_completion_tokens" | "temperature" | "top_p" => control(name, val)?,
            "tools" => {
                let tools = val.as_array().ok_or(BAD)?;
                require(tools.len() <= 128)?;
                for tool in tools {
                    // The bundled Read function labels its JSON Schema version.
                    // Only that one literal is valid. Never resolve a URI. Keep
                    // the complete, unchanged object for scanning and delivery.
                    let mut descriptor = tool.clone();
                    if let Some(schema) = descriptor
                        .pointer_mut("/function/parameters")
                        .and_then(Value::as_object_mut)
                        .and_then(|obj| obj.remove("$schema"))
                    {
                        require(schema == "http://json-schema.org/draft-07/schema#")?;
                    }
                    definition(descriptor.as_object().ok_or(BAD)?, true, true)?;
                }
                scan(policy, val, Location::Tool, 0)?;
            }
            "tool_choice" => require(matches!(val.as_str(), Some("auto" | "none" | "required")))?,
            "parallel_tool_calls" => require(val.is_boolean())?,
            _ => return Err(BAD),
        }
    }
    let mut files = crate::attachments::Batch::default();
    for m in items {
        message_extension(policy, m, stats, &mut files)?;
    }
    require(stats.marker_in_user)?;
    if policy.sources.as_ref().is_some_and(|x| !x.valid()) {
        return Err(Finding::new(Verdict::Unavailable, Location::Request));
    }
    Ok(())
}
/// Inspect, without opening any transport. Success is not a delivery receipt.
pub fn review(
    policy: &Policy,
    body: &[u8],
    marker: &str,
    secret: &str,
) -> Result<Summary, (Verdict, Location)> {
    review_bound(policy, body, marker, secret, Witness::default())
}
pub fn review_bound(
    policy: &Policy,
    body: &[u8],
    marker: &str,
    secret: &str,
    witness: Witness<'_>,
) -> Result<Summary, (Verdict, Location)> {
    let mut stats = Summary::default();
    examine(policy, body, marker, secret, witness, &mut stats)
        .map_err(|f| (f.verdict, f.location))?;
    Ok(stats)
}
