//! Accept a deliberately small, strict subset of the two public JSON protocols.
//! Unknown fields cannot be silently removed or passed through.
use crate::{Finding, Location, review};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
mod providers;
pub(crate) const RESPONSES: &str = "/v1/responses";
pub(crate) const CHAT: &str = "/v1/chat/completions";
type Check = Result<(), Finding>;
type Object = Map<String, Value>;
const BAD: Finding = Finding::invalid(Location::Request);

// serde_json::Value normally keeps the last occurrence of duplicate names.
// Reject them, including escaped duplicates, at every level before inspection.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}
struct StrictVisitor;
impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut values = Vec::new();
        while let Some(Strict(v)) = seq.next_element::<Strict>()? {
            if values.len() >= 4096 {
                return Err(de::Error::custom("too many values"));
            }
            values.push(v);
        }
        Ok(Strict(Value::Array(values)))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Strict, M::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.len() > 512 || values.len() >= 512 || values.contains_key(&key) {
                return Err(de::Error::custom("invalid member"));
            }
            values.insert(key, map.next_value::<Strict>()?.0);
        }
        Ok(Strict(Value::Object(values)))
    }
}

fn require(ok: bool) -> Check {
    if ok { Ok(()) } else { Err(BAD) }
}
fn keys(obj: &Object, names: &[&str]) -> Check {
    require(obj.keys().all(|k| names.contains(&k.as_str())))
}
fn string<'a>(obj: &'a Object, key: &str) -> Result<&'a str, Finding> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(BAD)
}
fn inspect_field(key: &str, value: &Value, loc: Location) -> Check {
    if !value.is_null()
        && let Some(field) = review::Field::classify(key)
    {
        field
            .check(value.as_str())
            .map_err(|v| Finding::new(v, loc))?;
    }
    Ok(())
}

/// Check numeric tokens in their original representation. Converting a long
/// decimal through f64 can discard exactly the digits we are meant to review.
/// Syntax, duplicate keys and container bounds are checked by Strict first.
pub(crate) fn numbers(policy: &crate::Policy, bytes: &[u8], loc: Location) -> Check {
    let bad = Finding::invalid(loc);
    let mut rest = bytes;
    let mut count = 0;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'"' {
            rest = tail;
            loop {
                let end = memchr::memchr2(b'"', b'\\', rest).ok_or(bad)?;
                if rest[end] == b'"' {
                    rest = &rest[end + 1..];
                    break;
                }
                rest = rest.get(end + 2..).ok_or(bad)?;
            }
        } else if first.is_ascii_digit() || first == b'-' {
            let n = rest
                .iter()
                .take_while(|b| b.is_ascii_digit() || b".+-Ee".contains(b))
                .count();
            count += 1;
            if n > 96 || count > 100_000 {
                return Err(bad);
            }
            policy.inspect(std::str::from_utf8(&rest[..n]).map_err(|_| bad)?, loc)?;
            rest = &rest[n..];
        } else {
            rest = tail
        }
    }
    Ok(())
}
// Local support limits. Out-of-range control values must not become an
// unreviewed channel even when a provider would accept or ignore them.
fn control(name: &str, v: &Value) -> Check {
    let valid = match name {
        "temperature" => v.as_f64().is_some_and(|n| (0.0..=2.0).contains(&n)),
        "top_p" => v.as_f64().is_some_and(|n| (0.0..=1.0).contains(&n)),
        "max_output_tokens" | "max_tokens" | "max_completion_tokens" => {
            v.as_u64().is_some_and(|n| (1..=1_048_576).contains(&n))
        }
        "top_k" | "dimensions" => v.as_u64().is_some_and(|n| (1..=65_536).contains(&n)),
        _ => false,
    };
    require(valid)
}
fn scan(policy: &crate::Policy, v: &Value, loc: Location, depth: u8) -> Check {
    scan_value(policy, v, loc, depth, Shape::Data)
}

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Data,
    Definition,
    PropertyNames,
}

// Only enter Definition after the complete tool declaration and its schema
// have passed the allowlist. Property names, descriptions, enum values and
// every arbitrary JSON object remain caller data.
fn scan_value(policy: &crate::Policy, v: &Value, loc: Location, depth: u8, shape: Shape) -> Check {
    require(depth < 24)?;
    match v {
        Value::Object(map) => {
            policy.object(map).map_err(|v| Finding::new(v, loc))?;
            for (k, v) in map {
                if shape == Shape::Definition {
                    policy.inspect_keyword(k, loc)?;
                } else {
                    policy.inspect(k, loc)?;
                }
                inspect_field(k, v, loc)?;
                let next = match (shape, k.as_str()) {
                    (Shape::Definition, "type") => {
                        require(depth + 1 < 24)?;
                        policy.inspect_keyword(v.as_str().ok_or(BAD)?, loc)?;
                        continue;
                    }
                    (Shape::Definition, "properties") => Shape::PropertyNames,
                    (Shape::PropertyNames, _)
                    | (
                        Shape::Definition,
                        "tools" | "function" | "items" | "parameters" | "input_schema",
                    ) => Shape::Definition,
                    _ => Shape::Data,
                };
                scan_value(policy, v, loc, depth + 1, next)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_value(policy, item, loc, depth + 1, shape)?
            }
        }
        Value::String(s) => inspect_text(policy, s, loc, depth)?,
        Value::Number(n) => policy.inspect(&n.to_string(), loc)?,
        _ => (),
    }
    Ok(())
}
pub(crate) fn inspect_text(policy: &crate::Policy, s: &str, loc: Location, depth: u8) -> Check {
    let bad = Finding::invalid(loc);
    if depth >= 24 {
        return Err(bad);
    }
    let text = s.trim();
    if text.starts_with(['{', '['])
        && (text.ends_with(['}', ']']) || text.starts_with("{\"") || text.starts_with("[{"))
    {
        let parsed = json(text.as_bytes()).map_err(|_| bad)?;
        numbers(policy, text.as_bytes(), loc)?;
        scan(policy, &parsed, loc, depth + 1)?;
        return review::inspect(s, loc);
    }
    // JSON embedded in Markdown is a second encoding layer. Inspect parsed
    // values as well as the surrounding text, never render the Markdown.
    let mut rest = text;
    let ticks = "\u{60}\u{60}\u{60}";
    let mut fences = 0;
    while let Some((_, after)) = rest.split_once(ticks) {
        let Some((kind, block)) = after.split_once('\n') else {
            break;
        };
        if !kind.trim().eq_ignore_ascii_case("json") {
            rest = after;
            continue;
        }
        let (data, after) = block.split_once(ticks).ok_or(bad)?;
        fences += 1;
        if fences > 64 {
            return Err(bad);
        }
        let parsed = json(data.as_bytes()).map_err(|_| bad)?;
        numbers(policy, data.as_bytes(), loc)?;
        scan(policy, &parsed, loc, depth + 1)?;
        rest = after;
    }
    // A tool can prepend status lines and append diagnostics. Decode a
    // bounded stream of complete object literals at their actual boundaries.
    // A JSON-looking object with a quoted key cannot fall back to plain text.
    let mut rest = text;
    let mut count = 0;
    while let Some(i) = memchr::memchr(b'{', rest.as_bytes()) {
        let raw = &rest[i..];
        rest = &raw[1..];
        if !rest.trim_start().starts_with('"') {
            continue;
        }
        count += 1;
        if count > 256 {
            return Err(bad);
        }
        let mut parser = serde_json::Deserializer::from_str(raw).into_iter::<Strict>();
        let Strict(item) = parser.next().ok_or(bad)?.map_err(|_| bad)?;
        let end = parser.byte_offset();
        numbers(policy, &raw.as_bytes()[..end], loc)?;
        scan(policy, &item, loc, depth + 1)?;
        rest = &raw[end..];
    }
    policy.inspect(s, loc)
}

pub(crate) fn json(bytes: &[u8]) -> Result<Value, Finding> {
    serde_json::from_slice::<Strict>(bytes)
        .map_err(|_| BAD)
        .map(|v| v.0)
}
pub(crate) fn inspect_json(policy: &crate::Policy, bytes: &[u8], loc: Location) -> Check {
    let value = json(bytes).map_err(|_| Finding::invalid(loc))?;
    numbers(policy, bytes, loc)?;
    scan(policy, &value, loc, 0)
}
fn typed_id(policy: &crate::Policy, text: &str, loc: Location) -> Check {
    let core = text.strip_prefix("msg_").unwrap_or(text);
    let id = core
        .split_once(':')
        .filter(|(_, s)| s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
        .map_or(core, |(v, _)| v);
    let uuid = id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => matches!(b, b'4' | b'7'),
            19 => b"89abAB".contains(&b),
            _ => b.is_ascii_hexdigit(),
        });
    if !uuid {
        return policy.inspect(text, loc);
    }
    // Keep registration checks exact. A UUID's hyphens are structural
    // delimiters, so do not join unrelated groups as a telephone number.
    policy.inspect_enrolled(text, loc)?;
    review::inspect(&text.replace('-', "/"), loc)
}
fn client_metadata(policy: &crate::Policy, fields: &Object, turn: bool) -> Check {
    let loc = Location::Metadata;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64);
    policy.object(fields).map_err(|v| Finding::new(v, loc))?;
    for (key, v) in fields {
        policy.inspect(key, loc)?;
        match key.as_str() {
            "x-codex-turn-metadata" if !turn => {
                let nested =
                    json(string(fields, key)?.as_bytes()).map_err(|_| Finding::invalid(loc))?;
                client_metadata(
                    policy,
                    nested.as_object().ok_or(Finding::invalid(loc))?,
                    true,
                )?;
            }
            "turn_started_at_unix_ms"
                if turn
                    && now
                        .zip(v.as_u64())
                        .is_some_and(|(n, t)| t.abs_diff(n) <= 300_000) =>
            {
                policy.inspect_enrolled(&v.to_string(), loc)?;
            }
            "x-codex-window-id"
            | "x-codex-installation-id"
            | "session_id"
            | "thread_id"
            | "turn_id"
            | "root_turn_id"
            | "context_window_id"
            | "installation_id"
            | "window_id" => {
                typed_id(policy, string(fields, key)?, loc)?;
            }
            _ => {
                inspect_field(key, v, loc)?;
                scan(policy, v, loc, 1)?
            }
        }
    }
    Ok(())
}
fn schema(v: &Value, depth: usize) -> Check {
    require(depth <= 12)?;
    let obj = v.as_object().ok_or(BAD)?;
    require(matches!(
        obj.get("type").and_then(Value::as_str),
        Some("string" | "number" | "integer" | "boolean" | "array" | "object" | "null")
    ))?;
    for (k, v) in obj {
        match k.as_str() {
            "type" | "description" | "title" => require(v.is_string())?,
            "required" => require(v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))?,
            "enum" => require(v.as_array().is_some_and(|a| {
                !a.is_empty() && a.iter().all(|u| !u.is_object() && !u.is_array())
            }))?,
            "additionalProperties" => require(v.is_boolean())?,
            "properties" => {
                for sub in v.as_object().ok_or(BAD)?.values() {
                    schema(sub, depth + 1)?
                }
            }
            "items" => schema(v, depth + 1)?,
            _ => return Err(BAD),
        }
    }
    Ok(())
}
fn definition(tool: &Object, chat: bool, allow_group: bool) -> Check {
    let kind = string(tool, "type")?;
    if kind == "namespace" && allow_group && !chat {
        keys(tool, &["type", "name", "description", "tools"])?;
        string(tool, "name")?;
        require(tool.get("description").is_none_or(Value::is_string))?;
        let group = tool.get("tools").and_then(Value::as_array).ok_or(BAD)?;
        require(!group.is_empty() && group.len() <= 64)?;
        for t in group {
            definition(t.as_object().ok_or(BAD)?, false, false)?
        }
        return Ok(());
    }
    require(kind == "function")?;
    let f = if chat {
        keys(tool, &["type", "function"])?;
        let sub = tool.get("function").and_then(Value::as_object).ok_or(BAD)?;
        keys(sub, &["name", "description", "strict", "parameters"])?;
        sub
    } else {
        keys(
            tool,
            &["type", "name", "description", "strict", "parameters"],
        )?;
        tool
    };
    string(f, "name")?;
    require(
        f.get("description").is_none_or(Value::is_string)
            && f.get("strict").is_none_or(Value::is_boolean),
    )?;
    if let Some(v) = f.get("parameters") {
        schema(v, 0)?
    }
    Ok(())
}
fn call_args(policy: &crate::Policy, m: &Object) -> Check {
    policy.inspect(string(m, "name")?, Location::Tool)?;
    let raw = string(m, "arguments")?.as_bytes();
    let args = json(raw)?;
    numbers(policy, raw, Location::Tool)?;
    require(args.is_object())?;
    scan(policy, &args, Location::Tool, 0)
}

fn message(
    policy: &crate::Policy,
    m: &Object,
    chat: bool,
    files: &mut crate::attachments::Batch,
) -> Check {
    let kind = m.get("type").map(|v| v.as_str().ok_or(BAD)).transpose()?;
    if !chat && kind == Some("function_call") {
        keys(
            m,
            &[
                "type",
                "call_id",
                "name",
                "arguments",
                "id",
                "status",
                "namespace",
            ],
        )?;
        policy.inspect(string(m, "call_id")?, Location::Tool)?;
        for key in ["id", "namespace"] {
            if m.contains_key(key) {
                policy.inspect(string(m, key)?, Location::Tool)?
            }
        }
        require(m.get("status").is_none_or(|s| s == "completed"))?;
        return call_args(policy, m);
    }
    if !chat && kind == Some("function_call_output") {
        keys(m, &["type", "call_id", "output", "status", "id"])?;
        policy.inspect(string(m, "call_id")?, Location::Tool)?;
        if m.contains_key("id") {
            typed_id(policy, string(m, "id")?, Location::Tool)?
        }
        require(m.get("status").is_none_or(|v| v == "completed"))?;
        let out = m.get("output").ok_or(BAD)?;
        return inspect_content(policy, out, Location::Tool, false, files);
    }
    require(kind.is_none() || (!chat && kind == Some("message")))?;
    keys(
        m,
        &[
            "role",
            "content",
            "type",
            "name",
            "tool_call_id",
            "id",
            "tool_calls",
        ],
    )?;
    let role = string(m, "role")?;
    let loc = match role {
        "user" => Location::Input,
        "assistant" => Location::History,
        "system" | "developer" => Location::Instructions,
        "tool" if chat => Location::Tool,
        _ => return Err(BAD),
    };
    if role == "tool" {
        policy.inspect(string(m, "tool_call_id")?, loc)?
    } else {
        require(!m.contains_key("tool_call_id"))?;
    }
    if m.contains_key("name") {
        policy.inspect(string(m, "name")?, loc)?
    }
    if m.contains_key("id") {
        require(!chat)?;
        typed_id(policy, string(m, "id")?, loc)?;
    }
    if let Some(calls) = m.get("tool_calls") {
        require(chat && role == "assistant")?;
        let items = calls.as_array().ok_or(BAD)?;
        require(!items.is_empty())?;
        for call in items {
            let call = call.as_object().ok_or(BAD)?;
            keys(call, &["id", "type", "function"])?;
            require(string(call, "type")? == "function")?;
            policy.inspect(string(call, "id")?, Location::Tool)?;
            let f = call.get("function").and_then(Value::as_object).ok_or(BAD)?;
            keys(f, &["name", "arguments"])?;
            call_args(policy, f)?
        }
        if m.get("content").is_none_or(Value::is_null) {
            return Ok(());
        }
    }
    let content = m.get("content").ok_or(BAD)?;
    inspect_content(policy, content, loc, chat, files)
}

fn inspect_content(
    policy: &crate::Policy,
    content: &Value,
    loc: Location,
    chat: bool,
    files: &mut crate::attachments::Batch,
) -> Check {
    if content.is_string() {
        return scan(policy, content, loc, 0);
    }
    let blocks = content.as_array().ok_or(BAD)?;
    require(!blocks.is_empty())?;
    let mut joined = String::new();
    for part in blocks {
        let part = part.as_object().ok_or(BAD)?;
        let t = string(part, "type")?;
        if loc == Location::Input || (!chat && loc == Location::Tool) {
            match (chat, t) {
                (false, "input_file") => {
                    keys(part, &["type", "filename", "file_data"])?;
                    files.inline(
                        policy,
                        Some(string(part, "filename")?),
                        string(part, "file_data")?,
                    )?;
                    continue;
                }
                (false, "input_image") => {
                    keys(part, &["type", "image_url", "detail"])?;
                    require(part.get("detail").is_none_or(|d| {
                        matches!(d.as_str(), Some("low" | "high" | "auto" | "original"))
                    }))?;
                    files.inline(policy, None, string(part, "image_url")?)?;
                    continue;
                }
                (true, "image_url") => {
                    keys(part, &["type", "image_url"])?;
                    let im = part["image_url"].as_object().ok_or(BAD)?;
                    keys(im, &["url", "detail"])?;
                    require(
                        im.get("detail")
                            .is_none_or(|d| matches!(d.as_str(), Some("low" | "high" | "auto"))),
                    )?;
                    files.inline(policy, None, string(im, "url")?)?;
                    continue;
                }
                _ => (),
            }
        }
        keys(part, &["type", "text"])?;
        require(if chat {
            t == "text"
        } else {
            t == "input_text" || (loc == Location::History && t == "output_text")
        })?;
        let text = string(part, "text")?;
        scan(policy, &part["text"], loc, 0)?;
        joined.push_str(text);
    }
    if blocks.len() > 1 && !joined.is_empty() {
        inspect_text(policy, &joined, loc, 0)?
    }
    Ok(())
}

pub(crate) fn inspect(policy: &crate::Policy, path: &str, body: &[u8]) -> Result<bool, Finding> {
    let chat = match path {
        CHAT => true,
        RESPONSES | "/v1/messages" | "/v1/embeddings" => false,
        _ => return Err(BAD),
    };
    let parsed = json(body)?;
    numbers(policy, body, Location::Metadata)?;
    let obj = parsed.as_object().ok_or(BAD)?;
    let model = string(obj, "model")?;
    require(
        model.len() <= 160
            && model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:_/-".contains(&b)),
    )?;
    policy.inspect(model, Location::Request)?;
    if path == "/v1/messages" {
        return providers::messages(policy, obj);
    }
    if path == "/v1/embeddings" {
        return providers::embeddings(policy, obj);
    }
    let input_key = if chat { "messages" } else { "input" };
    for (name, val) in obj {
        match name.as_str() {
            "model" => (),
            k if k == input_key => (),
            "stream" | "store" | "parallel_tool_calls" => require(val.is_boolean())?,
            "tools" => {
                let tools = val.as_array().ok_or(BAD)?;
                require(tools.len() <= 128)?;
                for tool in tools {
                    definition(tool.as_object().ok_or(BAD)?, chat, true)?
                }
                scan_value(policy, val, Location::Tool, 0, Shape::Definition)?
            }
            "tool_choice" => require(matches!(val.as_str(), Some("auto" | "none" | "required")))?,
            "reasoning" if !chat => {
                let reasoning = val.as_object().ok_or(BAD)?;
                keys(reasoning, &["summary", "effort"])?;
                require(reasoning.get("summary").is_none_or(|v| {
                    matches!(v.as_str(), Some("auto" | "concise" | "detailed" | "none"))
                }))?;
                require(reasoning.get("effort").is_none_or(|v| {
                    matches!(
                        v.as_str(),
                        Some("none" | "minimal" | "low" | "medium" | "high" | "xhigh")
                    )
                }))?;
            }
            "include" if !chat => require(
                val.as_array()
                    .is_some_and(|a| a.iter().all(|x| x == "reasoning.encrypted_content")),
            )?,
            "prompt_cache_key" => typed_id(policy, string(obj, name)?, Location::Metadata)?,
            "temperature" | "top_p" => control(name, val)?,
            "max_output_tokens" if !chat => control(name, val)?,
            "max_tokens" | "max_completion_tokens" if chat => control(name, val)?,
            "instructions" if !chat => {
                require(val.is_string())?;
                scan(policy, val, Location::Instructions, 0)?
            }
            "metadata" | "client_metadata" => {
                let m = val.as_object().ok_or(BAD)?;
                require(m.values().all(Value::is_string))?;
                if name == "client_metadata" {
                    client_metadata(policy, m, false)?
                } else {
                    scan(policy, val, Location::Metadata, 0)?
                }
            }
            _ => return Err(BAD),
        }
    }
    let input = obj.get(input_key).ok_or(BAD)?;
    let streaming = obj.get("stream").is_some_and(|v| v == true);
    if !chat && input.is_string() {
        require(!string(obj, "input")?.trim().is_empty())?;
        scan(policy, input, Location::Input, 0)?;
        return Ok(streaming);
    }
    let arr = input.as_array().ok_or(BAD)?;
    require(!arr.is_empty())?;
    let mut files = crate::attachments::Batch::default();
    for msg in arr {
        message(policy, msg.as_object().ok_or(BAD)?, chat, &mut files)?
    }
    Ok(streaming)
}
