//! Explicit formats for Messages and text-only embedding requests.
use super::{BAD, Check, Finding, Location, Object, keys, require, scan, schema, string};
use crate::{Policy, attachments::Batch};
use serde_json::Value;

pub(super) fn embeddings(policy: &Policy, obj: &Object) -> Result<bool, Finding> {
    keys(
        obj,
        &["model", "input", "encoding_format", "dimensions", "user"],
    )?;
    require(
        obj.get("encoding_format")
            .is_none_or(|v| matches!(v.as_str(), Some("float" | "base64"))),
    )?;
    if let Some(v) = obj.get("dimensions") {
        super::control("dimensions", v)?
    }
    if obj.contains_key("user") {
        policy.inspect(string(obj, "user")?, Location::Metadata)?
    }
    let input = obj.get("input").ok_or(BAD)?;
    let valid = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
    require(
        valid(input)
            || input
                .as_array()
                .is_some_and(|a| !a.is_empty() && a.iter().all(valid)),
    )?;
    scan(policy, input, Location::Input, 0)?;
    Ok(false)
}
fn content(policy: &Policy, files: &mut Batch, v: &Value, loc: Location) -> Check {
    if let Some(s) = v.as_str() {
        require(!s.trim().is_empty())?;
        return scan(policy, v, loc, 0);
    }
    let blocks = v.as_array().ok_or(BAD)?;
    require(!blocks.is_empty())?;
    let mut joined = String::new();
    for block in blocks {
        let part = block.as_object().ok_or(BAD)?;
        match string(part, "type")? {
            "text" => {
                keys(part, &["type", "text"])?;
                let s = string(part, "text")?;
                scan(policy, &part["text"], loc, 0)?;
                joined.push_str(s)
            }
            "image" if matches!(loc, Location::Input | Location::Tool) => {
                keys(part, &["type", "source"])?;
                let source = part.get("source").and_then(Value::as_object).ok_or(BAD)?;
                keys(source, &["type", "media_type", "data"])?;
                require(string(source, "type")? == "base64")?;
                let mime = string(source, "media_type")?;
                require(matches!(mime, "image/png" | "image/jpeg"))?;
                let image = string(source, "data")?;
                files.inline(policy, None, &format!("data:{mime};base64,{image}"))?
            }
            "tool_use" if loc == Location::History => {
                keys(part, &["type", "name", "id", "input"])?;
                for k in ["name", "id"] {
                    policy.inspect(string(part, k)?, Location::Tool)?
                }
                let args = part.get("input").ok_or(BAD)?;
                require(args.is_object())?;
                scan(policy, args, Location::Tool, 0)?
            }
            "tool_result" if loc == Location::Input => {
                keys(part, &["type", "content", "tool_use_id", "is_error"])?;
                policy.inspect(string(part, "tool_use_id")?, Location::Tool)?;
                require(part.get("is_error").is_none_or(Value::is_boolean))?;
                content(
                    policy,
                    files,
                    part.get("content").ok_or(BAD)?,
                    Location::Tool,
                )?
            }
            _ => return Err(BAD),
        }
    }
    if blocks.len() > 1 && !joined.is_empty() {
        super::inspect_text(policy, &joined, loc, 0)?
    }
    Ok(())
}
pub(super) fn messages(policy: &Policy, obj: &Object) -> Result<bool, Finding> {
    keys(
        obj,
        &[
            "model",
            "messages",
            "max_tokens",
            "system",
            "tools",
            "tool_choice",
            "stream",
            "temperature",
            "top_p",
            "top_k",
            "stop_sequences",
            "metadata",
        ],
    )?;
    super::control("max_tokens", obj.get("max_tokens").ok_or(BAD)?)?;
    let mut files = Batch::default();
    if let Some(system) = obj.get("system") {
        content(policy, &mut files, system, Location::Instructions)?
    }
    if let Some(tools) = obj.get("tools") {
        let list = tools.as_array().ok_or(BAD)?;
        require(list.len() <= 128)?;
        for t in list {
            let t = t.as_object().ok_or(BAD)?;
            keys(t, &["name", "description", "input_schema"])?;
            string(t, "name")?;
            require(t.get("description").is_none_or(Value::is_string))?;
            schema(t.get("input_schema").ok_or(BAD)?, 0)?;
        }
        super::scan_value(policy, tools, Location::Tool, 0, super::Shape::Definition)?
    }
    if let Some(choice) = obj.get("tool_choice") {
        let c = choice.as_object().ok_or(BAD)?;
        keys(c, &["type", "name", "disable_parallel_tool_use"])?;
        require(
            c.get("disable_parallel_tool_use")
                .is_none_or(Value::is_boolean),
        )?;
        match string(c, "type")? {
            "tool" => policy.inspect(string(c, "name")?, Location::Tool)?,
            "auto" | "any" | "none" => require(!c.contains_key("name"))?,
            _ => return Err(BAD),
        }
    }
    for k in ["temperature", "top_p", "top_k"] {
        if let Some(v) = obj.get(k) {
            super::control(k, v)?
        }
    }
    if let Some(stop) = obj.get("stop_sequences") {
        require(
            stop.as_array()
                .is_some_and(|a| a.iter().all(Value::is_string)),
        )?;
        scan(policy, stop, Location::Metadata, 0)?
    }
    if let Some(meta) = obj.get("metadata") {
        let md = meta.as_object().ok_or(BAD)?;
        keys(md, &["user_id"])?;
        policy.inspect(string(md, "user_id")?, Location::Metadata)?
    }
    let list = obj.get("messages").and_then(Value::as_array).ok_or(BAD)?;
    require(!list.is_empty())?;
    for row in list {
        let msg = row.as_object().ok_or(BAD)?;
        keys(msg, &["role", "content"])?;
        let loc = match string(msg, "role")? {
            "user" => Location::Input,
            "assistant" => Location::History,
            _ => return Err(BAD),
        };
        content(policy, &mut files, msg.get("content").ok_or(BAD)?, loc)?;
    }
    obj.get("stream")
        .map_or(Ok(false), |v| v.as_bool().ok_or(BAD))
}
