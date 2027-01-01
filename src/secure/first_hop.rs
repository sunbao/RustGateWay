//! One interactive acceptance question, not a general permission to forward.
//! A judgment never includes content, credentials, client IDs or model names.
use super::*;
use crate::protocol;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shared by all connections to a single approved test service.
pub struct FirstHop {
    question: String,
    used: AtomicBool,
}

pub struct Probe<'a> {
    pub trial: &'a FirstHop,
    pub record: &'a dyn Fn(Value) -> io::Result<()>,
}

pub(super) struct Observers<'a> {
    pub(super) probe: Option<Probe<'a>>,
    pub(super) completed: &'a dyn Fn(Event),
}

impl Observers<'_> {
    pub(super) fn review(&self, policy: &Policy, req: &http::Request) -> Result<bool, Finding> {
        match &self.probe {
            Some(p) => p.trial.review(policy, req, p.record),
            None => inspect_request(policy, req),
        }
    }
}

#[derive(Default)]
struct Context {
    question_matched: bool,
    instructions: bool,
    history: bool,
    tool_result: bool,
}

// Only the last message may bind the question. Do not match free text in
// headers, metadata, historical turns, nested JSON or tool outputs.
fn context(req: &http::Request, question: &str) -> Option<Context> {
    let key = match req.path.as_str() {
        protocol::RESPONSES => "input",
        protocol::CHAT | "/v1/messages" => "messages",
        _ => return None,
    };
    let value = protocol::json(&req.body).ok()?;
    let input = value.get(key)?;
    let mut ctx = Context {
        instructions: value.get("instructions").is_some() || value.get("system").is_some(),
        ..Default::default()
    };
    if key == "input" && input.is_string() {
        ctx.question_matched = input == question;
        return Some(ctx);
    }
    let messages = input.as_array()?;
    let last = messages.last()?;
    for m in messages {
        match m["role"].as_str() {
            Some("system" | "developer") => ctx.instructions = true,
            Some("assistant") => ctx.history = true,
            Some("tool") => ctx.tool_result = true,
            _ => {}
        }
        ctx.tool_result |= m["type"] == "function_call_output"
            || m["content"]
                .as_array()
                .is_some_and(|parts| parts.iter().any(|v| v["type"] == "tool_result"));
    }
    if last["role"] == "user" {
        let content = &last["content"];
        ctx.question_matched = content == question
            || content.as_array().is_some_and(|parts| {
                parts.len() == 1
                    && parts[0]["type"] == if key == "input" { "input_text" } else { "text" }
                    && parts[0]["text"] == question
            });
    }
    Some(ctx)
}

impl FirstHop {
    pub fn new() -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| denied())?;
        let mut question = String::from("Reply only with RGW-");
        for b in random {
            question.push(char::from(b'a' + (b >> 4)));
            question.push(char::from(b'a' + (b & 15)));
        }
        Ok(Self {
            question,
            used: AtomicBool::new(false),
        })
    }
    pub fn question(&self) -> &str {
        &self.question
    }
    fn review(
        &self,
        policy: &Policy,
        req: &http::Request,
        record: &dyn Fn(Value) -> io::Result<()>,
    ) -> Result<bool, Finding> {
        let ctx = context(req, self.question());
        let matched = ctx.as_ref().is_some_and(|c| c.question_matched);
        // Reserve before inspection, even for a denied attempt. A concurrent
        // retry or a lost reply must not consume a second permission.
        let repeated = matched && self.used.swap(true, Ordering::AcqRel);
        let review = inspect_request(policy, req);
        let (decision, result) = match review {
            Err(finding) => (finding.verdict.label(), Err(finding)),
            Ok(_) if !matched => ("wrong_question", Err(BAD)),
            Ok(_) if repeated => ("already_used", Err(BAD)),
            Ok(stream) => ("eligible", Ok(stream)),
        };
        record(serde_json::json!({
            "decision": decision,
            "question_matched": ctx.as_ref().map(|c| c.question_matched),
            "has_instructions": ctx.as_ref().map(|c| c.instructions),
            "has_history": ctx.as_ref().map(|c| c.history),
            "has_tool_result": ctx.as_ref().map(|c| c.tool_result)
        }))
        .map_err(|_| DOWN)?;
        result
    }
}

#[cfg(test)]
mod tests;
