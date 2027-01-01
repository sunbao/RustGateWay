mod support;
use rustgateway::{Gateway, Location, Policy, Verdict};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Probe, post};

#[test]
fn only_valid_current_turn_times_and_canonical_ids_are_typed() {
    let mut req = response();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // Synthetic UUIDv7 shape. Joining the first three fields would invent a phone number.
    let id = "aaaaa138-0000-7001-8000-000000000000";
    req["client_metadata"]["x-codex-turn-metadata"] =
        json!(json!({"turn_started_at_unix_ms":now,"context_window_id":id}).to_string());
    req["prompt_cache_key"] = json!(id);
    send(&req, Verdict::Sent);
    req["client_metadata"]["x-codex-turn-metadata"] = json!(
        json!({"turn_started_at_unix_ms":now,"memo":"13800000001","context_window_id":id})
            .to_string()
    );
    assert_eq!(send(&req, Verdict::Privacy), Location::Metadata);
    req["client_metadata"]["x-codex-turn-metadata"] =
        json!(json!({"turn_started_at_unix_ms":13800000001u64}).to_string());
    assert_eq!(send(&req, Verdict::Privacy), Location::Metadata);
    req["client_metadata"]["x-codex-turn-metadata"] =
        json!(json!({"session_id":"138-0000-0001"}).to_string());
    assert_eq!(send(&req, Verdict::Privacy), Location::Metadata);
    req["client_metadata"]["x-codex-turn-metadata"] = json!("{\"time\":");
    send(&req, Verdict::Incomplete);
}
fn function() -> Value {
    json!({"type":"function","name":"sample","description":"Return a sample label.","strict":false,
        "parameters":{"type":"object","properties":{"label":{"type":"string","description":"A label"},"values":{"type":"array","items":{"type":"number"}}},"required":["label"],"additionalProperties":false}})
}
fn response() -> Value {
    json!({"model":"local-test","store":false,"stream":true,"parallel_tool_calls":true,"tool_choice":"auto",
        "tools":[function(),{"type":"namespace","name":"fixture","description":"Simulation","tools":[function()]}],
        "input":[{"type":"message","role":"developer","id":"msg_local","content":[{"type":"input_text","text":"Please check the result, explain the method, and show no records.\nIf needed, use short examples."}]},
            {"type":"message","role":"user","id":"msg_local_user","content":[{"type":"input_text","text":"List the public colors."}]}],
        "reasoning":{"summary":"auto"},"include":["reasoning.encrypted_content"],
        "prompt_cache_key":"simulated-id","client_metadata":{"session_id":"local","x-codex-turn-metadata":"{\"env\":{\"state\":\"clean\"}}"}})
}
fn send(obj: &Value, expect: Verdict) -> Location {
    let rx = Probe::start();
    let gateway = Arc::new(Gateway::with_policy(
        rx.port,
        Policy::demonstration(None).unwrap(),
    ));
    let body = obj.to_string();
    let path = if obj.get("messages").is_some() {
        "/v1/chat/completions"
    } else {
        "/v1/responses"
    };
    let (reply, event) = post(gateway, path, &body);
    assert_eq!(event.verdict, expect, "at {:?}", event.location);
    if expect == Verdict::Sent {
        assert_eq!(rx.counts().0, 1);
        assert!(rx.raw().ends_with(body.as_bytes()));
    } else {
        assert_eq!(rx.counts(), (0, 0));
        assert!(!reply.contains("0000000") && !reply.contains("sk-proj"));
    }
    event.location
}
#[test]
fn full_agent_request_and_description_inside_nested_tools() {
    let mut req = response();
    send(&req, Verdict::Sent);
    req["tools"][1]["tools"][0]["parameters"]["properties"]["label"]["description"] =
        json!("13800000001");
    assert_eq!(send(&req, Verdict::Privacy), Location::Tool);
}
#[test]
fn client_json_identifiers_and_utf8_instructions_are_not_exempt() {
    let mut req = response();
    req["client_metadata"]["x-codex-turn-metadata"] =
        json!("{\"nested\":{\"password\":\"synthetic\"}}");
    assert_eq!(send(&req, Verdict::Credential), Location::Metadata);
    let mut req = response();
    req["input"][0]["id"] = json!("a@example.invalid");
    assert_eq!(send(&req, Verdict::Privacy), Location::Instructions);
    let mut req = response();
    req["input"][1]["content"][0]["text"] = json!("密钥为sk-proj-SYNTHETIC0000000");
    assert_eq!(send(&req, Verdict::Credential), Location::Input);
}
#[test]
fn function_arguments_and_tool_results_are_checked_on_later_turns() {
    let mut req = response();
    let input = req["input"].as_array_mut().unwrap();
    input.push(json!({"type":"function_call","call_id":"call_A","name":"sample","arguments":"{\"label\":\"public\"}"}));
    input.push(json!({"type":"function_call_output","call_id":"call_A","output":"ok"}));
    send(&req, Verdict::Sent);
    req["input"][2]["arguments"] = json!("{\"label\":\"tester@example.invalid\"}");
    assert_eq!(send(&req, Verdict::Privacy), Location::Tool);
    req["input"][2]["arguments"] = json!("{}");
    req["input"][3]["output"] = json!("姓名,部门\n示例甲,北区");
    assert_eq!(send(&req, Verdict::SameRecord), Location::Tool);
}
#[test]
fn chat_calls_are_rechecked_and_unknown_structures_stop() {
    let mut req = json!({"model":"local","messages":[
        {"role":"assistant","content":null,"tool_calls":[{"id":"test","type":"function","function":{"name":"test","arguments":"{}"}}]},
        {"role":"tool","tool_call_id":"test","content":"done"}]});
    send(&req, Verdict::Sent);
    req["messages"][0]["tool_calls"][0]["function"]["arguments"] = json!(r#"{"pwd":"synthetic"}"#);
    assert_eq!(send(&req, Verdict::Credential), Location::Tool);
    for bad in [
        json!({"type":"custom","unknown_blob":"opaque"}),
        json!({"type":"function","name":"x","parameters":{"$ref":"https://example.invalid/def"}}),
        json!({"type":"namespace","tools":[]}),
    ] {
        let mut req = response();
        req["tools"][0] = bad;
        send(&req, Verdict::Incomplete);
    }
}
