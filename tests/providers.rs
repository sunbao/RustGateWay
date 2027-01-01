mod support;
use rustgateway::{Gateway, Location, Policy, Verdict};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Probe, post};
fn check(path: &str, obj: Value, expect: Verdict) -> Location {
    let rx = Probe::start();
    let gateway = Arc::new(Gateway::with_policy(
        rx.port,
        Policy::demonstration(None).unwrap(),
    ));
    let data = obj.to_string();
    let (response, event) = post(gateway, path, &data);
    assert_eq!(event.verdict, expect);
    if expect == Verdict::Sent {
        assert_eq!(rx.counts().0, 1);
        assert!(rx.raw().ends_with(data.as_bytes()));
    } else {
        assert_eq!(rx.counts(), (0, 0));
        assert!(
            !response.contains("138000")
                && !response.contains("internal")
                && !response.contains("示例甲")
        );
    }
    event.location
}
const MESSAGES: &str = "/v1/messages";
const EMBED: &str = "/v1/embeddings";
#[test]
fn messages_tool_chain_is_all_or_nothing() {
    let mut m = json!({"model":"local-test","max_tokens":100,
    "system":[{"type":"text","text":"Review public labels."}],
    "tools":[{"name":"sample","description":"Return a public label.","input_schema":{"type":"object","properties":{"id":{"type":"integer"}}}}],
    "messages":[
        {"role":"user","content":"Give me one example"},
        {"role":"assistant","content":[{"type":"tool_use","name":"sample","id":"tool_a","input":{"id":1}}]},
        {"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_a","content":[{"type":"text","text":"public"}]}]}
    ]});
    check(MESSAGES, m.clone(), Verdict::Sent);
    m["messages"][2]["content"][0]["content"][0]["text"] = json!("部门,姓名\n北区,示例甲");
    assert_eq!(
        check(MESSAGES, m.clone(), Verdict::SameRecord),
        Location::Tool
    );
    m["messages"][1]["content"][0]["input"]["password"] = json!("synthetic-only");
    assert_eq!(
        check(MESSAGES, m.clone(), Verdict::Credential),
        Location::Tool
    );
    m["system"][0]["text"] = json!("internal 13800000001");
    assert_eq!(check(MESSAGES, m, Verdict::Privacy), Location::Instructions);
}
#[test]
fn messages_text_blocks_history_and_opaque_content() {
    let base = |content: Value| json!({"model":"local-test","max_tokens":20,"messages":[{"role":"user","content":content}]});
    check(MESSAGES, base(json!("normal")), Verdict::Sent);
    check(
        MESSAGES,
        base(json!([{"type":"text","text":"13800"},{"type":"text","text":"000001"}])),
        Verdict::Privacy,
    );
    for content in [
        json!([{"type":"image","source":{"type":"url","url":"https://example.invalid"}}]),
        json!([{"type":"redacted_thinking","data":"opaque"}]),
        json!([{"type":"text","text":"ok","future":"unknown"}]),
        json!([]),
    ] {
        check(MESSAGES, base(content), Verdict::Incomplete);
    }
    let mut m = base(json!("ok"));
    m["messages"][0] = json!({"role":"assistant","content":"internal@example.invalid"});
    assert_eq!(check(MESSAGES, m, Verdict::Privacy), Location::History);
}
#[test]
fn background_embeddings_include_last_item_and_do_not_accept_token_ids() {
    let input = |v: Value| json!({"model":"local-test","input":v,"encoding_format":"float"});
    check(EMBED, input(json!(["green", "blue"])), Verdict::Sent);
    check(EMBED, input(json!("ordinary")), Verdict::Sent);
    check(
        EMBED,
        input(json!(["green", "blue", "13800000001"])),
        Verdict::Privacy,
    );
    check(
        EMBED,
        input(json!(["green", "blue", "青柠试制计划"])),
        Verdict::Document,
    );
    for v in [
        json!([]),
        json!([42, 51, 5]),
        json!([["text"]]),
        json!({"id":"file-a"}),
    ] {
        check(EMBED, input(v), Verdict::Incomplete);
    }
}
