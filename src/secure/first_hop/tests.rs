use super::*;
use serde_json::json;
use std::cell::RefCell;

fn request(path: &str, body: Value) -> http::Request {
    http::Request {
        path: path.to_owned(),
        body: serde_json::to_vec(&body).unwrap(),
        boundary: None,
        websocket: None,
    }
}

#[test]
fn history_metadata_and_an_earlier_user_are_not_the_current_question() {
    let gate = FirstHop::new().unwrap();
    let question = gate.question();
    for input in [
        json!([{"role":"assistant","content":question},{"role":"user","content":"other"}]),
        json!([{"role":"user","content":question},{"role":"user","content":"next"}]),
        json!([{"role":"user","content":question},{"type":"function_call_output","call_id":"one","output":"done"}]),
        json!([{"role":"user","content":[{"type":"input_text","text":question},{"type":"input_text","text":"extra"}]}]),
        json!("unrelated"),
    ] {
        let r = request(
            protocol::RESPONSES,
            json!({"model":"test","input":input,"metadata":{"tag":question}}),
        );
        assert!(inspect_request(&Policy::empty(), &r).is_ok());
        assert!(gate.review(&Policy::empty(), &r, &|_| Ok(())).is_err());
    }
    let r = request(
        protocol::RESPONSES,
        json!({"model":"test","input":question}),
    );
    assert!(gate.review(&Policy::empty(), &r, &|_| Ok(())).is_ok());
    assert!(gate.review(&Policy::empty(), &r, &|_| Ok(())).is_err());
}

#[test]
fn only_one_release_across_concurrent_connections() {
    let gate = FirstHop::new().unwrap();
    let r = request(
        protocol::CHAT,
        json!({"model":"test","messages":[{"role":"user","content":[{"type":"text","text":gate.question()}]}]}),
    );
    let policy = Policy::empty();
    let allowed = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| gate.review(&policy, &r, &|_| Ok(())).is_ok()))
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(|x| *x)
            .count()
    });
    assert_eq!(allowed, 1);
}

#[test]
fn danger_in_context_prevents_release_and_cannot_be_stripped_for_a_retry() {
    let gate = FirstHop::new().unwrap();
    let question = gate.question();
    let input = json!([{"role":"assistant","content":"earlier"},
        {"type":"function_call_output","call_id":"one","output":"phone 13800000001"},
        {"role":"user","content":[{"type":"input_text","text":question}]}]);
    let r = request(
        protocol::RESPONSES,
        json!({"model":"test","instructions":"check context","input":input}),
    );
    let report = RefCell::new(Value::Null);
    let failure = gate
        .review(&Policy::empty(), &r, &|v| {
            report.replace(v);
            Ok(())
        })
        .unwrap_err();
    assert_eq!(failure.location, Location::Tool);
    assert_eq!(failure.verdict, Verdict::Privacy);
    let data = report.into_inner();
    assert_eq!(data["question_matched"], true);
    assert_eq!(data["has_instructions"], true);
    assert_eq!(data["has_history"], true);
    assert_eq!(data["has_tool_result"], true);
    assert_eq!(data["decision"], "privacy");
    let text = data.to_string();
    for forbidden in ["13800000001", "check context", question, "earlier"] {
        assert!(!text.contains(forbidden));
    }
    let clean = request(
        protocol::RESPONSES,
        json!({"model":"test","input":question}),
    );
    assert!(gate.review(&Policy::empty(), &clean, &|_| Ok(())).is_err());
}

#[test]
fn failing_to_record_the_decision_or_having_an_unknown_field_never_grants_a_retry() {
    for unknown in [true, false] {
        let gate = FirstHop::new().unwrap();
        let mut body = json!({"model":"test","messages":[{"role":"user","content":gate.question()}],"max_tokens":20});
        let good = request("/v1/messages", body.clone());
        if unknown {
            body["unknown"] = json!("unsupported");
        }
        let r = request("/v1/messages", body);
        let failure = gate
            .review(&Policy::empty(), &r, &|_| {
                if unknown { Ok(()) } else { Err(denied()) }
            })
            .unwrap_err();
        assert_eq!(
            failure.verdict,
            if unknown {
                Verdict::Incomplete
            } else {
                Verdict::Unavailable
            }
        );
        assert!(gate.review(&Policy::empty(), &good, &|_| Ok(())).is_err());
    }
}
