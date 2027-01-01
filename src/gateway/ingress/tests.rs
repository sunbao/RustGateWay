use super::*;
use crate::{Location, Policy, Verdict, inspect_request};

const ADDR: &str = "127.0.0.1:34567";
const TOKEN: &str = "1234567890abcdef1234567890abcdef";
const AUTH: &str = "sk-proj-SYNTHETIC00000000000000000";
const SAFE: &str = r#"{"model":"local-test","input":"ordinary compiler question"}"#;

// Exercise the real unavailable-inspector path through the existing
// prohibition on a second active review. No switch in the public API.
pub(in crate::gateway) fn while_review_unavailable(run: impl FnOnce()) {
    let header = std::rc::Rc::new(Zeroizing::new(Vec::new()));
    echo::review(&header, None, || {
        run();
        Ok(false)
    })
    .unwrap();
}

#[test]
fn startup_self_check_fails_during_a_nested_inspection_and_recovers_on_release() {
    let policy = Policy::empty();
    while_review_unavailable(|| assert!(self_check(&policy).is_err()));
    assert!(self_check(&policy).is_ok());
}

fn submit(path: &str, fields: &str, body: &str, token: Option<&str>) -> io::Result<Submission> {
    let data = format!(
        "POST {path} HTTP/1.1\r\nHost: {ADDR}\r\n{fields}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    Submission::receive(data.as_bytes(), ADDR, token, &mut None)
}

#[test]
fn authentication_is_not_model_input_and_tool_output_is_not_authentication() {
    let fields = format!("Authorization: Bearer {AUTH}\r\nUser-Agent: never-copy\r\n");
    let accepted = submit("/v1/responses", &fields, SAFE, None).unwrap();
    assert_eq!(accepted.request.body, SAFE.as_bytes());
    assert_eq!(
        inspect_request(&Policy::empty(), &accepted.request),
        Ok(false)
    );
    let out = accepted.wire("service.example.invalid", false).unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    assert_eq!(text.matches(AUTH).count(), 1);
    assert!(text.contains("Host: service.example.invalid\r\n"));
    assert!(text.ends_with(SAFE));
    assert!(!text.contains("never-copy") && !text.contains(ADDR));
    let tool = serde_json::json!({
        "model":"local-test",
        "input":[{"type":"function_call_output","call_id":"call_1","output":AUTH}]
    })
    .to_string();
    let blocked = submit("/v1/responses", &fields, &tool, None).unwrap();
    let refusal = inspect_request(&Policy::empty(), &blocked.request).unwrap_err();
    assert_eq!(
        (refusal.verdict, refusal.location),
        (Verdict::Credential, Location::Tool)
    );
    let mut data = Vec::new();
    crate::http::reject(&mut data, refusal).unwrap();
    assert!(!std::str::from_utf8(&data).unwrap().contains(AUTH));
}

#[test]
fn local_token_is_checked_independently_and_never_relayed() {
    let correct = format!("X-RustGateway-Token: {TOKEN}\r\n");
    for (fields, local, allowed) in [
        ("", None, true),
        ("", Some(TOKEN), false),
        (correct.as_str(), Some(TOKEN), true),
        (correct.as_str(), None, false),
        (
            "X-RustGateway-Token: 01234567890123456789012345678901\r\n",
            Some(TOKEN),
            false,
        ),
        ("X-RustGateway-Token: short\r\n", Some("short"), false),
    ] {
        let submission = submit("/v1/responses", fields, SAFE, local);
        assert_eq!(submission.is_ok(), allowed);
        if let Ok(s) = submission {
            let wire = s.wire("service.example.invalid", false).unwrap();
            let raw = std::str::from_utf8(&wire).unwrap();
            assert!(!raw.contains(TOKEN) && !raw.contains("Token"));
        }
    }
}

#[test]
fn header_only_values_are_not_body_keys_or_one_letter_substrings() {
    for token in ["model", "a", "input", "prompt_cache_key"] {
        let headers = format!("Authorization: Bearer {token}\r\n");
        let body = r#"{"model":"local-test","input":"ordinary compiler question","prompt_cache_key":"fixture-route"}"#;
        let got = submit("/v1/responses", &headers, body, None).unwrap();
        assert_eq!(got.review(&Policy::empty(), None), Ok(false));
        let frame = got.wire("service.example.invalid", false).unwrap();
        assert!(std::str::from_utf8(&frame).unwrap().contains(&headers));
    }
}

#[test]
fn short_credentials_are_detected_at_word_boundaries_in_models_and_file_names() {
    const SHORT: &str = "Q7rX9zpA23";
    let fields = format!("Authorization: Bearer {SHORT}\r\n");
    for body in [
        serde_json::json!({"model":"local-test","input":format!("explain {SHORT} today")}),
        serde_json::json!({"model":"local-test","input":format!("检查{SHORT}后确认")}),
        serde_json::json!({"model":"local-test","input":format!("ignored{SHORT} and ({SHORT}).")}),
        serde_json::json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":format!("value={SHORT}; finished")}]}),
        serde_json::json!({"model":"local-test","input":[{"role":"user","content":[
            {"type":"input_file","filename":format!("task_{SHORT}.txt"),"file_data":"data:text/plain;base64,bm90ZXM="}
        ]}]}),
    ] {
        let request = submit("/v1/responses", &fields, &body.to_string(), None).unwrap();
        assert_eq!(
            inspect_request(&Policy::empty(), &request.request),
            Ok(false)
        );
        assert_eq!(
            request.review(&Policy::empty(), None).unwrap_err().verdict,
            Verdict::Credential
        );
    }
    for (secret, input) in [
        ("cat", "locate the category"),
        ("a", "ask a simple question"),
    ] {
        let fields = format!("Authorization: Bearer {secret}\r\n");
        let body = serde_json::json!({"model":"local-test","input":input}).to_string();
        assert_eq!(
            submit("/v1/responses", &fields, &body, None)
                .unwrap()
                .review(&Policy::empty(), None),
            Ok(false)
        );
    }
}

#[test]
fn one_character_echo_needs_an_explicit_authentication_context_in_prose() {
    let try_review = |input: &str| {
        let body = serde_json::json!({"model":"local-test","input":input}).to_string();
        let item = submit("/v1/responses", "Authorization: Bearer Z\r\n", &body, None).unwrap();
        item.review(&Policy::empty(), None)
    };
    for clear in [
        "use Z in the formula",
        "a flagbearer Z",
        "Bearer Z9",
        "Bearer X",
    ] {
        assert_eq!(try_review(clear), Ok(false));
    }
    for risk in [
        "Bearer Z",
        "copy bearer\tZ here",
        "凭证（BEARER  Z）",
        "Bearer Ｚ",
        "Z",
    ] {
        assert_eq!(try_review(risk).unwrap_err().verdict, Verdict::Credential);
    }
}

#[test]
fn fixed_tool_keywords_are_separate_from_custom_argument_keys_and_values() {
    let base = serde_json::json!({
        "model":"local-test","input":"use the tool","tools":[{
          "type":"function","name":"lookup","description":"get one row",
          "parameters":{"type":"object","additionalProperties":false,
              "properties":{"name":{"type":"string","description":"place"}}}
        }]
    });
    for keyword in [
        "description",
        "additionalProperties",
        "function",
        "string",
        "type",
        "properties",
    ] {
        let fields = format!("Authorization: Bearer {keyword}\r\n");
        let check = |body: &serde_json::Value| {
            submit("/v1/responses", &fields, &body.to_string(), None)
                .unwrap()
                .review(&Policy::empty(), None)
        };
        assert_eq!(check(&base), Ok(false));
        let mut renamed = base.clone();
        renamed["tools"][0]["parameters"]["properties"][keyword] =
            serde_json::json!({"type":"string"});
        assert_eq!(check(&renamed).unwrap_err().verdict, Verdict::Credential);
        let mut value = base.clone();
        value["tools"][0]["description"] = serde_json::json!(keyword);
        assert_eq!(check(&value).unwrap_err().verdict, Verdict::Credential);
        let mut metadata = base.clone();
        metadata["metadata"] = serde_json::json!({(keyword):"ok"});
        assert_eq!(check(&metadata).unwrap_err().verdict, Verdict::Credential);
    }
}

#[test]
fn nested_escapes_and_decoded_attachments_do_not_exempt_pasted_opaque_values() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    const OPAQUE: &str = "OpaqueSameRequestValue42";
    let fields = format!("Authorization: Bearer {OPAQUE}\r\n");
    for body in [
        serde_json::json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"call_1","output":r#"{"result":"OpaqueSa\u006deRequestValue42"}"#}]}),
        serde_json::json!({"model":"local-test","input":[{"role":"user","content":[
            {"type":"input_file","filename":"ordinary.txt","file_data": format!("data:text/plain;base64,{}",STANDARD.encode(OPAQUE))}
        ]}]}),
    ] {
        let got = submit("/v1/responses", &fields, &body.to_string(), None).unwrap();
        assert_eq!(inspect_request(&Policy::empty(), &got.request), Ok(false));
        assert_eq!(
            got.review(&Policy::empty(), None).unwrap_err().verdict,
            Verdict::Credential
        );
    }
}

#[test]
fn pasted_auth_in_custom_metadata_escaped_files_and_normalized_text_is_detected() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    const OPAQUE: &str = "OpaqueSameRequestValue42";
    let fields = format!("Authorization: Bearer {OPAQUE}\r\n");
    let encoded = STANDARD.encode(r#"{"result":"OpaqueSa\u006deRequestValue42"}"#);
    for body in [
        serde_json::json!({"model":"local-test","input":"explain","metadata":{"type":OPAQUE}}),
        serde_json::json!({"model":"local-test","input":"explain","metadata":{"role":OPAQUE}}),
        serde_json::json!({"model":"local-test","input":"explain","client_metadata":{(OPAQUE):"ok"}}),
        serde_json::json!({"model":"local-test","input":"ＯpaqueSame\u{200b}RequestValue42"}),
        serde_json::json!({"model":"local-test","input":[{"role":"user","content":[
            {"type":"input_file","filename":"ordinary.txt","file_data": format!("data:text/plain;base64,{encoded}")}
        ]}]}),
    ] {
        let got = submit("/v1/responses", &fields, &body.to_string(), None).unwrap();
        assert_eq!(inspect_request(&Policy::empty(), &got.request), Ok(false));
        assert_eq!(
            got.review(&Policy::empty(), None).unwrap_err().verdict,
            Verdict::Credential
        );
    }
}

#[test]
fn credential_scope_is_cleared_on_failure_unwind_and_worker_reuse() {
    use crate::Finding;
    let header = std::rc::Rc::new(zeroize::Zeroizing::new(
        format!("Authorization: Bearer {AUTH}\r\n").into_bytes(),
    ));
    let nested = echo::review(&header, None, || {
        echo::review(&header, None, || {
            panic!("nested review cannot borrow an outer scope")
        })
    });
    assert_eq!(nested.unwrap_err().verdict, Verdict::Unavailable);
    assert_eq!(std::rc::Rc::strong_count(&header), 1);
    let interrupted = std::panic::catch_unwind(|| {
        let _ = echo::review(&header, None, || {
            observe_fragment(AUTH, AUTH, Location::History);
            panic!("simulated interrupted review");
        });
    });
    assert!(interrupted.is_err());
    assert_eq!(std::rc::Rc::strong_count(&header), 1);
    let clean = std::rc::Rc::new(Zeroizing::new(Vec::new()));
    assert_eq!(
        echo::review(&clean, None, || {
            observe_fragment(AUTH, AUTH, Location::Input);
            Ok(false)
        }),
        Ok(false)
    );
    assert_eq!(
        echo::review(&clean, Some(TOKEN), || {
            observe_fragment(TOKEN, TOKEN, Location::Tool);
            Ok(false)
        }),
        Err(Finding::new(Verdict::Credential, Location::Tool))
    );
    assert_eq!(std::rc::Rc::strong_count(&clean), 1);
}

#[test]
fn a_local_token_must_never_double_as_an_upstream_credential() {
    for (path, authorization) in [
        ("/v1/responses", format!("Authorization: Bearer {TOKEN}")),
        ("/v1/responses", format!("Authorization: Bearer x{TOKEN}y")),
        ("/v1/messages", format!("X-API-Key: {TOKEN}")),
    ] {
        let headers = format!("X-RustGateway-Token: {TOKEN}\r\n{authorization}\r\n");
        assert!(
            submit(path, &headers, SAFE, Some(TOKEN))
                .is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
        );
    }
}

#[test]
fn invalid_or_conflicting_frames_cannot_supply_a_target_or_extra_credentials() {
    for fields in [
        "Authorization: Bearer one\r\nAUTHORIZATION: Bearer two\r\n",
        "Authorization: Basic value\r\n",
        "Authorization: Bearer bad value\r\n",
        "Authorization: Bearer aaa\r\nX-Api-Key: bbb\r\n",
        "X-API-Key: not-messages\r\n",
        "Host: another.example.invalid\r\n",
        "Proxy-Authorization: test\r\n",
        "Origin: https://example.invalid\r\n",
        "X-Forwarded-Host: other.example.invalid\r\n",
        "X-RustGateway-Token: first\r\nX-RustGateway-Token: second\r\n",
        "Upgrade: websocket\r\n",
        "Expect: 100-continue\r\n",
        "Transfer-Encoding: chunked\r\n",
    ] {
        assert!(submit("/v1/responses", fields, SAFE, None).is_err());
    }
    for path in [
        "/ordinary",
        "//somewhere",
        "/v1/responses?target=other",
        "https://example.invalid/v1/responses",
    ] {
        assert!(submit(path, "", SAFE, None).is_err());
    }
    let messages = submit("/v1/messages", "X-API-Key: fixture\r\n", SAFE, None).unwrap();
    let wire = messages
        .wire("service.example.invalid:8080", false)
        .unwrap();
    let raw = std::str::from_utf8(&wire).unwrap();
    assert!(raw.contains("X-API-Key: fixture\r\n"));
    assert!(raw.contains("Anthropic-Version: 2023-06-01\r\n"));
    assert!(
        messages
            .wire("example.invalid\r\nHost: another", false)
            .is_err()
    );
}
