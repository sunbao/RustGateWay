//! Model request shape from the installed WorkBuddy runtime, synthetic values only.
#![cfg(feature = "workbuddy-agent")]
use rustgateway::{Location, Policy, Verdict, workbuddy};
use serde_json::{Value, json};

#[test]
fn evidence_is_bound_to_decoded_final_user_block_even_for_an_early_refusal() {
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
    };
    let run = |p: &Value| {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let sink = TcpListener::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let mut client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (sock, _) = server.accept().unwrap();
        let b = p
            .to_string()
            .replace("RGW-TEST-VISIBLE", r#"RGW-TEST-\u0056ISIBLE"#);
        let key = "rgw-synthetic-test-only-material";
        let path = "/scope/v1/chat/completions";
        write!(client,"POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-API-Key: {key}\r\n\r\n{b}",server.local_addr().unwrap(),b.len()).unwrap();
        let g = workbuddy::LocalReview {
            path,
            marker: "RGW-TEST-VISIBLE",
            synthetic_key: key,
            receiver: sink.local_addr().unwrap().port(),
            policy: &Policy::empty(),
        };
        let result = g.handle(sock, workbuddy::Witness::default(), || true);
        assert!(matches!(sink.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
        assert_ne!(result.event.verdict, Verdict::Sent);
        result
    };
    let mut p = packet();
    p["messages"][0]["content"] = json!("13800000001");
    let early = run(&p);
    assert!(early.marker_received && early.stats.marker_in_user);
    assert_eq!(early.event.verdict, Verdict::Privacy);
    p["messages"][1]["content"][1]["text"] = json!("no trial identifier");
    p["messages"][0]["content"] = json!("RGW-TEST-VISIBLE");
    assert!(!run(&p).marker_received);
}

#[test]
fn read_builtin_schema_is_declarative_never_resolved_and_content_is_scanned() {
    let mut v = packet();
    v["tools"] = json!([{"type":"function","function":{"name":"Read","description":"Read an approved fixture",
        "strict":false,"parameters":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{
            "file_path":{"type":"string","description":"A file name"},"offset":{"type":"number"}},"required":["file_path"],"additionalProperties":false}}}]);
    assert!(inspect(&v).is_ok());
    v["tools"][0]["function"]["parameters"]["properties"]["file_path"]["description"] =
        json!("13800000001");
    assert_eq!(inspect(&v).unwrap_err(), (Verdict::Privacy, Location::Tool));
    v["tools"][0]["function"]["parameters"]["properties"]["file_path"]["description"] =
        json!("A file");
    v["tools"][0]["function"]["parameters"]["$schema"] =
        json!("https://unapproved.test/definition");
    assert_eq!(inspect(&v).unwrap_err().0, Verdict::Incomplete);
}

fn packet() -> Value {
    json!({"model":"auto","max_tokens":1200,"temperature":0.5,"stream":true,
        "stream_options":{"include_usage":true},"cache_retention":"none",
        "extra_vars":{"initiator":"user","interactionType":"normal","harnessMetadata":
        json!({"schemaVersion":1,"harnessVersion":"2.185.0","stepIndex":1,"agent":{"depth":0},"contextWindowId":"workspace-local"}).to_string()},
        "messages":[{"role":"system","content":"Please only read the test material."},
        {"role":"user","conversationRequestId":"aa11adf323ffaa33cf224bbb3ff111aa","agent":"cli","content":[
            {"type":"text","text":"automatic context"},{"type":"text","text":"RGW-TEST-VISIBLE"}]}]})
}
fn inspect(v: &Value) -> Result<workbuddy::Summary, (Verdict, Location)> {
    workbuddy::review(
        &Policy::empty(),
        v.to_string().as_bytes(),
        "RGW-TEST-VISIBLE",
        "synthetic-local-test-credential",
    )
}
#[test]
fn require_the_issued_acp_turn_and_actual_file_witness_in_the_final_tool_result() {
    let mut p = packet();
    let turn = "aa11adf323ffaa33cf224bbb3ff111aa";
    let expected = workbuddy::Witness {
        turn: Some(turn),
        result: Some("RGW-WITNESS"),
    };
    let bound = |v: &Value| {
        workbuddy::review_bound(
            &Policy::empty(),
            v.to_string().as_bytes(),
            "RGW-TEST-VISIBLE",
            "synthetic-local-test-credential",
            expected,
        )
    };
    assert!(bound(&p).is_err());
    p["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role":"tool","tool_call_id":"call-1","content":"RGW-WITNESS"}));
    let s = bound(&p).unwrap();
    assert!(s.turn_matched && s.fixture_matched);
    p["messages"][1]["conversationRequestId"] = json!("aa11adf323ffaa33cf224bbb3ff111bb");
    assert!(bound(&p).is_err());
    p["messages"][1]["conversationRequestId"] = json!(turn);
    p["messages"][1]["content"][0]["text"] = json!("RGW-WITNESS");
    p["messages"][2]["content"] = json!("file could not be read");
    assert!(bound(&p).is_err());
}
#[test]
fn genuine_chat_envelope_uses_last_block_for_the_visible_question() {
    let v = packet();
    let s = inspect(&v).unwrap();
    assert!(s.marker_in_user);
    assert_eq!(s.user_blocks, 2);
    assert_eq!(s.context_bytes, "automatic context".len());
    assert_eq!(s.messages, 2);
    assert_eq!(s.tool_results, 0);
}
#[test]
fn risk_in_automatic_context_system_tool_and_extra_data_cannot_escape() {
    for (pointer, location) in [
        ("/messages/0/content", Location::Instructions),
        ("/messages/1/content/0/text", Location::Input),
        ("/messages/1/content/1/text", Location::Input),
        ("/extra_vars/initiator", Location::Metadata),
        ("/messages/1/agent", Location::Metadata),
    ] {
        let mut v = packet();
        *v.pointer_mut(pointer).unwrap() = json!("RGW-TEST-VISIBLE 13800000001");
        assert_eq!(inspect(&v).unwrap_err(), (Verdict::Privacy, location));
    }
    let mut v = packet();
    v["messages"].as_array_mut().unwrap().push(json!({"role":"tool","tool_call_id":"call-1","content":"sk-proj-SYNTHETIC00000000000000000"}));
    assert_eq!(
        inspect(&v).unwrap_err(),
        (Verdict::Credential, Location::Tool)
    );
    let mut v = packet();
    v["extra_vars"]["harnessMetadata"] =
        json!(r#"{"agent":{"depth":0},"harnessVersion":"13800000001"}"#);
    assert_eq!(
        inspect(&v).unwrap_err(),
        (Verdict::Privacy, Location::Metadata)
    );
    let mut v = packet();
    v["messages"][1]["content"][1]["text"] =
        json!("RGW-TEST-VISIBLE synthetic-local-test-credential");
    assert_eq!(inspect(&v).unwrap_err().0, Verdict::Credential);
}
#[test]
fn unknown_extensions_repeated_fields_and_a_marker_only_in_history_are_denied() {
    for name in [
        "/extra_vars",
        "/messages/0",
        "/stream_options",
        "/messages/1/content/1",
        "",
    ] {
        let mut v = packet();
        v.pointer_mut(name).unwrap()["unapproved"] = json!(false);
        assert_eq!(inspect(&v).unwrap_err().0, Verdict::Incomplete);
    }
    let v = packet()
        .to_string()
        .replacen("{", "{\"model\":\"duplicate\",", 1);
    assert!(
        workbuddy::review(
            &Policy::empty(),
            v.as_bytes(),
            "RGW-TEST-VISIBLE",
            "synthetic-local-test-credential"
        )
        .is_err()
    );
    let mut v = packet();
    v["messages"][0]["content"] = json!("RGW-TEST-VISIBLE");
    v["messages"][1]["content"][1]["text"] = json!("different");
    assert!(inspect(&v).is_err());
    v = packet();
    v["messages"][1]["content"][0]["text"] = json!("13800");
    v["messages"][1]["content"][1]["text"] = json!("000001 RGW-TEST-VISIBLE");
    assert_eq!(inspect(&v).unwrap_err().0, Verdict::Privacy);
}

#[test]
fn real_read_continuation_scans_the_nested_step_and_result() {
    let mut p = packet();
    p["extra_vars"]["harnessMetadata"]=json!(json!({"schemaVersion":1,"stepIndex":2,"harnessVersion":"2.185.0","agent":{"depth":0},"contextWindowId":"workspace-local","previous":{"conversationMessageId":"0123456789abcdef0123456789abcdef"}}).to_string());
    for mut msg in [
        json!({"role":"assistant","tool_calls":[{"id":"call_rgwo1","type":"function","function":{"name":"Read","arguments":json!({"file_path":"sample.txt"}).to_string()}}]}),
        json!({"role":"tool","tool_call_id":"call_rgwo1","agent":"cli","content":"RGW-PUBLIC-FIXTURE"}),
    ] {
        for key in ["conversationRequestId", "messageId", "traceId"] {
            msg[key] = json!("0123456789abcdef0123456789abcdef");
        }
        msg["model"] = json!("local-test");
        msg["requestModelId"] = json!("auto");
        msg["requestModelName"] = json!("auto");
        msg["stepSeq"] = json!(1);
        p["messages"].as_array_mut().unwrap().push(msg);
    }
    assert_eq!(inspect(&p).unwrap().tool_results, 1);
    // The current distribution also identifies entries in a tool exchange.
    let mut current=p.clone();
    current["messages"][2]["entryId"]=json!("a1b2c3d4-e5f6-4a7b-9c8d-1a2b3c4d5e6f");
    current["messages"][3]["entryId"]=json!("a1b2c3d4-e5f6-4a7b-9c8d-1a2b3c4d5e7f");
    assert_eq!(inspect(&current).unwrap().tool_results,1);
    for applied in [true,false] {
        let mut status=current.clone();
        status["messages"][3]["contextStatusApplied"]=json!(applied);
        assert_eq!(inspect(&status).unwrap().tool_results,1);
        status["messages"][3]["content"]=json!("13800000001");
        assert_eq!(inspect(&status).unwrap_err(),(Verdict::Privacy,Location::Tool));
    }
    for (i,status) in [(3,json!("true")),(2,json!(true)),(3,json!({"value":true})),(3,json!(null))]{
        let mut bad=current.clone();
        bad["messages"][i]["contextStatusApplied"]=status;
        assert_eq!(inspect(&bad).unwrap_err().0,Verdict::Incomplete);
    }
    for bad in ["","a1b2c3d4-e5f6-4a7b-9c8d-1a2b3c4d5e6_","a1b2c3d4e5f64a7b9c8d1a2b3c4d5e6f","a-1b2c3d4e5f6-4a7b-9c8d-1a2b3c4d5e6f","a1b2c3d4-e5f6-4a7b-9c8d-1a2b3c4d5e6f?"]{
        current["messages"][2]["entryId"]=json!(bad);
        assert_eq!(inspect(&current).unwrap_err().0,Verdict::Incomplete);
    }
    current["messages"][2]["entryId"]=json!("13800000001");
    assert_eq!(inspect(&current).unwrap_err(),(Verdict::Privacy,Location::Metadata));
    current["messages"][1]["entryId"]=json!("a1b2c3d4-e5f6-4a7b-9c8d-1a2b3c4d5e6a");
    assert_eq!(inspect(&current).unwrap_err().0,Verdict::Incomplete);
    let mut dirty = p.clone();
    dirty["messages"][3]["content"] = json!("sk-proj-SYNTHETIC00000000000000000");
    assert_eq!(
        inspect(&dirty).unwrap_err(),
        (Verdict::Credential, Location::Tool)
    );
    for k in [
        "messageId",
        "traceId",
        "requestModelName",
        "requestModelId",
        "model",
    ] {
        let mut bad = p.clone();
        bad["messages"][2][k] = json!("13800000001");
        assert_eq!(
            inspect(&bad).unwrap_err(),
            (Verdict::Privacy, Location::Metadata)
        );
    }
    let mut tampered = p.clone();
    tampered["messages"][2]["stepSeq"] = json!(-1);
    assert!(inspect(&tampered).is_err());
    let mut unknown = p.clone();
    unknown["extra_vars"]["harnessMetadata"] = json!(r#"{"previous":{"unapproved":"hidden"}}"#);
    assert!(inspect(&unknown).is_err());
    p["extra_vars"]["harnessMetadata"] =
        json!(r#"{"previous":{"conversationMessageId":"138\u00300000001"}}"#);
    assert_eq!(
        inspect(&p).unwrap_err(),
        (Verdict::Privacy, Location::Metadata)
    );
}
