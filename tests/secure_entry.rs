//! Black box: the shipped entry must actually drive a separate TLS receiver.
#![cfg(feature = "tls-lab")]
use serde_json::Value;
use std::process::Command;

#[cfg(windows)]
#[test]
#[ignore = "requires the user's Windows desktop, synthetic data only"]
fn closing_the_desktop_notice_cannot_release_a_request_or_its_retry() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .args(["verify-https", "--desktop"])
        .output()
        .unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let rows: Vec<Value> = printed
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let index = |name: &str| rows.iter().position(|row| row["case"] == name).unwrap();
    let closed = rows
        .iter()
        .position(|row| row["probe"] == "notice_closed")
        .expect("missing Win32 visibility, detail and close check");
    assert!(index("last_chunk") < closed && closed < index("retry"));
    for i in [index("last_chunk"), closed, index("retry")] {
        assert_eq!(rows[i]["application_bytes"], 0);
        assert_eq!(rows[i]["requests"], 0);
        assert_eq!(rows[i]["passed"], true);
    }
    assert_eq!(rows[index("edited")]["reply_verified"], true);
}

#[test]
fn tls_receiver_sees_only_approved_requests_and_no_sensitive_console_data() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .arg("verify-https")
        .output()
        .unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "HTTPS verifier did not run: {:?}",
        output.status.code()
    );
    assert!(output.stderr.is_empty());
    for marker in [
        "13800000001",
        "SYNTHETIC",
        "Authorization",
        "Bearer ",
        "PRIVATE KEY",
        "tool_output",
    ] {
        assert!(!printed.contains(marker));
    }
    let rows: Vec<Value> = printed
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let summary = rows.last().unwrap();
    assert_eq!(summary["protected"], false);
    assert_eq!(summary["system_changes"], 0);
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["cases"], 22);
    assert_eq!(summary["requests"], 4);
    assert_ne!(summary["receiver_pid"], summary["gateway_pid"]);
    for (name, decision) in [
        ("normal", "allowed"),
        ("last_chunk", "privacy"),
        ("retry", "privacy"),
        ("history", "privacy"),
        ("tool_result", "credential"),
        ("edited", "allowed"),
        ("unknown", "incomplete"),
        ("truncated", "incomplete"),
        ("inspection_down", "review_unavailable"),
        ("wrong_host", "incomplete"),
        ("wrong_sni", "tls_rejected"),
        ("untrusted_peer", "delivery_interrupted"),
        ("approval_revoked", "review_unavailable"),
        ("auth_in_input", "credential"),
        ("auth_escaped", "credential"),
        ("wss_before_allow", "privacy"),
        ("wss_retry", "privacy"),
        ("wss_unknown", "incomplete"),
        ("wss_auth_in_tool", "credential"),
        ("wss_first", "allowed"),
        ("wss_tool", "credential"),
        ("wss_edited", "allowed"),
    ] {
        let mut hits = rows.iter().filter(|row| row["case"] == name);
        let row = hits.next().unwrap_or_else(|| panic!("missing {name}"));
        assert!(hits.next().is_none());
        assert_eq!(row["decision"], decision, "{name}");
        let sent = decision == "allowed";
        assert_eq!(row["requests"], u32::from(sent), "{name}");
        let bytes = row["application_bytes"].as_u64().unwrap();
        assert_eq!(bytes > 0, sent, "{name}");
        if !sent && !matches!(name, "untrusted_peer" | "approval_revoked") {
            assert_eq!(row["connections"], 0, "{name}");
        }
        if sent {
            assert_eq!(row["connections"], if name == "wss_edited" { 0 } else { 1 });
            assert_eq!(row["reply_verified"], true);
        }
    }
}
