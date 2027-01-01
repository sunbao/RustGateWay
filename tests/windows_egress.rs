#![cfg(all(windows, target_arch = "x86_64"))]
use std::process::Command;
#[cfg(feature = "workbuddy-local")]
#[test]
fn browser_trial_does_not_accept_an_unrelated_local_process() {
    let out = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .arg("verify-foreign")
        .output()
        .unwrap();
    assert!(out.status.success(), "missing signed process boundary");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["foreign_source"], "rejected_before_read");
    assert_eq!(value["application_bytes"], 0);
    assert_eq!(value["protected"], false);
}

#[cfg(feature = "workbuddy-source")]
#[test]
fn windows_source_check_requires_the_client_side_of_both_tcp_pairs() {
    let out = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .arg("verify-source")
        .output()
        .unwrap();
    assert!(out.status.success(), "missing Windows source check");
    assert!(out.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"mode":"loopback_source","ipv4":true,"ipv6":true,
        "foreign_image_rejected":true,"protected":false,"filters_applied":0})
    );
}

#[test]
fn no_tls_entry_can_be_activated_with_redirected_input() {
    for (action,built) in [
        ("routed-review",cfg!(feature = "workbuddy-routed")),
        ("hosts-review",cfg!(feature = "workbuddy-tls")),
        ("wfp-review",cfg!(feature = "workbuddy-tls")),
        ("hosts-restore",cfg!(feature = "workbuddy-tls")),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
            .args([action, r"C:\private-profile-never-read"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private-profile"));
        assert_eq!(out.status.code(), Some(if built { 1 } else { 2 }));
    }
}

#[test]
fn the_default_entry_cannot_be_mistaken_for_an_active_protection_session() {
    let output = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("未接管") && text.contains("只读") && text.contains("0 条"));
    assert!(!text.contains(":\\") && !text.contains("http://") && output.stderr.is_empty());
}

#[test]
fn a_read_only_probe_cannot_claim_workbuddy_is_protected_or_log_a_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .arg("check")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the read-only Windows probe is unavailable"
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["mode"], "read_only");
    assert_eq!(value["protected"], false);
    assert_eq!(value["application"], "WorkBuddy");
    assert!(matches!(
        value["identity"].as_str(),
        Some("verified" | "not_running" | "unverified" | "ambiguous")
    ));
    assert!(matches!(
        value["wfp"].as_str(),
        Some("access_denied" | "driver_unavailable" | "engine_unavailable" | "registered")
    ));
    assert!(value["app_id"].is_boolean());
    assert_eq!(value["filters_applied"], 0);
    let expected = if value["identity"] == "verified" {
        4
    } else {
        0
    };
    assert_eq!(value["filters_prepared"], expected);
    assert_eq!(value.as_object().unwrap().len(), 8);
    assert!(output.stderr.is_empty());
}

#[test]
fn command_line_can_never_substitute_another_target() {
    for command in ["check", "trial","desktop-trial","desktop-connect","desktop-check","verify-agent","verify-acp","verify-agent-https"] {
        let output = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
            .args([command, "--app", "do-not-echo.exe"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("do-not-echo"));
    }
}

#[cfg(feature="workbuddy-agent")]
#[test]
fn the_desktop_version_is_never_a_user_supplied_launch_argument(){
    for entry in ["verify-agent","verify-acp","desktop-check","desktop-trial","desktop-connect","verify-agent-https"] {
        for arg in ["5.13.2","5.14.2","latest",r"C:\unused\WorkBuddy-app.exe"] {
            let output=Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp")).args([entry,arg])
                .stdin(std::process::Stdio::null()).output().unwrap();
            assert_eq!(output.status.code(),Some(2));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains(arg));
        }
    }
}

#[test]
fn default_build_cannot_install_filters_and_trial_cannot_be_started_in_the_background() {
    let output = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .args(["trial", "--block-only"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(output.stdout.is_empty());
    #[cfg(not(feature = "workbuddy-trial"))]
    assert_eq!(output.status.code(), Some(2));
    #[cfg(feature = "workbuddy-trial")]
    {
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("PermissionDenied"));
    }
}

#[test]
fn direct_socket_cannot_supply_wfp_provenance_in_its_own_payload() {
    let output = Command::new(env!("CARGO_BIN_EXE_workbuddy-wfp"))
        .arg("verify")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "missing real-socket WFP admission check"
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // A non-admin account can open BFE but may lack FWPM_ACTRL_READ on a layer.
    // Refusal to disclose the schema is a distinct result, never proof of a match.
    assert!(matches!(
        value["layer_schema"].as_str(),
        Some("compatible" | "access_denied")
    ));
    assert_eq!(
        value,
        serde_json::json!({
            "mode":"negative_control", "protected":false,
            "layer_schema":value["layer_schema"],
            "ipv4":"rejected_without_redirect", "ipv6":"rejected_without_redirect"
        })
    );
    assert!(output.stderr.is_empty());
}
