use std::process::Command;

#[test]
fn performance_harness_measures_real_decisions_with_counts() {
    let run = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .args(["bench", "--quick"])
        .output()
        .unwrap();
    let report = String::from_utf8(run.stdout).unwrap();
    assert!(run.status.success(), "{report}");
    assert!(report.contains("concurrency=10") && report.contains("inspection_p95_ms="));
    assert!(report.contains("allowed=10 rejected=10 upstream_requests=10"));
    assert!(report.contains("blocked_bytes=0") && !report.contains("138000"));
    assert!(report.contains("barrier_verified=true"));
    assert!(
        report.contains("entry workers=8 concurrency=10")
            && report.contains("direct_p95_ms=")
            && report.contains("entry_p95_ms=")
            && report.contains("p95_difference_ms=")
            && report.contains("paired_extra_p95_ms=")
    );
    assert!(
        report.contains("entry_allowed=10 entry_blocked=10 upstream_requests=10 blocked_bytes=0")
    );
    assert!(
        report.contains("approved_wire_bytes=")
            && report.contains("barrier_byte_delta_verified=true")
    );
    assert!(!report.contains("127.0.0.1") && !report.contains("/#"));
}

#[test]
fn binary_runs_a_measured_isolated_roundtrip_without_echoing_inputs() {
    let run = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .arg("verify")
        .output()
        .unwrap();
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert!(run.status.success(), "{stdout}");
    assert!(stdout.contains("normal ALLOW 200 1 "));
    assert!(stdout.contains("pending WAIT 0 0 0"));
    for name in [
        "late",
        "tool",
        "retry",
        "history",
        "unknown",
        "malformed",
        "unavailable",
    ] {
        let s = stdout
            .lines()
            .find(|l| l.starts_with(&format!("{name} BLOCK ")))
            .expect("no blocked case");
        let fields = s.split_whitespace().collect::<Vec<_>>();
        assert_eq!(fields.len(), 6);
        assert_eq!(&fields[3..5], &["0", "0"], "{s}");
    }
    assert!(stdout.contains("corrected ALLOW 200 1 "));
    for expected in [
        "clean-tools ALLOW 200 1 ",
        "protected-document BLOCK 403 0 0",
        "same-record BLOCK 403 0 0",
        "different-record ALLOW 200 1 ",
        "upload-ok ALLOW 200 1 ",
        "upload-privacy BLOCK 403 0 0",
        "last-header BLOCK 403 0 0",
        "incomplete-file BLOCK 422 0 0",
        "socket-corrected ALLOW 200 1 ",
        "socket-retry BLOCK 403 0 0",
        "spreadsheet ALLOW 200 1 ",
        "hidden-sheet BLOCK 403 0 0",
        "hidden-cell BLOCK 403 0 0",
        "formula BLOCK 422 0 0",
        "leading-zeros BLOCK 403 0 0",
        "cancelled BLOCK 409 0 0",
        "expired BLOCK 503 0 0",
        "destination-lost BLOCK 503 0 0",
        "numeric-control BLOCK 403 0 0",
        "embedded-tool BLOCK 403 0 0",
        "tool-batch ALLOW 200 1 ",
        "tool-batch-risk BLOCK 403 0 0",
        "encoding-control ALLOW 200 1 ",
        "key-assignment BLOCK 403 0 0 credential",
        "password-assignment BLOCK 403 0 0 credential",
        "pasted-auth BLOCK 403 0 0 credential",
        "mobile-spaces BLOCK 403 0 0 privacy",
        "mobile-hyphen BLOCK 403 0 0 privacy",
        "wide-escapes BLOCK 403 0 0 privacy",
        "opaque-encoding BLOCK 422 0 0 incomplete",
        "encoded-object BLOCK 422 0 0 incomplete",
    ] {
        assert!(stdout.contains(expected), "missing scenario {expected}");
    }
    assert!(stdout.contains("VERIFIED"));
    assert!(!stdout.contains("1380000") && !stdout.contains("sk-proj-"));
    assert!(run.stderr.is_empty());
}

#[test]
fn unknown_commands_do_not_start_a_listener_or_echo_untrusted_text() {
    let run = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .arg("sk-proj-SYNTHETIC")
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(!String::from_utf8_lossy(&run.stderr).contains("SYNTHETIC"));
}
