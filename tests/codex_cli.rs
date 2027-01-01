#[cfg(windows)]
use std::process::Command;
#[cfg(windows)]
#[test]
#[ignore = "only an installed Codex desktop CLI distribution, with an empty account and local synthetic provider"]
fn desktop_distribution_can_be_checked_without_a_path_or_shell_lookup() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .args(["verify-codex", "--quiet"])
        .env_remove("PATH")
        .output()
        .unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    assert!(report.contains("normal ALLOW 1 1 ") && report.contains("corrected ALLOW 1 1 "));
    let blocked = report
        .lines()
        .find(|l| l.starts_with("sensitive BLOCK "))
        .unwrap();
    assert!(blocked.ends_with(" 0 0 false"));
    assert!(!report.contains("138000") && !report.contains(":\\"));
}
#[cfg(windows)]
#[test]
#[ignore = "launches only the isolated local provider of the installed Codex CLI"]
fn real_offline_cli_with_empty_home_has_positive_and_retry_evidence() {
    let path =
        std::env::var_os("RUSTGATEWAY_TEST_CODEX").expect("supply the absolute installed CLI path");
    let result = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
        .arg("verify-codex")
        .arg(path)
        .arg("--quiet")
        .output()
        .unwrap();
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(result.status.success(), "{}", report);
    assert!(
        report.contains("normal ALLOW")
            && report.contains("sensitive BLOCK")
            && report.contains("corrected ALLOW")
    );
    assert!(
        !report.contains("1380000") && !report.contains("127.0.0.1") && result.stderr.is_empty()
    );
}
