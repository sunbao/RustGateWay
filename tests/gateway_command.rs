#![cfg(feature = "gateway-tls")]

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::TcpListener,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Fixture(PathBuf);

#[test]
fn coverage_is_read_only_and_never_implies_verified_applications() {
    for args in [vec!["gateway-status"], vec!["gateway-status", "--html"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
            .args(&args)
            .output()
            .unwrap();
        assert!(output.status.success());
        let view = String::from_utf8(output.stdout).unwrap();
        for required in [
            "接入状态",
            "保护能力",
            "未覆盖",
            "Codex CLI",
            "Codex 桌面端",
            "ZCode",
            "WorkBuddy",
        ] {
            assert!(view.contains(required), "{required}");
        }
        assert!(
            !view.contains("<script") && !view.contains("<form") && !view.contains("全机受保护")
        );
        assert_eq!(view.contains("<table"), args.len() == 2);
    }
}
impl Fixture {
    fn new() -> Self {
        let mut id = [0; 8];
        getrandom::fill(&mut id).unwrap();
        let path =
            std::env::temp_dir().join(format!("gateway-command-{:016x}", u64::from_ne_bytes(id)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn attempt(&self, cfg: &Value, port: u16) -> String {
        let file = self.0.join("gateway.json");
        fs::File::create(&file)
            .unwrap()
            .write_all(cfg.to_string().as_bytes())
            .unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustgateway"))
            .arg("gateway")
            .arg(file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(5) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("invalid or unverified configuration must not serve");
            }
            thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !text.contains("fixture-canary")
                && !text.contains("example.invalid")
                && !text.contains("Usage:")
        );
        text
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for file in ["policy.json", "gateway.json"] {
            let _ = fs::remove_file(self.0.join(file));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn gateway_startup_validates_policy_and_index_before_any_binding_and_rejects_unverified_recipes() {
    let temp = Fixture::new();
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = json!({
        "schema":1, "policy":"policy.json",
        "upstreams":[{"id":"example","base_url":"https://api.example.invalid","protocols":["responses"],"expires_at":4102444800u64}],
        "recipes":[{"id":"candidate","upstream":"example","image":std::env::current_exe().unwrap(),
            "candidate":{"schema":1,"application":"codex-cli","version":"0.0.1","function":"responses",
                         "file":"config.toml","provider":"rustgateway","port":port,
                         "backup":"original-keys","restore":"unchanged-only"}}]
    });
    assert!(
        temp.attempt(&json!({"invalid":"fixture-canary"}), port)
            .contains("gateway=unavailable")
    );
    assert!(temp.attempt(&cfg, port).contains("gateway=unavailable"));
    fs::write(
        temp.0.join("policy.json"),
        r#"{"documents":["fixture-canary.docx"]}"#,
    )
    .unwrap();
    assert!(temp.attempt(&cfg, port).contains("gateway=unavailable"));
    fs::write(
        temp.0.join("policy.json"),
        r#"{"phrases":["fixture-canary"]}"#,
    )
    .unwrap();
    let result = temp.attempt(&cfg, port);
    assert!(result.contains("gateway=unverified"));
    assert!(result.contains("审查自检通过") && result.contains("尚未保护"));
    // A custom policy may reject the positive control's synthetic content.
    // This must not invalidate the policy or turn on an unverified route.
    fs::write(temp.0.join("policy.json"), r#"{"phrases":["hello"]}"#).unwrap();
    let result = temp.attempt(&cfg, port);
    assert!(result.contains("gateway=unverified") && !result.contains("hello"));
}
