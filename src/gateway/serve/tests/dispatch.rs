//! Windows loopback only. Exercise the production queue and native caller
//! identification without starting system watches or OS notifications.
use super::*;
use crate::gateway::recipe::Change;
use std::sync::mpsc::{Receiver as Channel, RecvTimeoutError};

mod concurrent;
mod deadline;
mod evidence;
mod interrupted;
mod worker;

const INITIAL: &str = "model_provider = \"openai\"\nmodel = \"fixture-canary\"\n";
const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

struct Files(PathBuf);

impl Files {
    fn create(lab: &Lab) -> Self {
        let root = Self(lab.folder.clone());
        fs::create_dir(root.0.join("app")).unwrap();
        fs::create_dir(root.0.join("state")).unwrap();
        fs::write(root.config(), INITIAL).unwrap();
        root
    }

    fn config(&self) -> PathBuf {
        self.0.join("app/config.toml")
    }

    fn read(&self) -> String {
        fs::read_to_string(self.config()).unwrap()
    }

    fn address(&self) -> SocketAddr {
        let doc = self.read().parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(doc["model_provider"].as_str(), Some("rustgateway"));
        let provider = &doc["model_providers"]["rustgateway"];
        assert_eq!(provider["wire_api"].as_str(), Some("responses"));
        provider["base_url"]
            .as_str()
            .unwrap()
            .strip_prefix("https://")
            .unwrap()
            .strip_suffix("/v1")
            .unwrap()
            .parse()
            .unwrap()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        // Only names owned by this synthetic application and its private journal.
        let _ = fs::remove_file(self.config());
        let state = self.0.join("state");
        for name in ["codex.lock", "codex-restore.v2", "codex-write.tmp"] {
            let _ = fs::remove_file(state.join(name));
        }
        let _ = fs::remove_dir(state);
        let _ = fs::remove_dir(self.0.join("app"));
    }
}

fn report(rx: &Channel<String>, expected: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let time = deadline
            .checked_duration_since(Instant::now())
            .expect("late disclosure");
        let line = rx
            .recv_timeout(time)
            .unwrap_or_else(|e| panic!("missing disclosure {expected}: {e:?}"));
        for forbidden in [
            SECRET,
            "fixture-canary",
            "example.invalid",
            "127.0.0.1",
            "compiler warning",
            "13800000001",
            "已验证可审查",
        ] {
            assert!(!line.contains(forbidden));
        }
        if line.contains(expected) {
            return line;
        }
    }
}

fn exchange(mut client: StreamOwned<ClientConnection, TcpStream>, frame: &str) -> String {
    client.write_all(frame.as_bytes()).unwrap();
    client.flush().unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(!reply.contains(SECRET) && !reply.contains("13800000001"));
    reply
}

fn exercise(damaged: &str) {
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
    let Admission::Isolated { fixture, .. } = &mut session.admission else {
        unreachable!()
    };
    *fixture = Some((lab.folder.clone(), key));
    assert_eq!(files.read(), INITIAL);
    lab.endpoint.listener.set_nonblocking(true).unwrap();
    let (notify, events) = mpsc::channel();
    let (publish, updates) = mpsc::channel();
    let (finish, terminated) = mpsc::channel();
    let session = &lab.endpoint.session;
    let endpoint = &lab.endpoint;
    let address = lab.addr();
    thread::scope(|scope| {
        // On any assertion failure revoke before scope joins the dispatch loop.
        let _stop = ServiceLifetime(session.snapshot.clone());
        let gateway = scope.spawn(move || {
            let mut publish = |text: &str| {
                let _ = publish.send(text.to_owned());
            };
            let outcome = LocalGateway::dispatch(
                session.snapshot.clone(),
                std::slice::from_ref(endpoint),
                move |event| {
                    let _ = notify.send(event.verdict);
                },
                &mut publish,
            );
            // The same shutdown report as LocalGateway::run.
            session.stopped(&mut publish);
            let _ = finish.send(outcome);
        });

        assert_eq!(report(&updates, "已写入"), Change::Installed.disclosure());
        assert!(report(&updates, "尚无调用观测").contains("待验证"));
        let installed = files.read();
        let target = files.address();
        assert_eq!(target, address);
        assert_eq!(target.port(), session.route.candidate.port());
        lab.no_connection();

        let client = connect(target, &session.receiver).unwrap();
        let upstream = scope.spawn(|| lab.receive_once(OK));
        let response = exchange(client, &lab.frame("/v1/responses", SAFE));
        assert!(response.starts_with("HTTP/1.1 200 ") && response.ends_with("{}"));
        let actual = upstream.join().unwrap();
        assert!(actual.ends_with(SAFE) && actual.matches(SECRET).count() == 1);
        assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Sent);
        report(&updates, "已观测模型入口");
        lab.no_connection();

        let sensitive = SAFE.replace("compiler warning", "13800000001");
        let client = connect(target, &session.receiver).unwrap();
        let response = exchange(client, &lab.frame("/v1/responses", &sensitive));
        assert!(response.starts_with("HTTP/1.1 403 "));
        assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Privacy);
        lab.no_connection();

        // Let the real maintenance clock notice a reverted selector. No
        // application is invoked during the gap.
        let drift = installed.replace(
            "model_provider = \"rustgateway\"",
            "model_provider = \"openai\"",
        );
        assert_ne!(installed, drift);
        fs::write(files.config(), drift).unwrap();
        assert_eq!(
            report(&updates, "已重新写入"),
            Change::Repaired.disclosure()
        );
        report(&updates, "证据已过期");
        assert_eq!(files.read(), installed);
        assert_eq!(files.address(), address);
        lab.no_connection();

        // The connection is authenticated, but the release still requires
        // the original live snapshot at the time the final request arrives.
        let client = connect(files.address(), &session.receiver).unwrap();
        let path = lab.folder.join(damaged);
        let backup = fs::read(&path).unwrap();
        fs::write(&path, b"{}").unwrap();
        let failed = exchange(client, &lab.frame("/v1/responses", SAFE));
        assert!(failed.starts_with("HTTP/1.1 503 "));
        assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Unavailable);
        let result = terminated
            .recv_timeout(LIMIT)
            .expect("dispatch did not stop");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        gateway.join().unwrap();
        // Whichever terminal event arrived first (lost policy or dispatch
        // stopped), AC-070 requires a failed, uncovered status.
        let stopped = report(&updates, "保护异常");
        assert!(stopped.contains("未覆盖"));
        assert!(stopped.contains("审查不可用") || stopped.contains("网关已停止"));
        // The notification sender is held by the workers. Disconnection proves
        // they have all released it and no queued action is still outstanding.
        assert_eq!(
            events.recv_timeout(LIMIT),
            Err(RecvTimeoutError::Disconnected)
        );
        fs::write(path, backup).unwrap();
        assert!(!session.snapshot.current());
        assert_eq!(files.read(), installed);
        lab.no_connection();
    });

    let binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(files.read(), INITIAL);
    drop(binding);
    let root = lab.folder.clone();
    drop(files);
    drop(lab);
    assert!(!root.exists());
    // No worker may retain the stopped gateway's listener.
    drop(TcpListener::bind(address).expect("old model listener still occupied"));
}

#[test]
fn dispatch_reconciles_the_live_listener_and_stops_on_gateway_config_damage() {
    exercise("gateway.json");
}

#[test]
fn dispatch_reconciles_the_live_listener_and_stops_on_policy_damage() {
    exercise("policy.json");
}
