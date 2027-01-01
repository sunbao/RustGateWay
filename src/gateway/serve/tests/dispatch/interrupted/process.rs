//! A gateway and a simulated application run in separate copies of this
//! Windows test binary. Only the parent owns the per-test cleanup guards.
use super::*;
use std::{
    os::windows::{fs::MetadataExt, process::CommandExt},
    process::{Child, Command, Stdio},
};
use zeroize::Zeroizing;

const ROLE: &str = "RUSTGATEWAY_INTERRUPTED_FIXTURE";
const PUBLISHED_EXIT: i32 = 47;
const MAX_PIN: usize = 1024;

struct Runner(Child);

enum Role<'a> {
    Gateway(&'a [u8; 32]),
    Application(u8),
}

impl Drop for Runner {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Runner {
    fn start(lab: &Lab, port: u16, pin: &CertificateDer<'_>, role: Role<'_>) -> Self {
        let test = concat!(
            module_path!(),
            "::application_before_self_check_after_process_exit"
        );
        let id = lab
            .folder
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("gateway-lab-")
            .unwrap();
        let id = u64::from_str_radix(id, 16).unwrap();
        assert!(lab.folder == fixture_path(id));
        let mut runner = Self(
            Command::new(std::env::current_exe().unwrap())
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
                .args(["--exact", test.split_once("::").unwrap().1])
                .env_clear()
                .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
                .env("TMP", std::env::temp_dir())
                .env(
                    ROLE,
                    match role {
                        Role::Gateway(_) => "gateway",
                        Role::Application(_) => "application",
                    },
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        assert_ne!(runner.0.id(), std::process::id());
        // The application is given a fixed-width directory ID, never a path.
        // Only the gateway receives the provider pin, port and journal key.
        let mut input = runner.0.stdin.take().unwrap();
        assert!((1..=MAX_PIN).contains(&pin.len()));
        input.write_all(&id.to_le_bytes()).unwrap();
        input.write_all(&port.to_le_bytes()).unwrap();
        input.write_all(&(pin.len() as u16).to_le_bytes()).unwrap();
        input.write_all(pin.as_ref()).unwrap();
        match role {
            Role::Gateway(key) => {
                input
                    .write_all(&lab.receiver.local_addr().unwrap().port().to_le_bytes())
                    .unwrap();
                input.write_all(key).unwrap();
            }
            Role::Application(turn) => input.write_all(&[turn]).unwrap(),
        }
        runner
    }

    fn finish(mut self, code: i32) -> Vec<u8> {
        let end = Instant::now() + 3 * LIMIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(code), "unexpected fixture exit");
                break;
            }
            assert!(Instant::now() < end, "fixture process did not stop");
            thread::sleep(Duration::from_millis(5));
        }
        let mut result = Vec::new();
        self.0
            .stderr
            .take()
            .unwrap()
            .take((MAX_PIN + 1) as u64)
            .read_to_end(&mut result)
            .unwrap();
        assert!(result.len() <= MAX_PIN);
        result
    }
}

fn fixture_path(id: u64) -> PathBuf {
    let root = std::env::temp_dir().join(format!("gateway-lab-{id:016x}"));
    for dir in [&root, &root.join("app"), &root.join("state")] {
        let meta = dir.symlink_metadata().unwrap();
        assert!(meta.is_dir() && meta.file_attributes() & 0x400 == 0);
    }
    root
}

fn read_fixture(path: &Path) -> String {
    let meta = path.symlink_metadata().unwrap();
    assert!(meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= 4096);
    let mut text = String::new();
    fs::File::open(path)
        .unwrap()
        .take(4097)
        .read_to_string(&mut text)
        .unwrap();
    assert!(text.len() <= 4096);
    text
}

fn checked_endpoint(
    root: &Path,
    port: u16,
    provider: u16,
    certificate: CertificateDer<'static>,
    key: Zeroizing<[u8; 32]>,
) -> Endpoint {
    let config = root.join("gateway.json");
    let input: serde_json::Value = serde_json::from_str(&read_fixture(&config)).unwrap();
    assert!(input["policy"] == "policy.json");
    assert!(read_fixture(&root.join("policy.json")) == POLICY);
    let mut gateway = LocalGateway::load(&config, None).unwrap();
    let mut route = gateway.routes.pop().unwrap();
    assert!(gateway.routes.is_empty() && route.image == std::env::current_exe().unwrap());
    assert!(route.target.authority == format!("api.example.invalid:{provider}"));
    assert_eq!(route.candidate.port(), port);
    Arc::get_mut(&mut route.target).unwrap().transport =
        Upstream::for_test("api.example.invalid", provider, certificate).unwrap();
    let admission = Admission::Isolated {
        image: route.image.clone(),
        authority: route.target.authority.clone(),
        current: AtomicBool::new(true),
        token: None,
        fixture: Some((root.to_owned(), key)),
        proof: ReceiverProof::Temporary,
    };
    Endpoint::listen(gateway.snapshot, route, admission, TcpListener::bind).unwrap()
}

fn read_bytes<const N: usize>(reader: &mut impl Read) -> [u8; N] {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).unwrap();
    bytes
}

fn serve_one(endpoint: &Endpoint) -> Verdict {
    let end = Instant::now() + LIMIT;
    endpoint.listener.set_nonblocking(true).unwrap();
    let socket = loop {
        match endpoint.listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("missing fixture application connection"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    let events = Mutex::new(Vec::new());
    endpoint
        .session
        .handle::<NativePeer>(socket, &|e| {
            events.lock().unwrap().push(e.verdict);
        })
        .unwrap();
    let events = events.into_inner().unwrap();
    assert_eq!(events.len(), 1);
    events[0]
}

fn application_address(config: &Path, port: u16) -> SocketAddr {
    let doc = read_fixture(config)
        .parse::<toml_edit::DocumentMut>()
        .unwrap_or_else(|_| panic!("invalid fixture application configuration"));
    assert!(doc["model_provider"].as_str() == Some("rustgateway"));
    let provider = &doc["model_providers"]["rustgateway"];
    assert!(provider["wire_api"].as_str() == Some("responses"));
    let address = provider["base_url"]
        .as_str()
        .unwrap()
        .strip_prefix("https://")
        .unwrap()
        .strip_suffix("/v1")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address == SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    address
}

fn post(address: SocketAddr, pin: &CertificateDer<'static>, body: &str) -> io::Result<String> {
    let frame = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {address}\r\n\
        Authorization: Bearer {SECRET}\r\nContent-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    Ok(exchange(connect_pinned(address, pin)?, &frame))
}

fn message(turn: u8) -> String {
    json!({"model":"local-test","input":format!("test submission {turn}")}).to_string()
}

fn child(role: &str) {
    assert!(matches!(role, "gateway" | "application"));
    let mut input = io::stdin().lock();
    let root = fixture_path(u64::from_le_bytes(read_bytes(&mut input)));
    let port = u16::from_le_bytes(read_bytes(&mut input));
    let size = usize::from(u16::from_le_bytes(read_bytes(&mut input)));
    assert!(port != 0 && (1..=MAX_PIN).contains(&size));
    let mut certificate = vec![0; size];
    input.read_exact(&mut certificate).unwrap();
    let pin = CertificateDer::from(certificate);
    let config = root.join("app/config.toml");
    if role == "gateway" {
        let provider = u16::from_le_bytes(read_bytes(&mut input));
        let mut key = Zeroizing::new([0; 32]);
        input.read_exact(&mut key[..]).unwrap();
        let endpoint = checked_endpoint(&root, port, provider, pin, key);
        let session = &endpoint.session;
        let binding = session.current_binding().unwrap();
        let pin = &session.receiver.certificate;
        assert!(read_fixture(&config) == INITIAL);
        let _ = binding.reconcile_if(pin, || {
            if read_fixture(&config) == INITIAL {
                return true;
            }
            // Exit inside publication. No Rust destructor closes the gateway
            // listener or completes the prepared journal before process exit.
            let address = application_address(&config, port);
            assert!(endpoint.listener.local_addr().unwrap() == address);
            // Prove that a real session is answering on the published port
            // before interrupting the install. This local probe is denied.
            thread::scope(|s| {
                let server = s.spawn(|| serve_one(&endpoint));
                let risk = SAFE.replace("compiler warning", "fixture-canary");
                assert!(
                    post(address, pin, &risk)
                        .unwrap()
                        .starts_with("HTTP/1.1 403 ")
                );
                assert_eq!(server.join().unwrap(), Verdict::Document);
            });
            io::stderr().write_all(pin.as_ref()).unwrap();
            io::stderr().flush().unwrap();
            std::process::exit(PUBLISHED_EXIT);
        });
        panic!("publication did not reach the interruption point");
    }
    let [turn] = read_bytes(&mut input);
    let address = application_address(&config, port);
    let outcome: &[u8] = match post(address, &pin, &message(turn)) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => b"refused",
        Ok(reply) if reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{}") => b"delivered",
        _ => panic!("unexpected synthetic model reply"),
    };
    io::stderr().write_all(outcome).unwrap();
}

#[test]
fn application_before_self_check_after_process_exit() {
    if let Ok(role) = std::env::var(ROLE) {
        return child(&role);
    }
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let address = lab.addr();
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop(std::mem::replace(&mut lab.endpoint.listener, spare));
    let gateway = Runner::start(
        &lab,
        address.port(),
        &lab.identity.certificate,
        Role::Gateway(&key),
    );
    let original = CertificateDer::from(gateway.finish(PUBLISHED_EXIT));
    assert!(!original.is_empty());
    let config = files.config();
    assert!(application_address(&config, address.port()) == address);
    let published = read_fixture(&config);
    let journal = lab.folder.join("state/codex-restore.v2");
    let pending = read_fixture(&journal);
    let owner = pending
        .lines()
        .next()
        .unwrap()
        .strip_prefix("prepared/openai/")
        .unwrap();
    assert_eq!(owner.len(), 32);
    lab.no_connection();

    // No restart self-check or fallback has run before this independent call.
    let app = Runner::start(&lab, address.port(), &original, Role::Application(1));
    assert!(
        app.finish(0) == b"refused",
        "application did not report a connection refusal"
    );
    assert!(read_fixture(&config) == published);
    assert!(read_fixture(&journal) == pending);
    lab.no_connection();

    lab.endpoint = checked_endpoint(
        &lab.folder,
        address.port(),
        lab.receiver.local_addr().unwrap().port(),
        lab.identity.certificate.clone(),
        key,
    );
    let session = &lab.endpoint.session;
    assert!(session.receiver.certificate != original);
    let binding = session.current_binding().unwrap();
    let now = Instant::now();
    Maintenance::new(now)
        .poll(now, session, || Ok(&binding), &mut |_| {})
        .unwrap();
    assert!(read_fixture(&config) == published);
    let committed = read_fixture(&journal);
    assert!(
        committed
            .lines()
            .next()
            .unwrap()
            .strip_prefix("published/openai/")
            == Some(owner)
    );
    lab.no_connection();

    let app = Runner::start(
        &lab,
        address.port(),
        &session.receiver.certificate,
        Role::Application(2),
    );
    thread::scope(|s| {
        let received = s.spawn(|| lab.receive_once(OK));
        assert_eq!(serve_one(&lab.endpoint), Verdict::Sent);
        assert!(app.finish(0) == b"delivered");
        let request = received.join().unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(body == message(2) && head.matches(SECRET).count() == 1);
    });
    lab.no_connection();
    assert!(
        matches!(lab.endpoint.listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert!(read_fixture(&config) == INITIAL && !journal.exists());
    drop(binding);
    let root = lab.folder.clone();
    drop(files);
    drop(lab);
    assert!(!root.exists());
}
