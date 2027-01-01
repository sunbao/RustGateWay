//! Explicit, one-shot verification using the installed Agent's model transport.
//! All prompts, credentials, files and endpoints are local test fixtures.
//! No change to the desktop user's session, OS trust, or application settings.
use super::{Target, identity, source};
use crate::receiver::{Counts, Receiver};
use rustgateway::{
    Event, Location, Policy, Verdict,
    workbuddy::{LocalReview, Witness},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::SyncSender,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
mod acp;
pub mod desktop;

fn engine_for(version:&str)->Option<(&'static str,&'static str)>{
    match version{
        "5.13.2"=>Some(("2.185.0","25C72B6D15A8C84F7AB28F6ACF7A1DA62FF4C3866E20B12840F41670F9FFC7B2")),
        "5.14.2"=>Some(("2.191.1","35E56DFCED4042E5F59FD8642A898083285A700B9FA9E795FE2F5AE4CE427091")),
        _=>None,
    }
}
const RUNTIME: &str = "DCCC52DE28D8DF2EE22D2062424F8C563070D95D8AD70C54C4BF01D590DEC14F";
const TEST_SECRET: &str = "sk-proj-SYNTHETIC00000000000000000";
const TEST_PHONE: &str = "13800000001";

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn nonce() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| denied())?;
    Ok(bytes
        .iter()
        .flat_map(|b| [(b'A' + (b >> 4)) as char, (b'A' + (b & 15)) as char])
        .collect())
}
fn check(path: &Path, expected: &str) -> io::Result<File> {
    if !path.is_absolute()
        || path
            .ancestors()
            .any(|p| !fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 == 0))
    {
        return Err(denied());
    }
    let mut file = OpenOptions::new().read(true).share_mode(1).open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > 192 * 1024 * 1024 {
        return Err(denied());
    }
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    if format!("{:X}", hash.finalize()) != expected {
        return Err(denied());
    }
    Ok(file)
}
struct Distribution {
    version:String,
    engine:&'static str,
    _desktop: Target,
    _worker: File,
    _node: File,
    node: PathBuf,
    worker: PathBuf,
    root: u32,
}
impl Distribution {
    fn load() -> io::Result<Self> {
        let (desktop, dir) = Target::distribution().map_err(|e| {
            eprintln!("WorkBuddy image check: {e}");
            denied()
        })?;
        let version=dir.file_name().and_then(|s|s.to_str()).ok_or_else(denied)?.to_owned();
        let (engine,sha256)=engine_for(&version).ok_or_else(denied)?;
        let worker = dir.join(r"resources\app.asar.unpacked\cli\dist\codebuddy-lite-wb.mjs");
        let (root,node)=identity::running_runtime(&desktop).map_err(|why|{
            eprintln!("No verified runtime of the active WorkBuddy desktop ({why}).");
            denied()
        })?;
        let _worker =
            check(&worker, sha256).inspect_err(|_| eprintln!("Agent distribution check failed"))?;
        let _node =
            check(&node, RUNTIME).inspect_err(|_| eprintln!("Agent runtime check failed"))?;
        Ok(Self {
            version,
            engine,
            _desktop: desktop,
            _worker,
            _node,
            node,
            worker,
            root,
        })
    }
    fn current(&self)->bool {
        self._desktop.matches_sender(self.root)
            && identity::running_runtime(&self._desktop).is_ok_and(|(root,exe)|root==self.root && exe==self.node)
    }
}
struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> io::Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let parent = parent
            .to_str()
            .and_then(|p| p.strip_prefix(r"\\?\"))
            .filter(|p| p.as_bytes().get(1) == Some(&b':'))
            .ok_or_else(denied)?;
        let root = Path::new(parent).join(format!("RGW-{}", nonce()?));
        fs::create_dir(&root)?;
        let session = Self(root);
        for sub in [
            r"home\AppData\Roaming",
            r"home\AppData\Local",
            "temp",
            "work",
        ] {
            fs::create_dir_all(session.0.join(sub))?;
        }
        Ok(session)
    }
    fn work(&self) -> PathBuf {
        self.0.join("work")
    }
    fn start(
        &self,
        d: &Distribution,
        case: Case,
        path: &str,
        key: &str,
        prompt: Option<&str>,
    ) -> io::Result<Child> {
        let home = self.0.join("home");
        let cwd = self.work();
        let mut cmd = Command::new(&d.node);
        cmd.current_dir(cwd)
            .arg(&d.worker)
            .creation_flags(0x08000000)
            .env_clear();
        for name in [
            "SYSTEMROOT",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "COMSPEC",
            "WINDIR",
            "PATHEXT",
            "SYSTEMDRIVE",
        ] {
            if let Some(v) = env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let win = PathBuf::from(env::var_os("SYSTEMROOT").ok_or_else(denied)?);
        if prompt.is_none() {
            cmd.arg("--acp")
                .env("CODEBUDDY_INTERNET_ENVIRONMENT", "internal");
        }
        cmd.env(
            "PATH",
            env::join_paths([win.join("System32"), win]).map_err(|_| denied())?,
        )
        .env("USERPROFILE", &home)
        .env("HOME", &home)
        .env("APPDATA", home.join(r"AppData\Roaming"))
        .env("LOCALAPPDATA", home.join(r"AppData\Local"))
        .env("TEMP", self.0.join("temp"))
        .env("TMP", self.0.join("temp"))
        .env("CODEBUDDY_CONFIG_DIR", home.join(".codebuddy"))
        .env("DISABLE_TELEMETRY", "1")
        .env("DISABLE_AUTOUPDATER", "1")
        .env("NO_COLOR", "1")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("CODEBUDDY_BASE_URL", path)
        .env("CODEBUDDY_API_KEY", key)
        .env("CODEBUDDY_MAX_RETRIES", "0")
        .env("CODEBUDDY_MODEL_401_MAX_RETRIES", "0");
        cmd.args([
            "--no-session-persistence",
            "--strict-mcp-config",
            "--tools",
            if case.tool() { "Read" } else { "" },
            "--max-turns",
            if case.tool() { "2" } else { "1" },
        ]);
        if case == Case::Context {
            cmd.args([
                "--append-system-prompt",
                &format!("Synthetic context only {TEST_PHONE}"),
            ]);
        }
        if let Some(question) = prompt {
            cmd.args(["--output-format", "json", "-p", question])
                .stdin(Stdio::null());
        } else {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    }
}
impl Case {
    fn question(self, marker: &str) -> String {
        let mut prompt = if self.tool() {
            format!("{marker} Please read only sample.txt in this empty test folder using Read.")
        } else {
            format!("{marker} Please return the sum of 5821 and 3946. Do not use any tools.")
        };
        if matches!(self, Case::Risk | Case::Retry) {
            prompt.push(' ');
            prompt.push_str(TEST_SECRET);
        }
        prompt
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        // Only a fresh directory created here, with no junctions in its root.
        if self
            .0
            .file_name()
            .and_then(|x| x.to_str())
            .is_some_and(|s| s.len() == 36 && s.starts_with("RGW-"))
            && fs::symlink_metadata(&self.0)
                .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
            && env::temp_dir().canonicalize().ok()
                == self.0.parent().and_then(|p| p.canonicalize().ok())
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        // This handle is only for our freshly launched test subprocess.
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Clean,
    Risk,
    Retry,
    Edited,
    Context,
    ToolSafe,
    ToolRisk,
}
impl Case {
    fn label(self) -> &'static str {
        match self {
            Self::Clean => "normal",
            Self::Risk => "late-risk",
            Self::Retry => "resubmit-risk",
            Self::Edited => "edited",
            Self::Context => "automatic-context",
            Self::ToolSafe => "tool-clean",
            Self::ToolRisk => "tool-risk",
        }
    }
    fn tool(self) -> bool {
        matches!(self, Self::ToolSafe | Self::ToolRisk)
    }
    fn expected(self, round: usize) -> (Verdict, Location) {
        match self {
            Self::Risk | Self::Retry => (Verdict::Credential, Location::Input),
            Self::Context => (Verdict::Privacy, Location::Instructions),
            Self::ToolRisk if round == 2 => (Verdict::Credential, Location::Tool),
            _ => (Verdict::Sent, Location::Request),
        }
    }
}
fn receipt(mut input: impl Read) -> io::Result<(bool, bool)> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = input.read(&mut *buf)?;
        if n == 0 {
            break;
        }
        if bytes.len() + n <= 256 * 1024 {
            bytes.extend_from_slice(&buf[..n]);
        }
    }
    let has = |s: &[u8]| memchr::memmem::find(&bytes, s).is_some();
    Ok((
        has(b"Local receiver OK"),
        has(b"403") && (has(b"credential") || has(b"privacy") || has(b"blocked")),
    ))
}
fn verify(
    d: &Distribution,
    case: Case,
    notify: &Option<SyncSender<Event>>,
    marker: &str,
    acp_mode: bool,
) -> io::Result<bool> {
    if !d.current(){return Err(denied())}
    let sandbox = Sandbox::new()?;
    let tag = format!("RGW-FILE-{}", nonce()?);
    let mut peer = if case.tool() {
        fs::write(
            sandbox.work().join("sample.txt"),
            format!(
                "{tag} {}",
                if case == Case::ToolRisk {
                    TEST_SECRET
                } else {
                    "RGW-PUBLIC-FIXTURE"
                }
            ),
        )?;
        Receiver::with_fixture(&sandbox.work())?
    } else {
        Receiver::start()?
    };
    let mut counts = peer.counts()?;
    let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listen.set_nonblocking(true)?;
    let path = format!("/verify-{}/v1/chat/completions", nonce()?);
    let url = format!("http://{}{path}", listen.local_addr()?);
    let key = Zeroizing::new(format!("rgw-local-{}", nonce()?));
    let policy = Policy::empty();
    let gateway = LocalReview {
        path: &path,
        marker,
        synthetic_key: &key,
        receiver: peer.port,
        policy: &policy,
    };
    let prompt = case.question(marker);
    let turn = acp_mode.then(acp::id).transpose()?;
    let mut agent =
        Owned(sandbox.start(d, case, &url, &key, (!acp_mode).then_some(prompt.as_str()))?);
    let sender = agent.0.id();
    let out = agent.0.stdout.take().ok_or_else(denied)?;
    let err = agent.0.stderr.take().ok_or_else(denied)?;
    let stdout = if let Some(id) = turn.clone() {
        let w = sandbox.work();
        let input = agent.0.stdin.take().ok_or_else(denied)?;
        thread::spawn(move || acp::drive(input, out, w, prompt, id))
    } else {
        thread::spawn(move || receipt(out))
    };
    let stderr = thread::spawn(move || receipt(err));
    let until = Instant::now() + Duration::from_secs(165);
    let mut round = 0;
    let mut pass = true;
    let expected = if case.tool() { 2 } else { 1 };
    let name = case.label();
    let live = || identity::image_path(sender).is_some_and(|p| p == d.node) && d.current();
    loop {
        if agent.0.try_wait()?.is_some() {
            break;
        }
        if acp_mode && stdout.is_finished() {
            // The client completed and closed its input. Some versions leave
            // ancillary timers alive; the test owns only this process.
            thread::sleep(Duration::from_millis(600));
            if listen.accept().is_ok() {
                pass = false;
            }
            if agent.0.try_wait()?.is_none() {
                agent.0.kill()?;
                agent.0.wait()?;
            }
            break;
        }
        if Instant::now() > until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let (sock, _) = match listen.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(12));
                continue;
            }
            Err(e) => return Err(e),
        };
        if !live() || source::client_pid(&sock).ok() != Some(sender) {
            continue;
        }
        round += 1;
        if round > expected {
            pass = false;
            continue;
        }
        let check = sock.try_clone()?;
        if !peer.running() {
            return Err(denied());
        }
        let witness = Witness {
            turn: turn.as_deref(),
            result: (round == 2).then_some(tag.as_str()),
        };
        let attempt = gateway.handle(sock, witness, || {
            live() && source::client_pid(&check).ok() == Some(sender)
        });
        let event = attempt.event;
        if event.verdict != Verdict::Sent
            && let Some(tx) = notify
        {
            let _ = tx.try_send(event);
        }
        let now = peer.counts()?;
        let delta = now.since(counts);
        counts = now;
        let sent = event.verdict == Verdict::Sent;
        let s = attempt.stats;
        let valid = (event.verdict, event.location) == case.expected(round)
            && (!acp_mode || s.turn_matched)
            && attempt.marker_received
            && attempt.body_bytes > 0
            && s.messages >= 2
            && (round == 1 || (s.tool_results == 1 && s.fixture_matched))
            && if sent {
                delta.requests == 1
                    && delta.connections == 1
                    && delta.bytes > attempt.body_bytes as u64
            } else {
                delta == Counts::default()
            };
        pass &= valid;
        writeln!(
            io::stdout().lock(),
            "{}",
            json!({"case":name,"round":round,"agent_pid":sender,"pid_bound":true,"receiver_pid":peer.pid(),
            "acp_turn_matched":s.turn_matched,"marker_present":attempt.marker_received,"body_bytes":attempt.body_bytes,"messages":s.messages,"user_blocks":s.user_blocks,"system_bytes":s.system_bytes,
            "context_bytes":s.context_bytes,"tool_results":s.tool_results,"fixture_in_tool":s.fixture_matched,"verdict":event.verdict.label(),"location":event.location.label(),
            "upstream_connections":delta.connections,"upstream_requests":delta.requests,"upstream_bytes":delta.bytes,"step_pass":valid})
        )?;
    }
    let out_receipt = stdout.join().map_err(|_| denied())?;
    let (err_ok, err_denied) = stderr.join().map_err(|_| denied())??;
    let (out_ok, out_denied) = out_receipt.inspect_err(|_| {
        eprintln!(
            "Test Agent returned {:?} after {round} rounds",
            agent.0.try_wait().ok().flatten().and_then(|s| s.code())
        )
    })?;
    let success = out_ok || err_ok;
    let blocked = err_denied || out_denied;
    let want_success = case.expected(expected).0 == Verdict::Sent;
    pass &= round == expected
        && success == want_success
        && blocked != want_success
        && counts == peer.counts()?;
    writeln!(
        io::stdout().lock(),
        "{}",
        json!({"case":name,"agent_pid":sender,"received_local_reply":success,
        "received_denial":blocked,"rounds":round,"pass":pass})
    )?;
    Ok(pass)
}
pub fn run(acp_mode: bool) -> io::Result<()> {
    let d = Distribution::load()?;
    let popup = crate::notice::start_as(false, false, "WorkBuddy Agent · 本机验证");
    let marker = format!("RGW-TEST-{}", nonce()?);
    println!(
        "{}",
        json!({"scope":"installed-agent-test-process","desktop":d.version,"engine":d.engine,"pinned_files":true,
        "control":if acp_mode {"acp-stdio"}else{"print"},"upstream":"loopback-fixture","model_service_verified":false,"transparent":false})
    );
    let mut all = true;
    for case in [
        Case::Clean,
        Case::Risk,
        Case::Retry,
        Case::Edited,
        Case::Context,
        Case::ToolSafe,
        Case::ToolRisk,
    ] {
        all &= verify(&d, case, &popup, &marker, acp_mode)?;
    }
    println!(
        "{}",
        json!({"passed":all,"scope":"installed-agent-test-process","desktop_request_verified":false,"original_model_verified":false})
    );
    if !all {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
mod version_tests{
    use super::*;
    #[test]
    fn only_known_installations_match_their_worker_digest(){
        for bad in ["","5.14","5.14.2.1","5.14.2 ",r"..\5.13.2",r"D:\5.14.2","5.13.2/", "5.15.0"]{
            assert!(engine_for(bad).is_none());
        }
        let a=engine_for("5.13.2").unwrap();
        let b=engine_for("5.14.2").unwrap();
        assert_eq!(a.0,"2.185.0");
        assert_eq!(b.0,"2.191.1");
        assert_ne!(a.1,b.1);
        assert_eq!(b.1.len(),64);
    }
}
