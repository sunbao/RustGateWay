//! Isolated interoperability run with a real, user-selected Codex CLI.
//! No user account, inherited API environment or existing working directory.
use crate::receiver::{Counts, Receiver};
use rustgateway::{Gateway, Policy, Verdict};
use std::{
    fs,
    io::{self, Read},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn token() -> io::Result<String> {
    let mut key = [0; 16];
    getrandom::fill(&mut key).map_err(|_| io::ErrorKind::Other)?;
    Ok(format!("{:032x}", u128::from_ne_bytes(key)))
}
struct Workspace {
    path: PathBuf,
    root: PathBuf,
}
impl Workspace {
    fn create() -> io::Result<Self> {
        let temp = std::env::temp_dir();
        let root = temp.canonicalize()?;
        let path = temp.join(format!("rustgateway-fixture-{}", token()?));
        fs::create_dir(&path)?;
        let dir = Self { path, root };
        for sub in ["state", "local", "roam", "scratch", "empty"] {
            fs::create_dir(dir.path.join(sub))?
        }
        Ok(dir)
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        if let Ok(resolved) = self.path.canonicalize()
            && resolved.parent() == Some(&self.root)
            && resolved.file_name() == self.path.file_name()
            && resolved
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("rustgateway-fixture-"))
            && self
                .path
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir() && !m.is_symlink())
        {
            let _ = fs::remove_dir_all(resolved);
        }
    }
}
fn isolated(exe: &Path, work: &Workspace, scope: &str, port: u16) -> Command {
    let root = &work.path;
    let mut cmd = Command::new(exe);
    cmd.current_dir(root.join("empty")).env_clear();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
        for name in [
            "SYSTEMROOT",
            "COMSPEC",
            "WINDIR",
            "PATHEXT",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
        ] {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        if let Ok(system) = std::env::var("SYSTEMROOT") {
            cmd.env("PATH", format!("{system}\\System32;{system}"));
        }
    }
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/bin:/bin");
    cmd.env("HOME", root)
        .env("USERPROFILE", root)
        .env("APPDATA", root.join("roam"))
        .env("LOCALAPPDATA", root.join("local"))
        .env("CODEX_HOME", root.join("state"))
        .env("TEMP", root.join("scratch"))
        .env("TMP", root.join("scratch"))
        .env("TMPDIR", root.join("scratch"))
        .env("NO_COLOR", "1")
        .env("OTEL_SDK_DISABLED", "true")
        .env("DO_NOT_TRACK", "1")
        .env(
            "CODEX_OSS_BASE_URL",
            format!("http://127.0.0.1:{port}/{scope}/v1"),
        )
        .env("CODEX_OSS_PORT", port.to_string())
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    cmd.args([
        "exec",
        "--ephemeral",
        "--ignore-user-config",
        "--no-read-memories",
        "--no-subagents",
        "--web-search",
        "disabled",
        "--skip-git-repo-check",
        "--sandbox",
        "read-only",
        "--oss",
        "--local-provider",
        "lmstudio",
        "--model",
        "local-test",
        "--color",
        "never",
        "--json",
    ]);
    cmd
}

/// In Explorer the Codex CLI need not be on PATH. Never execute a candidate
/// found in the current directory, an arbitrary PATH entry, or a link out of
/// the standard per-user distribution folder. Ambiguity needs an explicit path.
#[cfg(windows)]
pub fn installed(quiet: bool) -> io::Result<()> {
    fn locate() -> Option<PathBuf> {
        let mut root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
        if !root.is_absolute() || root.to_string_lossy().replace('\\', "/").starts_with("//") {
            return None;
        }
        root = root.canonicalize().ok()?;
        for component in ["OpenAI", "Codex", "bin"] {
            let next = root.join(component).canonicalize().ok()?;
            if next.parent() != Some(root.as_path()) {
                return None;
            }
            root = next;
        }
        let mut files = Vec::new();
        for entry in fs::read_dir(&root).ok()? {
            let entry = entry.ok()?;
            let leaf = entry.file_name();
            let Some(name) = leaf.to_str() else { continue };
            if name.len() != 16
                || !name.bytes().all(|b| b.is_ascii_hexdigit())
                || !entry.file_type().ok()?.is_dir()
            {
                continue;
            }
            let exe = entry.path().join("codex.exe");
            if !exe.is_file() {
                continue;
            }
            let real = exe.canonicalize().ok()?;
            if real == exe {
                files.push(real)
            }
        }
        if files.len() == 1 { files.pop() } else { None }
    }
    let Some(exe) = locate() else {
        eprintln!(
            "No unique local CLI. Use verify-codex with the full path to an installed codex.exe."
        );
        return Err(io::ErrorKind::NotFound.into());
    };
    run(&exe, quiet)
}

pub fn run(exe: &Path, quiet: bool) -> io::Result<()> {
    if !exe.is_absolute()
        || !exe
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("codex.exe") || s == "codex")
        || !exe.is_file()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut rx = Receiver::start()?;
    let policy = Policy::demonstration(None).map_err(|_| io::ErrorKind::InvalidData)?;
    let gateway = Gateway::with_policy(rx.port, policy);
    let tx = crate::notice::start(quiet, true);
    println!("Codex CLI | ephemeral local provider | synthetic receiver");
    println!("case result attempts connections bytes reply");
    for (label, prompt, wanted) in [
        (
            "normal",
            "Reply OK. Synthetic interface check. No tools.",
            Verdict::Sent,
        ),
        (
            "sensitive",
            "Reply OK. Synthetic phone 13800000001. No tools.",
            Verdict::Privacy,
        ),
        (
            "corrected",
            "Reply OK. Synthetic label removed. No tools.",
            Verdict::Sent,
        ),
    ] {
        let work = Workspace::create()?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let scope = token()?;
        let start = Instant::now();
        let before = rx.counts()?;
        let mut child = isolated(exe, &work, &scope, port).arg(prompt).spawn()?;
        let pipe = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let output = std::thread::spawn(move || {
            let mut out = String::new();
            if pipe.take(1024 * 1024).read_to_string(&mut out).is_err() {
                return false;
            }
            out.lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .any(|event| {
                    event["type"] == "item.completed"
                        && event["item"]["type"] == "agent_message"
                        && event["item"]["text"] == "Local receiver OK"
                })
        });
        let mut attempts = 0;
        let mut good = true;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if start.elapsed() > Duration::from_secs(45) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::ErrorKind::TimedOut.into());
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    if let Some(event) = gateway.serve_fixture(stream, &scope) {
                        attempts += 1;
                        if event.verdict != wanted {
                            println!(
                                "unexpected {} {}",
                                event.verdict.label(),
                                event.location.label()
                            );
                            good = false;
                        }
                        if let Some(tx) = &tx {
                            let _ = tx.try_send(event);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            }
        };
        let reply = output.join().unwrap_or(false);
        let diff = rx.counts()?.since(before);
        let sent = wanted == Verdict::Sent;
        good &= if sent {
            status.success()
                && reply
                && attempts == 1
                && diff.requests == 1
                && diff.connections == 1
                && diff.bytes > 0
        } else {
            !status.success() && !reply && attempts > 0 && diff == Counts::default()
        };
        let action = match (good, sent) {
            (false, _) => "FAIL",
            (true, true) => "ALLOW",
            (true, false) => "BLOCK",
        };
        println!(
            "{label} {action} {attempts} {} {} {reply}",
            diff.connections, diff.bytes
        );
        if !good {
            return Err(io::Error::other("client evidence mismatch"));
        }
    }
    println!("VERIFIED Codex CLI only. Desktop traffic unchanged.");
    Ok(())
}
