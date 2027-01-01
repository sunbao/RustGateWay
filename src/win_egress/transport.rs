//! Optional foreground trials. There is no startup hook, trust installer,
//! implicit activation, generic application selector, or cleartext fallback.
use super::*;
#[cfg(feature = "workbuddy-tls")]
use rustgateway::secure::hosts::{self, Lease};
use rustgateway::{
    Event,
    secure::{FirstHop, HttpsReview, Probe},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    cell::Cell,
    io::IsTerminal,
    net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(feature = "workbuddy-tls")]
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    net::IpAddr,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::PathBuf,
};
use windows_sys::Win32::{
    Foundation::WAIT_TIMEOUT,
    Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError, setsockopt},
    System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    },
};
#[cfg(feature = "workbuddy-tls")]
use windows_sys::Win32::{Storage::FileSystem::*, System::SystemInformation::GetSystemDirectoryW};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn existing_route(addrs: impl Iterator<Item = SocketAddr>) -> io::Result<()> {
    let mut found = false;
    for addr in addrs {
        if addr != SocketAddr::from((Ipv4Addr::LOCALHOST, 443))
            && addr != SocketAddr::from((Ipv6Addr::LOCALHOST, 443))
        {
            return Err(denied());
        }
        found = true;
    }
    if !found {
        return Err(denied());
    }
    Ok(())
}
fn interactive() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(denied());
    }
    Ok(())
}
fn confirm(action: &str, host: &str) -> io::Result<()> {
    let phrase = format!("{action} {host}");
    println!("仅限获准的独立测试账号和受管专用服务。输入 {phrase} 后回车确认，其余输入退出。");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim_end() != phrase {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

#[cfg(feature = "workbuddy-tls")]
fn system_file() -> io::Result<File> {
    let mut buf = [0u16; 1024];
    // SAFETY: GetSystemDirectoryW returns a length without the terminating NUL.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(denied());
    }
    let root = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
    let path = root.join(r"drivers\etc\hosts");
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: no path re-open. Keep the same non-delete shared handle until undo.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(denied());
    }
    Ok(f)
}
#[cfg(feature = "workbuddy-tls")]
pub fn restore(host: &OsStr) -> io::Result<()> {
    interactive()?;
    let name = host.to_str().ok_or_else(denied)?;
    hosts::validate(name)?;
    println!("仅在上次临时映射完整且原文件未变时撤销。");
    confirm("RESTORE", name)?;
    Lease::recover(system_file()?, name)?;
    println!("本次临时映射已撤销。");
    Ok(())
}

fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let enabled = 1i32;
    // SAFETY: borrowed socket and a DWORD option live for the synchronous call.
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enabled as *const i32).cast(),
            size_of::<i32>() as i32,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    socket.bind(&addr.into())?;
    socket.listen(32)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

struct Sender {
    process: OwnedHandle,
    pid: u32,
}
impl Sender {
    fn acquire(pid: u32, target: &Target) -> io::Result<Self> {
        if pid == 0 || pid == std::process::id() || !source::same_session(pid) {
            return Err(denied());
        }
        // SAFETY: this handle is read-only. A held process object prevents
        // a recycled PID from being used as proof of the inspected process.
        let raw = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return Err(denied());
        }
        let this = Self {
            process: unsafe { OwnedHandle::from_raw_handle(raw) },
            pid,
        };
        if !this.live() || !target.matches_sender(pid) {
            return Err(denied());
        }
        Ok(this)
    }
    fn live(&self) -> bool {
        // SAFETY: synchronous zero-time wait on a handle owned by self.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }
}

struct Session {
    review: HttpsReview,
    target: Target,
    live: AtomicBool,
    notice: mpsc::SyncSender<Event>,
    probe: Option<FirstHop>,
    started: Instant,
}
impl Session {
    fn process(&self, stream: TcpStream, rule: Option<u64>) -> io::Result<()> {
        #[cfg(feature = "workbuddy-tls")]
        if let Some(id) = rule {
            // A missing WFP record must never fall back to a loopback origin.
            let proof = admission::handoff(&stream, id)?;
            if self.probe.is_some() || !proof.matches(self.review.destination()) {
                return Err(denied());
            }
            return self.handle(stream, proof.route.source_pid, true, |peer| {
                proof.connect(peer)
            });
        }
        if rule.is_some() || (self.probe.is_none() && !cfg!(feature = "workbuddy-tls")) {
            return Err(denied());
        }
        let pid = source::client_pid(&stream)?;
        self.handle(stream, pid, false, |peer| {
            TcpStream::connect_timeout(&peer, Duration::from_secs(4))
        })
    }

    fn handle(
        &self,
        stream: TcpStream,
        pid: u32,
        wfp: bool,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
    ) -> io::Result<()> {
        let sender = Sender::acquire(pid, &self.target)?;
        let checked = stream.try_clone()?;
        let current = || {
            self.live.load(Ordering::Acquire)
                && sender.live()
                && (wfp || source::client_pid(&checked).is_ok_and(|p| p == sender.pid))
                && (self.probe.is_none()
                    || (self.review.host(), 443)
                        .to_socket_addrs()
                        .and_then(existing_route)
                        .is_ok())
        };
        let notify = |event: Event| {
            if source::same_session(sender.pid) {
                let _ = self.notice.try_send(event);
            }
        };
        let Some(trial) = &self.probe else {
            return self.review.serve(stream,connect,current,|event| {
                notify(event);
                let _ = writeln!(io::stdout().lock(),"{}",serde_json::json!({
                    "scope":"WorkBuddy","entry":if wfp {"wfp"} else {"hosts"},
                    "decision":event.verdict.label(),"location":event.location.label(),"protected":false
                }));
            });
        };
        let flow = getrandom::u64().map_err(|_| denied())?;
        let sequence = Cell::new(1u32);
        let emit = |phase: &str, data: serde_json::Value| {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "{}",
                serde_json::json!({
                    "scope":"WorkBuddy", "entry":"routed", "sender_pid":pid,
                    "flow":format!("{flow:016x}"), "request":sequence.get(),
                    "phase":phase, "elapsed_us":self.started.elapsed().as_micros(),
                    "result":data, "protected":false,
                    "external_requests":null, "external_application_bytes":null
                })
            )?;
            out.flush()
        };
        let record = |data| emit("before_release", data);
        let completed = |event: Event| {
            notify(event);
            let _ = emit(
                "completed",
                serde_json::json!({
                    "decision":event.verdict.label(),"location":event.location.label()
                }),
            );
            sequence.set(sequence.get() + 1);
        };
        self.review.serve_with_probe(
            stream,
            connect,
            current,
            completed,
            Some(Probe {
                trial,
                record: &record,
            }),
        )
    }
}

struct Workers {
    state: Arc<Session>,
    pending: Vec<(TcpStream, thread::JoinHandle<()>)>,
}
impl Drop for Workers {
    fn drop(&mut self) {
        self.state.live.store(false, Ordering::Release);
        for (socket, _) in &self.pending {
            let _ = socket.shutdown(Shutdown::Both);
        }
        for (_, worker) in self.pending.drain(..) {
            let _ = worker.join();
        }
    }
}

fn listen(
    listeners: &[TcpListener; 2],
    rules: Option<[u64; 2]>,
    state: Arc<Session>,
) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let _ = io::stdin().read_line(&mut String::new());
        let _ = tx.send(());
    })?;
    let mut workers = Workers {
        state,
        pending: Vec::new(),
    };
    println!(
        "仅审查本次匹配的 WorkBuddy 连接。退出后应用可能重试。请先关闭测试应用，再按回车结束。"
    );
    loop {
        let mut i = 0;
        while i < workers.pending.len() {
            if workers.pending[i].1.is_finished() {
                let (_, done) = workers.pending.swap_remove(i);
                done.join().map_err(|_| denied())?;
            } else {
                i += 1;
            }
        }
        for (index, listener) in listeners.iter().enumerate() {
            for _ in 0..16 {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                if workers.pending.len() >= 8 {
                    drop(stream);
                    continue;
                }
                let cancel = stream.try_clone()?;
                let state = workers.state.clone();
                let rule = rules.map(|ids| ids[index]);
                let worker = thread::Builder::new().spawn(move || {
                    if state.process(stream, rule).is_err() {
                        let _ = writeln!(
                            io::stdout().lock(),
                            "{{\"decision\":\"session_rejected\",\"protected\":false}}"
                        );
                    }
                })?;
                workers.pending.push((cancel, worker));
            }
        }
        if !matches!(
            rx.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return Ok(());
        }
    }
}

/// Only for a pre-authorized, already routed, dedicated model endpoint.
pub fn routed(profile: &Path) -> io::Result<()> {
    interactive()?;
    if !matches!(profile.components().next(), Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
    {
        return Err(denied());
    }
    let (host, origin) = HttpsReview::service_identity(profile).inspect_err(|_| {
        eprintln!("缺少有效的模型专用服务配置 service.json。未读取证书或策略，未启动监听。");
    })?;
    let target = Target::discover().map_err(|_| {
        eprintln!("找不到唯一且已核验签名的 WorkBuddy 运行版本。未启动监听。");
        denied()
    })?;
    println!(
        "只允许已获准的模型专用服务 {host}，目标为 {origin}。请确认使用独立空白测试任务和合成数据。"
    );
    println!("本入口不改网络设置。请确认已隔离其他业务与凭据，原客户端已信任测试入口。");
    confirm("ROUTED REVIEW", &host)?;
    (host.as_str(), 443)
        .to_socket_addrs()
        .and_then(existing_route)
        .inspect_err(|_| {
            eprintln!("预设服务尚未完全指向本机回环，未启动监听。");
        })?;
    let review = HttpsReview::load(profile).inspect_err(|_| {
        eprintln!("专用服务证书或本机策略不可用。未启动监听。");
    })?;
    if review.host() != host || review.destination() != origin {
        return Err(denied());
    }
    if !Target::discover().is_ok_and(|t| t.app_id == target.app_id) {
        return Err(denied());
    }
    let listeners = [
        bind((Ipv4Addr::LOCALHOST, 443).into())?,
        bind((Ipv6Addr::LOCALHOST, 443).into())?,
    ];
    let notice = crate::notice::start_as(false, false, "WorkBuddy").ok_or_else(denied)?;
    let probe = FirstHop::new()?;
    println!("入口已就绪，尚未证实接管。仅在空白测试任务中提交以下一次性问题。");
    println!("{}", probe.question());
    let state = Arc::new(Session {
        review,
        target,
        live: AtomicBool::new(true),
        notice,
        probe: Some(probe),
        started: Instant::now(),
    });
    listen(&listeners, None, state)
}

#[cfg(feature = "workbuddy-tls")]
pub fn run(profile: &Path, wfp: bool) -> io::Result<()> {
    interactive()?;
    let review = HttpsReview::load(profile)?;
    let target = Target::discover().map_err(|_| denied())?;
    let name = review.host().to_owned();
    println!(
        "测试范围为签名验证通过的 WorkBuddy 和 {name}，仅连接预设的 {}。不会安装证书或驱动。",
        review.destination()
    );
    if wfp {
        trial::driver_running()?;
        filters::dry_run(&target.app_id)?;
        println!("测试期间会临时阻断此版本 WorkBuddy 的非回环直连，其他用途的连接可能失败。");
        confirm("WFP REVIEW", &name)?;
    } else {
        println!(
            "临时映射会影响本机所有访问该域名的软件，其他应用会被拒绝。异常退出后需核对 hosts。"
        );
        confirm("HOSTS REVIEW", &name)?;
    }
    if !Target::discover().is_ok_and(|t| t.app_id == target.app_id) {
        return Err(denied());
    }
    let port = if wfp { 0 } else { 443 };
    let listeners = [
        bind((Ipv4Addr::LOCALHOST, port).into())?,
        bind((Ipv6Addr::LOCALHOST, port).into())?,
    ];
    let notice = crate::notice::start_as(false, false, "WorkBuddy").ok_or_else(denied)?;
    let state = Arc::new(Session {
        review,
        target,
        notice,
        probe: None,
        started: Instant::now(),
        live: AtomicBool::new(true),
    });
    if wfp {
        let engine = Engine::open().map_err(|e| io::Error::from_raw_os_error(e as i32))?;
        engine.register_trial()?;
        let rules = engine.bind_trial(&state.target, &listeners)?;
        listen(&listeners, Some(rules), state)
    } else {
        let mut lease = Lease::activate(system_file()?, &name)?;
        let result = (|| {
            let expected = lease.verify()?;
            let resolved: Vec<IpAddr> = (name.as_str(), 443)
                .to_socket_addrs()?
                .map(|a| a.ip())
                .collect();
            if resolved.is_empty() || !resolved.iter().all(|ip| expected.contains(ip)) {
                return Err(denied());
            }
            listen(&listeners, None, state)
        })();
        if let Err(e) = lease.restore() {
            eprintln!("未能确认撤销，本次映射需用 hosts-restore 核对。");
            return Err(e);
        }
        println!("临时 hosts 映射已撤销。");
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_route_accepts_only_the_bound_loopback_listeners() {
        let valid = ["127.0.0.1:443", "[::1]:443"];
        let check = |addresses: &[&str]| {
            existing_route(addresses.iter().map(|s| s.parse().unwrap())).is_ok()
        };
        assert!(check(&valid));
        assert!(check(&valid[..1]));
        assert!(!check(&[]));
        assert!(!check(&["127.0.0.1:443", "[2001:db8::1]:443"]));
        assert!(!check(&["192.0.2.1:443", "[::1]:443"]));
        assert!(!check(&["127.0.0.2:443"]));
        assert!(!check(&["127.0.0.1:9443"]));
    }
}
