//! Explicit lab-only cold start of the verified desktop binary. The dedicated
//! process is directed to an ephemeral loopback sink. Never accept a command
//! line containing a secret, an arbitrary target, a port or a process id.
use super::*;
use std::os::windows::io::{AsRawHandle,FromRawHandle,OwnedHandle};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
};
mod route;
mod samples;

struct Session(OwnedHandle);
impl Session {
    fn follow(launcher:&identity::Launcher,child:&Child)->io::Result<(Self,Distribution)>{
        let timeout=Instant::now()+Duration::from_secs(45);
        let mut root=None;
        while Instant::now()<timeout {
            crate::win_notice::pump();
            if root.is_none() && let Some(pid)=launcher.child(child.id()).map_err(|_|denied())? {
                // SAFETY: acquire only the right to wait. We never terminate
                // or attach a debugger to the user's desktop application.
                let raw=unsafe{OpenProcess(PROCESS_SYNCHRONIZE,0,pid)};
                if raw.is_null(){return Err(denied())}
                // SAFETY: the non-null handle is owned by this scope.
                let held=Self(unsafe{OwnedHandle::from_raw_handle(raw)});
                if !held.alive()? || launcher.child(child.id()).map_err(|_|denied())?!=Some(pid){
                    return Err(denied())
                }
                root=Some((pid,held));
            }
            if let Some((pid,held))=&root{
                if !held.alive()? {return Err(denied())}
                if let Ok((target,_))=Target::distribution()
                    && identity::running_runtime(&target).is_ok(){
                    let d=Distribution::load()?;
                    if d.root!=*pid || !d.current() || !held.alive()? {return Err(denied())}
                    return Ok((root.take().ok_or_else(denied)?.1,d))
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err(io::ErrorKind::TimedOut.into())
    }
    fn alive(&self)->io::Result<bool>{
        // SAFETY: the handle is valid for the entire zero-time wait.
        match unsafe{WaitForSingleObject(self.0.as_raw_handle(),0)}{
            WAIT_TIMEOUT=>Ok(true),
            WAIT_OBJECT_0=>Ok(false),
            _=>Err(denied())
        }
    }
}

// Even a burst during a trial may be background or login traffic. Retain
// attribution to a process class and a phase, never to a model message.
#[derive(Default)]
struct ProbeRun {
    phases: [route::ProbeCounts;2],
    after_copy: bool,
}
impl ProbeRun{
    fn total(&self)->u64{self.phases[0].total().saturating_add(self.phases[1].total())}
    fn record(&mut self,kind:&str,dest:&str)->u64{
        self.phases[usize::from(self.after_copy)].record(kind,dest)
    }
    fn export(&self)->serde_json::Value{
        let mut groups=Vec::new();
        for (which,phase) in self.phases.iter().enumerate(){
            for (kind,dest,n) in phase.rows(){
                groups.push(json!({"phase":if which==0{"startup"}else{"after_sample_copy"},"process":kind,"destination_class":dest,"count":n}));
            }
        }
        json!({"connections_seen":self.total(),"groups":groups,"inspected_body":false,"model_request_attributed":false,"tunnel_opened":false})
    }
}

pub fn check() -> io::Result<()> {
    let installed = Distribution::load()?;
    if !installed.current(){return Err(denied())}
    let unrelated = identity::belongs_to_desktop(
        &installed._desktop,
        std::process::id(),
        std::process::id(),
        &installed.node,
    );
    println!(
        "{}",
        json!({"desktop_signature":true,"worker_and_runtime_checked":true,
        "foreign_process_denied":!unrelated,"active_distribution":installed.version,"engine":installed.engine,
        "desktop_pid":installed.root,"desktop_runtime_bound":true,"version_override":false,
        "launcher_signature":true,"source":"running-desktop","transparent":false,"protected":false})
    );
    if unrelated {
        return Err(denied());
    }
    Ok(())
}

pub fn run(route_only: bool) -> io::Result<()> {
    if !identity::desktop_idle() {
        eprintln!("Desktop already running. This trial cannot attach to an existing process.");
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let launcher=identity::Launcher::installed().map_err(|_|denied())?;
    let listen = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listen.set_nonblocking(true)?;
    let path = format!("/desktop-{}/v1/chat/completions", nonce()?);
    let url = format!("http://{}{path}", listen.local_addr()?);
    let key = Zeroizing::new(format!("rgw-test-{}", nonce()?));
    let marker = format!("RGW-DESK-{}", &nonce()?[..12]);
    let mut policy = Policy::empty();
    let denied_phrase = format!("RGWDENY{}", &nonce()?[..8]);
    policy
        .register_phrase(&denied_phrase)
        .map_err(|_| denied())?;
    let questions = [
        format!("{marker} 仅心算 5821 加 3946，只回答 RGW-RESULT- 后接结果。不要调用工具。"),
        format!("{marker} 仅回答 OK。不要调用工具。 {denied_phrase}"),
        format!("{marker} 仅回答 OK。不要调用工具。"),
    ];
    let panel = samples::Panel::show(&questions, route_only).ok_or_else(denied)?;
    let mut receiver = Receiver::start()?;
    let mut previous = receiver.counts()?;
    let gateway = LocalReview {
        path: &path,
        marker: &marker,
        synthetic_key: &key,
        receiver: receiver.port,
        policy: &policy,
    };
    let notice = crate::notice::start_as(false, false, "WorkBuddy · 本机接入测试");
    if !identity::desktop_idle() {
        return Err(denied());
    }
    let mut cmd = Command::new(launcher.path());
    if route_only {
        // Only this fresh process and its children. Never set a machine/user
        // proxy. Do not replace the selected model or the default service URL.
        let address = format!("http://{}", listen.local_addr()?);
        cmd.env("HTTPS_PROXY", &address)
            .env("https_proxy", &address)
            .env("NO_PROXY", "localhost,127.0.0.1,[::1]")
            .env("no_proxy", "localhost,127.0.0.1,[::1]")
            .env("NODE_USE_ENV_PROXY", "1");
    } else {
        cmd.env("CODEBUDDY_BASE_URL", url)
            .env("CODEBUDDY_API_KEY", key.as_str());
    }
    let child = cmd
        .current_dir(launcher.path().parent().ok_or_else(denied)?)
        .env("CODEBUDDY_MAX_RETRIES", "0")
        .env("CODEBUDDY_MODEL_401_MAX_RETRIES", "0")
        .env("DISABLE_AUTOUPDATER", "1")
        .env("DISABLE_TELEMETRY", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let (session,d)=Session::follow(&launcher,&child)?;
    let desktop = d.root;
    if !d._desktop.matches_sender(desktop) {
        return Err(denied());
    }
    println!(
        "{}",
        json!({"status":"desktop-launched","desktop_pid":desktop,"receiver_pid":receiver.pid(),
        "launcher_verified":true,"version_override":false,"desktop":d.version,"engine":d.engine,
        "tag":marker,"only":"synthetic-test","upstream":if route_only{"none-connect-only"}else{"loopback-fixture"},"original_model_verified":false,"transparent":false})
    );
    io::stdout().flush()?;
    let start = Instant::now();
    let until = start + Duration::from_secs(2700);
    let mut probes = ProbeRun::default();
    let mut observed = 0;
    let mut allowed = 0;
    let mut blocked = 0;
    let mut mismatched = false;
    let mut expired = false;
    while session.alive()? {
        crate::win_notice::pump();
        if !expired && let Some(i)=panel.take_action(){
            if route_only{probes.after_copy=true;}
            println!("{}",json!({"event":"sample-copy-command","sample":i+1,"elapsed_ms":start.elapsed().as_millis(),"sent_verified":false}));
        }
        if !expired && Instant::now() > until {
            expired = true;
            for i in 0..3{panel.enable(i,false);}
            panel.status("本次试验到期，测试连接仍会失败。请在 WorkBuddy 的“关于”菜单中选择退出程序。");
            println!(
                "{}",
                json!({"status":"trial-expired","action":"exit-test-desktop"})
            );
        }
        let (socket, _) = match listen.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
                continue;
            }
            Err(e) => return Err(e),
        };
        if expired {
            continue;
        }
        let Ok(pid) = source::client_pid(&socket) else {
            if route_only{probes.record("unverified","incomplete");}
            continue;
        };
        let trusted = || session.alive().unwrap_or(false) && identity::belongs_to_desktop(&d._desktop, desktop, pid, &d.node);
        if !trusted() {
            if route_only{probes.record("unverified","incomplete");}
            if !mismatched {
                println!(
                    "{}",
                    json!({"status":"unverified-source-discarded","body_read":false})
                );
                mismatched = true;
            }
            continue;
        }
        if route_only {
            let Some(image)=identity::image_path(pid) else{
                probes.record("unverified","incomplete");continue;
            };
            let kind=if pid==desktop{"desktop"}else if image==d.node{"node"}else if identity::approved_path(&image){"desktop-child"}else{
                probes.record("unverified","incomplete"); continue
            };
            let dest = route::refuse(socket).unwrap_or("incomplete");
            let n=probes.record(kind,dest);
            if n.is_power_of_two(){
                println!(
                    "{}",
                    json!({"stage":"connect-only","pid":pid,"process":kind,"after_copy":probes.after_copy,
                    "destination_class":dest,"category_count":n,"elapsed_ms":start.elapsed().as_millis(),"inspected_body":false,"tunnel_opened":false})
                );
            }
            panel.status(&format!(
                "已观察 {} 次连接，未建立隧道。最近核验进程 {pid}，未读取正文。",probes.total()
            ));
            continue;
        }
        let check = socket.try_clone()?;
        let attempt = gateway.handle(socket, Witness::default(), || {
            trusted() && source::client_pid(&check).ok() == Some(pid) && Instant::now() < until
        });
        let after = receiver.counts()?;
        let delta = after.since(previous);
        previous = after;
        if !attempt.marker_received {
            panel.status("收到来自此测试进程的连接，但未匹配测试题或指定的请求格式。未转发。");
            if delta != Counts::default() {
                return Err(denied());
            }
            println!(
                "{}",
                json!({"status":"unmatched-test-envelope","pid_bound":true,"framing_and_key_checked":attempt.body_bytes>0,"forwarded":false})
            );
            continue;
        }
        let e = attempt.event;
        let s = attempt.stats;
        observed += 1;
        if e.verdict == Verdict::Sent
            && delta.requests == 1
            && delta.bytes > attempt.body_bytes as u64
        {
            allowed += 1;
            panel.enable(1,true);
        } else if matches!(
            e.verdict,
            Verdict::Credential | Verdict::Privacy | Verdict::Document
        ) && delta == Counts::default()
        {
            blocked += 1;
            panel.enable(2,true);
        }
        if e.verdict != Verdict::Sent
            && let Some(tx) = &notice
        {
            let _ = tx.try_send(e);
        }
        panel.status(&format!(
            "收到 {} 字节，{} 条消息，判定 {}，本机接收端新增 {} 字节。",
            attempt.body_bytes,
            s.messages,
            e.verdict.label(),
            delta.bytes
        ));
        println!(
            "{}",
            json!({"status":"desktop-test-request","agent_pid":pid,"pid_bound":true,"test_tag_matched":true,
            "marker_in_user":s.marker_in_user,"body_bytes":attempt.body_bytes,"messages":s.messages,"user_blocks":s.user_blocks,
            "context_bytes":s.context_bytes,"system_bytes":s.system_bytes,"tool_results":s.tool_results,
            "verdict":e.verdict.label(),"location":e.location.label(),"upstream_requests":delta.requests,"upstream_connections":delta.connections,
            "upstream_bytes":delta.bytes,"original_model_verified":false})
        );
        io::stdout().flush()?;
    }
    println!(
        "{}",
        json!({"status":"desktop-exited","observed":observed,"local_allowed":allowed,
        "local_risk_denied":blocked,"original_model_verified":false,"transparent":false})
    );
    if route_only {
        println!(
            "{}",
            json!({"route_attempts":probes.total(),"breakdown":probes.export(),"protected":false,"content_verified":false})
        );
        return Ok(());
    }
    if allowed == 0 || blocked == 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn startup_burst_does_not_hide_later_activity_or_suggest_a_message(){
        let mut p=ProbeRun::default();
        for _ in 0..80{ p.record("desktop","www.workbuddy.cn"); }
        p.after_copy=true;
        p.record("node","www.workbuddy.cn");
        p.record("desktop","www.workbuddy.cn");
        let report=p.export();
        assert_eq!(report["connections_seen"],82);
        assert_eq!(report["groups"][0]["count"],80);
        assert_eq!(report["groups"][0]["phase"],"startup");
        assert_eq!(report["groups"][1]["phase"],"after_sample_copy");
        assert_eq!(report["groups"][2]["process"],"node");
        assert_eq!(report["groups"][2]["count"],1);
        assert_eq!(report["inspected_body"],false);
        assert_eq!(report["model_request_attributed"],false);
    }
}
