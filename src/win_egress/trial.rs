//! Feature-gated, block-only integration trial. This unit is absent from the
//! read-only release. It cannot install/start a driver, inspect TLS, read
//! application bytes or send anything to a remote endpoint.
use super::*;
use std::{
    io::IsTerminal,
    net::{Ipv4Addr, Ipv6Addr, Shutdown, TcpListener},
    sync::mpsc,
    time::Duration,
};
use windows_sys::Win32::System::Services::*;

fn check_status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(super) fn driver_running() -> io::Result<()> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: local read-only service handles. Never request start, stop or
    // configuration rights. A user-supplied service name is not accepted.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = OpenServiceW(scm, windows_sys::w!("RustGatewayWfp"), SERVICE_QUERY_STATUS);
        let result = if service.is_null() {
            Err(io::Error::last_os_error())
        } else {
            let result = if QueryServiceStatus(service, &mut status) == 0 {
                Err(io::Error::last_os_error())
            } else if status.dwServiceType != SERVICE_KERNEL_DRIVER
                || status.dwCurrentState != SERVICE_RUNNING
            {
                Err(io::ErrorKind::NotConnected.into())
            } else {
                Ok(())
            };
            CloseServiceHandle(service);
            result
        };
        CloseServiceHandle(scm);
        result
    }
}

struct Pending<'a>(&'a Engine, bool);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        // SAFETY: only a transaction started by this instance is aborted.
        if self.1 {
            unsafe {
                FwpmTransactionAbort0(self.0.0);
            }
        }
    }
}
impl Engine {
    fn transaction<T>(&self, build: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        // SAFETY: same-thread synchronous BFE transaction, dynamic session.
        check_status(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        let mut pending = Pending(self, true);
        let value = build()?;
        check_status(unsafe { FwpmTransactionCommit0(self.0) })?;
        pending.1 = false;
        Ok(value)
    }
    pub(super) fn register_trial(&self) -> io::Result<()> {
        self.validate_layers()?;
        self.transaction(|| {
            let mut name: Vec<u16> = "RustGateway WorkBuddy scoped trial\0"
                .encode_utf16()
                .collect();
            let display = FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            };
            let mut provider = FWPM_PROVIDER0 {
                providerKey: PROVIDER,
                displayData: display,
                ..Default::default()
            };
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: filters::SUBLAYER,
                providerKey: &mut provider.providerKey,
                displayData: display,
                weight: 0x7000,
                ..Default::default()
            };
            // SAFETY: all pointers reference stack data or the live name. BFE
            // copies each object synchronously. Existing keys are never reused.
            unsafe {
                check_status(FwpmProviderAdd0(self.0, &provider, null_mut()))?;
                check_status(FwpmSubLayerAdd0(self.0, &sublayer, null_mut()))?;
                for family in filters::FAMILIES {
                    let callout = FWPM_CALLOUT0 {
                        calloutKey: family.key,
                        displayData: display,
                        providerKey: &mut provider.providerKey,
                        applicableLayer: family.redirect,
                        ..Default::default()
                    };
                    check_status(FwpmCalloutAdd0(self.0, &callout, null_mut(), null_mut()))?;
                }
            }
            Ok(())
        })?;
        if !self
            .ready()
            .map_err(|c| io::Error::from_raw_os_error(c as i32))?
        {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }
    pub(super) fn bind_trial(
        &self,
        target: &Target,
        listeners: &[TcpListener; 2],
    ) -> io::Result<[u64; 2]> {
        self.transaction(|| {
            let mut rules = [0u64; 2];
            for (index, family) in filters::FAMILIES.iter().enumerate() {
                let local = listeners[index].local_addr()?;
                if !local.ip().is_loopback() || (family.af == 2) != local.is_ipv4() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                filters::visit(&target.app_id, *family, local.port(), |filter| {
                    let mut id = 0u64;
                    // SAFETY: visit keeps the AppId and all nested pointers
                    // valid up to and including this call.
                    check_status(unsafe { FwpmFilterAdd0(self.0, filter, null_mut(), &mut id) })?;
                    if id == 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if filter.action.r#type == FWP_ACTION_CALLOUT_TERMINATING {
                        rules[index] = id;
                    }
                    Ok(())
                })?;
            }
            if rules.contains(&0) || rules[0] == rules[1] {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(rules)
        })
    }
}

pub fn run_trial() -> io::Result<()> {
    // A pipe or a detached service must never switch network policy.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    driver_running()?;
    let target = Target::discover().map_err(|_| io::ErrorKind::PermissionDenied)?;
    filters::dry_run(&target.app_id)?;
    let listeners = [
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?,
    ];
    for listener in &listeners {
        listener.set_nonblocking(true)?;
    }
    // Engine is dropped before listeners and Target. All objects are dynamic,
    // and the four data-path filters are committed together or not at all.
    let engine = Engine::open().map_err(|c| io::Error::from_raw_os_error(c as i32))?;
    engine.validate_layers()?;
    println!("仅用于已获准的接管测试。将暂时阻断此版本 WorkBuddy 的非回环直连，不读取正文。");
    println!(
        "停止测试会撤销临时规则，应用可能重试。输入 BLOCK WORKBUDDY 后回车开始，其余输入退出。"
    );
    let mut confirmation = String::new();
    io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim_end() != "BLOCK WORKBUDDY" {
        return Err(io::ErrorKind::Interrupted.into());
    }
    engine.register_trial()?;
    if !engine
        .ready()
        .map_err(|c| io::Error::from_raw_os_error(c as i32))?
        || !Target::discover().is_ok_and(|t| t.app_id == target.app_id)
    {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let (tx, rx) = mpsc::channel();
    let rules = engine.bind_trial(&target, &listeners)?;
    println!("仅验证连接接管。未开启正文审查。结束测试前先退出 WorkBuddy，再按回车撤销临时规则。");
    std::thread::Builder::new().spawn(move || {
        let _ = io::stdin().read_line(&mut String::new());
        let _ = tx.send(());
    })?;
    loop {
        for (index, listener) in listeners.iter().enumerate() {
            for _ in 0..32 {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                let valid = admission::admit(&stream, rules[index])
                    .is_ok_and(|r| target.matches_sender(r.source_pid));
                // End every connection, including a valid handoff. Valid
                // transport provenance gives NO permission to release data.
                let _ = stream.shutdown(Shutdown::Both);
                drop(stream);
                let event = serde_json::json!({"family":if index==0{"ipv4"}else{"ipv6"},
                    "verified_redirect":valid,"decision":"connection_closed","protected":false});
                writeln!(io::stdout().lock(), "{event}")?;
            }
        }
        if !matches!(
            rx.recv_timeout(Duration::from_millis(25)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
    drop(engine);
    Ok(())
}
