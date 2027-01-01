//! Resolve only the exact client four-tuple of an accepted loopback socket.
//! No packet capture. Drop and clear the transient IP Helper buffer.
use super::*;
use std::{
    io::{BufRead, BufReader, IsTerminal},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
    System::RemoteDesktop::ProcessIdToSessionId,
};
use zeroize::Zeroizing;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub(super) fn same_session(pid: u32) -> bool {
    let mut caller = 0;
    let mut sender = 0;
    // SAFETY: both output pointers refer to live local DWORDs.
    unsafe {
        ProcessIdToSessionId(std::process::id(), &mut caller) != 0
            && ProcessIdToSessionId(pid, &mut sender) != 0
            && caller == sender
    }
}

fn table(family: u16) -> io::Result<Zeroizing<Vec<u32>>> {
    let mut bytes = 0u32;
    for _ in 0..4 {
        if bytes > 16 * 1024 * 1024 {
            return Err(denied());
        }
        let mut words = Zeroizing::new(vec![0u32; (bytes as usize).div_ceil(4)]);
        let out = if words.is_empty() {
            null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        // SAFETY: IP Helper requires an aligned DWORD table and its length
        // in bytes. It returns the new required length if another socket opens.
        let status = unsafe {
            GetExtendedTcpTable(
                out,
                &mut bytes,
                0,
                u32::from(family),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if status == 0 && bytes >= 4 && bytes as usize <= words.len() * 4 {
            return Ok(words);
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Err(denied());
        }
    }
    Err(denied())
}

pub(super) fn client_pid(socket: &TcpStream) -> io::Result<u32> {
    let from = socket.peer_addr()?;
    let to = socket.local_addr()?;
    if !from.ip().is_loopback()
        || !to.ip().is_loopback()
        || from.is_ipv4() != to.is_ipv4()
        || from == to
    {
        return Err(denied());
    }
    let words = table(if from.is_ipv4() { AF_INET } else { AF_INET6 })?;
    let len = words[0] as usize;
    let row_size = if from.is_ipv4() {
        size_of::<MIB_TCPROW_OWNER_PID>()
    } else {
        size_of::<MIB_TCP6ROW_OWNER_PID>()
    };
    if len > (words.len() - 1) * 4 / row_size {
        return Err(denied());
    }
    let rows = words[1..].as_ptr();
    let mut owner = None;
    for i in 0..len {
        // SAFETY: the checked row count fits in the allocation. Both native
        // layouts consist entirely of integer fields, with no embedded pointers.
        let (local, remote, pid, state) = unsafe {
            if from.is_ipv4() {
                let r = rows.cast::<MIB_TCPROW_OWNER_PID>().add(i).read_unaligned();
                (
                    SocketAddr::from((
                        r.dwLocalAddr.to_ne_bytes(),
                        u16::from_be(r.dwLocalPort as u16),
                    )),
                    SocketAddr::from((
                        r.dwRemoteAddr.to_ne_bytes(),
                        u16::from_be(r.dwRemotePort as u16),
                    )),
                    r.dwOwningPid,
                    r.dwState,
                )
            } else {
                let r = rows.cast::<MIB_TCP6ROW_OWNER_PID>().add(i).read_unaligned();
                if r.dwLocalScopeId != 0 || r.dwRemoteScopeId != 0 {
                    continue;
                }
                (
                    SocketAddr::from((r.ucLocalAddr, u16::from_be(r.dwLocalPort as u16))),
                    SocketAddr::from((r.ucRemoteAddr, u16::from_be(r.dwRemotePort as u16))),
                    r.dwOwningPid,
                    r.dwState,
                )
            }
        };
        if local == from
            && remote == to
            && (pid == 0 || state != MIB_TCP_STATE_ESTAB as u32 || owner.replace(pid).is_some())
        {
            return Err(denied());
        }
    }
    owner.filter(|&pid| same_session(pid)).ok_or_else(denied)
}

/// Negative-control helper. Only accepts two fresh local connections and
/// never reads anything from them. The parent and child have different PIDs.
pub fn pair_child() -> io::Result<()> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(denied());
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let expected = line.trim().parse::<u32>().map_err(|_| denied())?;
    if expected == std::process::id() || expected == 0 {
        return Err(denied());
    }
    for ip in [
        std::net::IpAddr::from(Ipv4Addr::LOCALHOST),
        Ipv6Addr::LOCALHOST.into(),
    ] {
        let socket = TcpListener::bind((ip, 0))?;
        socket.set_nonblocking(true)?;
        println!("{}", socket.local_addr()?.port());
        io::stdout().flush()?;
        let start = std::time::Instant::now();
        let accepted = loop {
            match socket.accept() {
                Ok((s, _)) => break s,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(4) =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        };
        let pid = client_pid(&accepted)?;
        if pid != expected
            || super::identity::approved_path(&super::identity::image_path(pid).ok_or_else(denied)?)
        {
            return Err(denied());
        }
        println!("ok");
        io::stdout().flush()?;
    }
    Ok(())
}

pub fn pair_check() -> io::Result<()> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("__source-pair")
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let verify = (|| {
        let mut out = BufReader::new(child.stdout.take().ok_or_else(denied)?);
        let mut input = child.stdin.take().ok_or_else(denied)?;
        writeln!(input, "{}", std::process::id())?;
        input.flush()?;
        for ip in [
            std::net::IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let mut port = String::new();
            out.read_line(&mut port)?;
            let port = port.trim().parse::<u16>().map_err(|_| denied())?;
            if port < 1024 {
                return Err(denied());
            }
            let _socket = TcpStream::connect_timeout(&(ip, port).into(), Duration::from_secs(2))?;
            let mut result = String::new();
            out.read_line(&mut result)?;
            if result.trim() != "ok" {
                return Err(denied());
            }
        }
        Ok(())
    })();
    if verify.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    verify?;
    if !status.success() {
        return Err(denied());
    }
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({
            "mode":"loopback_source","ipv4":true,"ipv6":true,"foreign_image_rejected":true,
            "protected":false,"filters_applied":0
        })
    )
}
