//! Match the client side of a single accepted connection. No packet capture,
//! polling, process lists, network names, or path lookups on recipe input.
use std::ffi::OsString;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, TcpStream};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::{io, path::Path, ptr};

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_CLOSING, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE,
    TCP_TABLE_OWNER_MODULE_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_STATISTICS,
    TOKEN_USER, TokenSessionId, TokenStatistics, TokenUser,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSActive, WTSConnectState, WTSDisconnected,
    WTSFreeMemory, WTSQuerySessionInformationW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
    WaitForSingleObject,
};
use zeroize::Zeroizing;

pub struct Peer {
    link: Link,
    process: OwnedHandle,
    image: OsString,
}

/// One request's origin for its original session's private unread queue only.
/// It grants no permission to write to a socket or display a notification.
///
/// ```compile_fail
/// fn reuse(origin: rustgateway_peer::RejectionOrigin<'_>) {
///     origin.confirm();
///     origin.confirm();
/// }
/// ```
///
/// ```compile_fail
/// fn require_send<T: Send>() {}
/// require_send::<rustgateway_peer::RejectionOrigin<'static>>();
/// ```
pub struct RejectionOrigin<'a> {
    peer: &'a Peer,
    socket: &'a TcpStream,
    image: &'a Path,
    original: Logon,
    created: u64,
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl RejectionOrigin<'_> {
    /// Consume after a risk rejection. Missing ownership evidence, including a
    /// vanished TCP row, is never treated as proof of a normal disconnect.
    #[must_use]
    pub fn confirm(self) -> bool {
        let process = self.peer.process.as_raw_handle();
        if Link::lookup_for(self.socket, LinkUse::Rejection).as_ref() != Some(&self.peer.link)
            || creation_time(process) != Some(self.created)
            || process_image(process).as_deref() != Some(self.image.as_os_str())
        {
            return false;
        }
        let (Some(gateway), Some(caller)) = (Logon::current(), Logon::read(process)) else {
            return false;
        };
        let state = session_state(self.original.session);
        self.original.owns_rejection(&gateway, &caller, state)
            // SAFETY: the borrowed peer pins the original process handle.
            && unsafe { WaitForSingleObject(process, 0) == WAIT_TIMEOUT }
    }
}

impl Peer {
    /// Capture only after receiving and authorizing one complete submission.
    /// A closing connection or inactive session cannot create new evidence.
    pub fn capture_rejection_origin<'a>(
        &'a self,
        socket: &'a TcpStream,
        image: &'a Path,
    ) -> Option<RejectionOrigin<'a>> {
        let process = self.process.as_raw_handle();
        let original = Logon::current()?;
        let created = creation_time(process)?;
        if created == 0
            || created > self.link.bound
            || !original.matches(&Logon::read(process)?)
            || !self.allows(socket, image)
        {
            return None;
        }
        Some(RejectionOrigin {
            peer: self,
            socket,
            image,
            original,
            created,
            local: std::marker::PhantomData,
        })
    }

    pub fn identify(socket: &TcpStream) -> io::Result<Self> {
        Self::lookup(socket).ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn lookup(socket: &TcpStream) -> Option<Self> {
        let link = Link::lookup(socket)?;
        let process = link.open_process()?;
        let image = process_image(process.as_raw_handle())?;
        let peer = Self {
            link,
            process,
            image,
        };
        peer.allows(socket, Path::new(&peer.image)).then_some(peer)
    }

    pub fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
        let process = self.process.as_raw_handle();
        // Exact OS string comparison rejects aliases without opening an arbitrary
        // recipe path (including a potential network filesystem).
        image.is_absolute()
            && image.as_os_str() == self.image
            && same_active_logon(process) == Some(true)
            && Link::lookup(socket).as_ref() == Some(&self.link)
            // SAFETY: the owned process handle remains alive for this call.
            && unsafe { WaitForSingleObject(process, 0) == WAIT_TIMEOUT }
    }
}

#[derive(PartialEq, Eq)]
struct Link {
    client: u16,
    gateway: u16,
    pid: u32,
    bound: u64,
}

#[derive(Clone, Copy)]
enum LinkUse {
    Live,
    Rejection,
}

impl LinkUse {
    fn accepts(self, state: u32) -> bool {
        state == MIB_TCP_STATE_ESTAB as u32
            || matches!(self, Self::Rejection)
                && matches!(
                    state as i32,
                    MIB_TCP_STATE_FIN_WAIT1 | MIB_TCP_STATE_FIN_WAIT2 | MIB_TCP_STATE_CLOSING
                )
    }
}

impl Link {
    fn open_process(&self) -> Option<OwnedHandle> {
        // SAFETY: successful OpenProcess returns an owned, non-inheritable handle.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                self.pid,
            )
        };
        if raw.is_null() {
            return None;
        }
        // SAFETY: transfer the one successful open to an RAII handle exactly once.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        // A process born after the bind cannot own this connection, even with
        // the same PID. Keep this process object pinned until the decision ends.
        let created = creation_time(raw)?;
        (created != 0 && created <= self.bound).then_some(process)
    }

    fn lookup(socket: &TcpStream) -> Option<Self> {
        Self::lookup_for(socket, LinkUse::Live)
    }

    fn lookup_for(socket: &TcpStream, purpose: LinkUse) -> Option<Self> {
        let client = socket.peer_addr().ok()?;
        let gateway = socket.local_addr().ok()?;
        if client.ip() != Ipv4Addr::LOCALHOST
            || gateway.ip() != Ipv4Addr::LOCALHOST
            || client == gateway
        {
            return None;
        }
        Self::query_table(client.port(), gateway.port(), purpose, |buffer, bytes| {
            // SAFETY: the caller supplies a u64-aligned buffer of at least
            // *bytes writable bytes. No data is kept between checks.
            unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    bytes,
                    0,
                    AF_INET.into(),
                    TCP_TABLE_OWNER_MODULE_CONNECTIONS,
                    0,
                )
            }
        })
    }

    fn query_table(
        client: u16,
        gateway: u16,
        purpose: LinkUse,
        mut query: impl FnMut(&mut [u64], &mut u32) -> u32,
    ) -> Option<Self> {
        // Windows IP Helper exposes a table rather than an individual owner.
        // Look at endpoints only to find the exact reverse tuple. Wipe the
        // bounded temporary metadata on every return, including resize/failure.
        // Start with a small buffer instead of querying the whole table twice
        // on every authorization. Size is a hint, never an owner cache.
        // Leave room for short-lived connections in a busy session. Eight
        // workers reserve 2 MiB in total before any bounded resize.
        let mut bytes = 256 * 1024;
        for _ in 0..3 {
            if bytes > 16 * 1024 * 1024 {
                return None;
            }
            let requested = bytes;
            let mut buffer = Zeroizing::new(vec![0u64; (bytes as usize).div_ceil(8)]);
            let status = query(&mut buffer, &mut bytes);
            let data = buffer.as_ptr();
            if status == ERROR_INSUFFICIENT_BUFFER {
                if bytes <= requested {
                    return None;
                }
                continue;
            }
            let offset = offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);
            let size = bytes as usize;
            if status != ERROR_SUCCESS || bytes > requested || size < offset {
                return None;
            }
            // SAFETY: the table header is present. SDK layout determines the
            // first row, including any padding after the 32-bit count.
            let count = unsafe { data.cast::<u32>().read() } as usize;
            if count > (size - offset) / size_of::<MIB_TCPROW_OWNER_MODULE>() {
                return None;
            }
            // SAFETY: count is bounded by the validated aligned buffer above.
            let rows = unsafe { std::slice::from_raw_parts(data.byte_add(offset).cast(), count) };
            return Self::unique(rows, client, gateway, purpose);
        }
        None
    }

    fn unique(
        rows: &[MIB_TCPROW_OWNER_MODULE],
        client: u16,
        gateway: u16,
        purpose: LinkUse,
    ) -> Option<Self> {
        let loopback = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        let mut matching = rows.iter().filter(|row| {
            row.dwLocalAddr == loopback
                && row.dwRemoteAddr == loopback
                && row.dwLocalPort as u16 == client.to_be()
                && row.dwRemotePort as u16 == gateway.to_be()
        });
        let row = matching.next()?;
        if matching.next().is_some()
            || !purpose.accepts(row.dwState)
            || row.dwOwningPid == 0
            || row.liCreateTimestamp <= 0
        {
            return None;
        }
        Some(Self {
            client,
            gateway,
            pid: row.dwOwningPid,
            bound: row.liCreateTimestamp as u64,
        })
    }
}

fn creation_time(process: HANDLE) -> Option<u64> {
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: all four outputs are distinct writable FILETIME values.
    let ok = unsafe { GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user) };
    (ok != 0)
        .then_some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn process_image(process: HANDLE) -> Option<OsString> {
    let mut name = vec![0u16; 32_768];
    let mut length = name.len() as u32;
    // SAFETY: length is the writable capacity in UTF-16 code units.
    if unsafe { QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut length) } == 0 {
        return None;
    }
    Some(OsString::from_wide(name.get(..length as usize)?))
}

#[repr(C)]
#[derive(Default)]
struct User {
    token: TOKEN_USER,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
}

// TOKEN_USER contains a pointer into its own storage. Box it before the query
// so that moving this structure can never invalidate the SID used by EqualSid.
struct Logon {
    user: Box<User>,
    session: u32,
    stats: TOKEN_STATISTICS,
}

impl Logon {
    fn current() -> Option<Self> {
        // SAFETY: this process pseudo-handle is borrowed and never closed.
        Self::read(unsafe { GetCurrentProcess() })
    }

    fn owns_rejection(&self, gateway: &Self, caller: &Self, state: Option<i32>) -> bool {
        self.matches(gateway)
            && self.matches(caller)
            && (state == Some(WTSActive) || state == Some(WTSDisconnected))
    }
    fn matches(&self, other: &Self) -> bool {
        let a = self.stats.AuthenticationId;
        let b = other.stats.AuthenticationId;
        self.session == other.session
            && (a.HighPart != 0 || a.LowPart != 0)
            && a.HighPart == b.HighPart
            && a.LowPart == b.LowPart
            // SAFETY: both TOKEN_USER buffers are alive and came from the OS.
            && unsafe { EqualSid(self.user.token.User.Sid, other.user.token.User.Sid) != 0 }
    }

    fn read(process: HANDLE) -> Option<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: output points to a writable handle, inherited rights are not requested.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 || raw.is_null() {
            return None;
        }
        // SAFETY: a successful token query granted one owned handle.
        let _token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut user = Box::<User>::default();
        let mut session = 0u32;
        let mut stats = TOKEN_STATISTICS::default();
        let mut returned = 0;
        // SAFETY: each output is the SDK type corresponding to its class. The
        // variable-length SID has room up to the Windows maximum in User.
        let ok = unsafe {
            GetTokenInformation(
                raw,
                TokenUser,
                ptr::from_mut(user.as_mut()).cast(),
                size_of::<User>() as u32,
                &mut returned,
            ) != 0
                && GetTokenInformation(
                    raw,
                    TokenSessionId,
                    ptr::from_mut(&mut session).cast(),
                    size_of::<u32>() as u32,
                    &mut returned,
                ) != 0
                && GetTokenInformation(
                    raw,
                    TokenStatistics,
                    ptr::from_mut(&mut stats).cast(),
                    size_of::<TOKEN_STATISTICS>() as u32,
                    &mut returned,
                ) != 0
        };
        (ok && !user.token.User.Sid.is_null()).then_some(Self {
            user,
            session,
            stats,
        })
    }
}

fn same_active_logon(process: HANDLE) -> Option<bool> {
    let gateway = Logon::current()?;
    let caller = Logon::read(process)?;
    Some(gateway.matches(&caller) && active(gateway.session))
}

fn active(session: u32) -> bool {
    session_state(session) == Some(WTSActive)
}

fn session_state(session: u32) -> Option<i32> {
    if session == 0 || session == WTS_CURRENT_SESSION {
        return None;
    }
    let mut state = ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: query a local session only. Successful WTS output is freed once.
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            WTSConnectState,
            &mut state,
            &mut bytes,
        ) == 0
            || state.is_null()
        {
            return None;
        }
        let observed =
            (bytes as usize == size_of::<i32>()).then(|| state.cast::<i32>().read_unaligned());
        WTSFreeMemory(state.cast());
        observed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_created_after_the_connection_cannot_inherit_a_reused_pid() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut link = Link::lookup(&socket).unwrap();
        assert!(link.open_process().is_some());
        // Synthetic stale bind with a currently live process ID. This does not
        // force the OS to recycle a PID or claim that it happened in this run.
        link.bound = 1;
        assert!(link.open_process().is_none());
    }

    fn synthetic(sub_authority: u32) -> Logon {
        // S-1-5-{sub_authority}: one sub-authority and an NT authority.
        let mut user = Box::<User>::default();
        user.sid[0] = u32::from_ne_bytes([1, 1, 0, 0]);
        user.sid[1] = u32::from_ne_bytes([0, 0, 0, 5]);
        user.sid[2] = sub_authority;
        user.token.User.Sid = user.sid.as_mut_ptr().cast();
        let mut stats = TOKEN_STATISTICS::default();
        stats.AuthenticationId.LowPart = 7;
        Logon {
            user,
            session: 1,
            stats,
        }
    }

    #[test]
    fn matching_identity_requires_sid_logon_and_session() {
        let gateway = synthetic(18);
        let mut caller = synthetic(18);
        assert!(gateway.matches(&caller));
        assert!(!gateway.matches(&synthetic(7)));
        caller.session = 2;
        assert!(!gateway.matches(&caller));
        caller.session = 1;
        caller.stats.AuthenticationId.HighPart = 1;
        assert!(!gateway.matches(&caller));
        caller.stats.AuthenticationId.HighPart = 0;
        caller.stats.AuthenticationId.LowPart = 0;
        assert!(!gateway.matches(&caller));
        assert!(
            !caller.matches(&caller),
            "unknown logon cannot authorize itself"
        );
    }

    #[test]
    fn rejection_requires_the_original_user_logon_and_session() {
        use windows_sys::Win32::System::RemoteDesktop::{WTSConnected, WTSReset};
        let original = synthetic(18);
        let gateway = synthetic(18);
        let mut caller = synthetic(18);
        assert!(original.owns_rejection(&gateway, &caller, Some(WTSActive)));
        assert!(original.owns_rejection(&gateway, &caller, Some(WTSDisconnected)));
        for unknown in [None, Some(WTSConnected), Some(WTSReset), Some(-1)] {
            assert!(!original.owns_rejection(&gateway, &caller, unknown));
        }
        assert!(!original.owns_rejection(&synthetic(7), &caller, Some(WTSDisconnected)));
        assert!(!original.owns_rejection(&gateway, &synthetic(7), Some(WTSDisconnected)));
        caller.session += 1;
        assert!(!original.owns_rejection(&gateway, &caller, Some(WTSDisconnected)));
        caller.session = 1;
        caller.stats.AuthenticationId.LowPart += 1;
        assert!(!original.owns_rejection(&gateway, &caller, Some(WTSDisconnected)));
        assert!(!original.owns_rejection(&caller, &caller, Some(WTSActive)));
    }

    #[test]
    fn only_a_verified_closing_row_can_extend_an_existing_rejection() {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_TIME_WAIT,
        };
        let row = MIB_TCPROW_OWNER_MODULE {
            dwState: MIB_TCP_STATE_FIN_WAIT1 as u32,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: 1025_u16.to_be().into(),
            dwRemoteAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwRemotePort: 5000_u16.to_be().into(),
            dwOwningPid: 25,
            liCreateTimestamp: 10,
            ..Default::default()
        };
        let prior = Link {
            client: 1025,
            gateway: 5000,
            pid: 25,
            bound: 10,
        };
        let confirms = |rows: &[_]| {
            Link::unique(rows, 1025, 5000, LinkUse::Rejection).as_ref() == Some(&prior)
        };
        for state in [
            MIB_TCP_STATE_FIN_WAIT1,
            MIB_TCP_STATE_FIN_WAIT2,
            MIB_TCP_STATE_CLOSING,
        ] {
            let closing = MIB_TCPROW_OWNER_MODULE {
                dwState: state as u32,
                ..row
            };
            assert!(confirms(&[closing]));
            assert!(Link::unique(&[closing], 1025, 5000, LinkUse::Live).is_none());
        }
        for state in [
            MIB_TCP_STATE_CLOSED,
            MIB_TCP_STATE_TIME_WAIT,
            MIB_TCP_STATE_CLOSE_WAIT,
            -1,
        ] {
            assert!(!confirms(&[MIB_TCPROW_OWNER_MODULE {
                dwState: state as u32,
                ..row
            }]));
        }
        assert!(!confirms(&[]));
        assert!(!confirms(&[row, row]));
        assert!(!confirms(&[MIB_TCPROW_OWNER_MODULE {
            dwOwningPid: 26,
            ..row
        }]));
        assert!(!confirms(&[MIB_TCPROW_OWNER_MODULE {
            liCreateTimestamp: 11,
            ..row
        }]));
        assert!(Link::query_table(1025, 5000, LinkUse::Rejection, |_, _| 5).is_none());
    }

    #[test]
    fn a_session_placeholder_is_not_a_verified_interactive_session() {
        // WTS treats -1 as "use whatever session is current" on this machine.
        assert!(!active(u32::MAX));
        assert!(!active(0));
    }

    #[test]
    fn table_lookup_avoids_a_sizing_call_and_wipes_stale_rows_on_retry() {
        let mut calls = 0;
        let mut needs = 0;
        let result = Link::query_table(1025, 5000, LinkUse::Live, |buffer, bytes| {
            calls += 1;
            assert!(!buffer.is_empty());
            assert!(buffer.iter().all(|n| *n == 0));
            if calls == 1 {
                needs = *bytes + 1024;
                buffer.fill(u64::MAX);
                *bytes = needs;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            assert!(*bytes >= needs);
            // A claimed row count that exceeds the buffer is untrusted.
            buffer[0] = u64::MAX;
            ERROR_SUCCESS
        });
        assert_eq!(calls, 2);
        assert!(result.is_none());
    }

    #[test]
    fn table_lookup_bounds_retries_and_rejects_untrusted_sizes() {
        for requested in [0, 32, u32::MAX] {
            let mut calls = 0;
            let result = Link::query_table(1025, 5000, LinkUse::Live, |_, bytes| {
                calls += 1;
                *bytes = requested;
                ERROR_INSUFFICIENT_BUFFER
            });
            assert_eq!(calls, 1);
            assert!(result.is_none());
        }
        let mut calls = 0;
        let result = Link::query_table(1025, 5000, LinkUse::Live, |_, bytes| {
            calls += 1;
            *bytes += 1;
            ERROR_INSUFFICIENT_BUFFER
        });
        assert_eq!(calls, 3);
        assert!(result.is_none());
    }

    #[test]
    fn missing_or_ambiguous_owner_never_grants_a_pid() {
        let row = MIB_TCPROW_OWNER_MODULE {
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: 1025_u16.to_be().into(),
            dwRemoteAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwRemotePort: 5000_u16.to_be().into(),
            dwOwningPid: 25,
            liCreateTimestamp: 10,
            ..Default::default()
        };
        let resolve =
            |rows: &[_]| Link::unique(rows, 1025, 5000, LinkUse::Live).map(|link| link.pid);
        assert_eq!(resolve(&[row]), Some(25));
        assert_eq!(resolve(&[]), None);
        assert_eq!(resolve(&[row, row]), None);
        for unrelated in [
            MIB_TCPROW_OWNER_MODULE {
                dwLocalAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_MODULE {
                dwRemoteAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_MODULE {
                dwLocalPort: 0,
                ..row
            },
            MIB_TCPROW_OWNER_MODULE {
                dwRemotePort: 0,
                ..row
            },
            MIB_TCPROW_OWNER_MODULE {
                dwOwningPid: 0,
                ..row
            },
            MIB_TCPROW_OWNER_MODULE {
                liCreateTimestamp: 0,
                ..row
            },
        ] {
            assert_eq!(resolve(&[unrelated]), None);
        }
    }
}
