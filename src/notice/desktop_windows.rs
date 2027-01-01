//! Current process and desktop only. No session enumeration or username lookup.
use std::{
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Security::{
        GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_STATISTICS,
        TokenLogonSid, TokenSessionId, TokenStatistics,
    },
    System::{
        RemoteDesktop::{
            WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_UNLOCK, WTSActive,
            WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
        },
        StationsAndDesktops::{
            GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, UOI_IO,
            UOI_USER_SID,
        },
        Threading::{GetCurrentProcess, GetCurrentThreadId, OpenProcessToken},
    },
    UI::Shell::{QUNS_ACCEPTS_NOTIFICATIONS, SHQueryUserNotificationState},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    session: u32,
    logon: u64,
}
impl Owner {
    fn new(session: u32, logon: u64) -> Option<Self> {
        (session != 0 && session != WTS_CURRENT_SESSION && logon != 0)
            .then_some(Self { session, logon })
    }
    fn interactive(self, level: u32, session: u32, state: i32, flags: i32) -> bool {
        level == 1
            && session == self.session
            && state == WTSActive
            && flags == WTS_SESSIONSTATE_UNLOCK as i32
    }

    pub(crate) fn capture() -> Option<Self> {
        Self::process(false)
    }

    // The peer verifier matches the sender to this process' session, logon and
    // SID. A queued card must still belong to that logon and to its UI station.
    fn process(check_station: bool) -> Option<Self> {
        let mut token = ptr::null_mut();
        // SAFETY: GetCurrentProcess is borrowed. A successful query returns one
        // owned, non-inherited token handle, released on all paths.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        // SAFETY: the token from OpenProcessToken is now solely ours.
        let _owned = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut session = 0u32;
        let mut stats = TOKEN_STATISTICS::default();
        let mut size = 0;
        // SAFETY: these SDK-defined fixed-size token classes each have a
        // correctly typed, initialized and aligned output buffer.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                ptr::from_mut(&mut session).cast(),
                size_of::<u32>() as u32,
                &mut size,
            ) != 0
                && size as usize == size_of::<u32>()
                && GetTokenInformation(
                    token,
                    TokenStatistics,
                    ptr::from_mut(&mut stats).cast(),
                    size_of::<TOKEN_STATISTICS>() as u32,
                    &mut size,
                ) != 0
                && size as usize == size_of::<TOKEN_STATISTICS>()
        };
        if !ok || (check_station && !owns_station(token)) {
            return None;
        }
        let id = stats.AuthenticationId;
        Self::new(
            session,
            ((id.HighPart as u32 as u64) << 32) | u64::from(id.LowPart),
        )
    }

    fn unlocked(self) -> bool {
        let mut buffer = ptr::null_mut();
        let mut bytes = 0;
        // SAFETY: inspect only the level, session id and lock/connect flags of
        // the current local session. Never copy names or retain the OS buffer.
        unsafe {
            if WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                WTS_CURRENT_SESSION,
                WTSSessionInfoEx,
                &mut buffer,
                &mut bytes,
            ) == 0
                || buffer.is_null()
            {
                return false;
            }
            let info = buffer.cast::<WTSINFOEXW>();
            let ok = bytes as usize >= size_of::<WTSINFOEXW>() && {
                let level = ptr::addr_of!((*info).Level).read_unaligned();
                level == 1 && {
                    let fields = ptr::addr_of!((*info).Data.WTSInfoExLevel1);
                    self.interactive(
                        level,
                        ptr::addr_of!((*fields).SessionId).read_unaligned(),
                        ptr::addr_of!((*fields).SessionState).read_unaligned(),
                        ptr::addr_of!((*fields).SessionFlags).read_unaligned(),
                    )
                }
            };
            WTSFreeMemory(buffer.cast());
            ok
        }
    }

    pub(crate) fn available(self) -> bool {
        if Self::process(true) != Some(self) || !self.unlocked() {
            return false;
        }
        let mut state = 0;
        let mut input = 0i32;
        let mut bytes = 0;
        // SAFETY: GetThreadDesktop returns a borrowed handle. UOI_IO writes a
        // BOOL to the supplied output. Never switch or attach to a desktop.
        unsafe {
            let desktop = GetThreadDesktop(GetCurrentThreadId());
            !desktop.is_null()
                && SHQueryUserNotificationState(&mut state) == 0
                && state == QUNS_ACCEPTS_NOTIFICATIONS
                && GetUserObjectInformationW(
                    desktop,
                    UOI_IO,
                    ptr::from_mut(&mut input).cast(),
                    size_of::<i32>() as u32,
                    &mut bytes,
                ) != 0
                && bytes as usize == size_of::<i32>()
                && input != 0
        }
    }
}

// Windows logon SIDs have the fixed form S-1-5-5-X-Y (three subauthorities).
// A different SID type or length cannot establish ownership of this logon.
#[repr(C, align(4))]
#[derive(Default)]
struct StationSid([u8; 20]);

#[repr(C)]
struct LogonGroup {
    groups: TOKEN_GROUPS,
    storage: [u8; SECURITY_MAX_SID_SIZE as usize],
}

impl Default for LogonGroup {
    fn default() -> Self {
        Self {
            groups: TOKEN_GROUPS::default(),
            storage: [0; SECURITY_MAX_SID_SIZE as usize],
        }
    }
}

impl LogonGroup {
    fn matches_station(&self, returned: u32, station: &StationSid, station_size: u32) -> bool {
        // Require SE_GROUP_LOGON_ID and SE_GROUP_ENABLED. Only MANDATORY and
        // ENABLED_BY_DEFAULT are optional. Deny-only and unknown flags fail.
        const REQUIRED: u32 = 0xc000_0000 | 4;
        const OPTIONAL: u32 = 1 | 2;
        const PREFIX: [u8; 12] = [1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0];
        let group = &self.groups.Groups[0];
        if self.groups.GroupCount != 1
            || group.Attributes & !OPTIONAL != REQUIRED
            || group.Sid.is_null()
            || station_size as usize != station.0.len()
            || !station.0.starts_with(&PREFIX)
            || station.0[PREFIX.len()..] == [0; 8]
        {
            return false;
        }
        // Never dereference an embedded pointer. Only compare bytes in the
        // DWORD-aligned tail covered by the actual response, not its capacity.
        let Some(len) = (returned as usize).checked_sub(std::mem::offset_of!(Self, storage)) else {
            return false;
        };
        let Some(offset) = group.Sid.addr().checked_sub(self.storage.as_ptr().addr()) else {
            return false;
        };
        offset.is_multiple_of(align_of::<u32>())
            && self
                .storage
                .get(..len)
                .and_then(|data| data.get(offset..))
                .is_some_and(|sid| sid.starts_with(&station.0))
    }
}

fn owns_station(token: HANDLE) -> bool {
    let mut logon = LogonGroup::default();
    let mut station_sid = StationSid::default();
    let (mut returned, mut station_size) = (0, 0);
    // SAFETY: borrow the current station and current process token. Both
    // outputs are aligned, bounded and kept in place through validation.
    unsafe {
        let station = GetProcessWindowStation();
        !station.is_null()
            && GetTokenInformation(
                token,
                TokenLogonSid,
                ptr::from_mut(&mut logon).cast(),
                size_of::<LogonGroup>() as u32,
                &mut returned,
            ) != 0
            && GetUserObjectInformationW(
                station,
                UOI_USER_SID,
                ptr::from_mut(&mut station_sid).cast(),
                size_of::<StationSid>() as u32,
                &mut station_size,
            ) != 0
            && logon.matches_station(returned, &station_sid, station_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNKNOWN, WTSDisconnected,
    };

    #[test]
    #[ignore = "explicit current desktop eligibility diagnostic, no popup"]
    fn current_desktop_eligibility() -> Result<(), &'static str> {
        let owner = Owner::capture().ok_or("process-token-unavailable")?;
        if Owner::process(true) != Some(owner) {
            return Err("process-or-station-unavailable");
        }
        if !owner.unlocked() {
            return Err("session-not-confirmed-active-and-unlocked");
        }
        owner
            .available()
            .then_some(())
            .ok_or("desktop-or-notifications-unavailable")
    }

    #[test]
    fn only_one_enabled_logon_group_can_own_the_station() {
        let station = synthetic_station();
        let mut token = LogonGroup::default();
        let returned = synthetic_group(&mut token, &station);
        assert!(token.matches_station(returned, &station, 20));
        for count in [0, 2, u32::MAX] {
            token.groups.GroupCount = count;
            assert!(!token.matches_station(returned, &station, 20));
        }
        token.groups.GroupCount = 1;
        for attributes in [0, 4, 0xc000_0000, 0xc000_0014, 0x4000_0004, 0xffff_ffff] {
            token.groups.Groups[0].Attributes = attributes;
            assert!(!token.matches_station(returned, &station, 20));
        }
    }

    #[test]
    fn station_requires_the_same_valid_login_not_just_matching_bytes() {
        let mut station = synthetic_station();
        let mut token = LogonGroup::default();
        let returned = synthetic_group(&mut token, &station);
        station.0[19] ^= 1;
        assert!(!token.matches_station(returned, &station, 20));
        for index in [0, 1, 7, 8] {
            let mut malformed = synthetic_station();
            malformed.0[index] ^= 1;
            synthetic_group(&mut token, &malformed);
            assert!(!token.matches_station(returned, &malformed, 20));
        }
        station.0[12..].fill(0);
        synthetic_group(&mut token, &station);
        assert!(!token.matches_station(returned, &station, 20));
    }

    #[test]
    fn station_checks_only_complete_data_inside_the_token_response() {
        let station = synthetic_station();
        let mut token = LogonGroup::default();
        let returned = synthetic_group(&mut token, &station);
        for bytes in [0, 19, 21, u32::MAX] {
            assert!(!token.matches_station(returned, &station, bytes));
        }
        for bytes in [0, returned - 1, u32::MAX] {
            assert!(!token.matches_station(bytes, &station, 20));
        }
        let start = token.storage.as_mut_ptr();
        for sid in [
            ptr::null_mut(),
            start.wrapping_sub(4),
            start.wrapping_add(token.storage.len()),
            ptr::without_provenance_mut(usize::MAX),
        ] {
            token.groups.Groups[0].Sid = sid.cast();
            assert!(!token.matches_station(returned, &station, 20));
        }
        // Even a byte-for-byte match cannot validate misaligned or truncated data.
        token.storage[1..21].copy_from_slice(&station.0);
        token.groups.Groups[0].Sid = start.wrapping_add(1).cast();
        assert!(!token.matches_station(returned + 1, &station, 20));
        token.storage[4..24].copy_from_slice(&station.0);
        token.groups.Groups[0].Sid = start.wrapping_add(4).cast();
        assert!(!token.matches_station(returned + 3, &station, 20));
        assert!(token.matches_station(returned + 4, &station, 20));
    }

    fn synthetic_station() -> StationSid {
        StationSid([1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0])
    }

    fn synthetic_group(token: &mut LogonGroup, station: &StationSid) -> u32 {
        token.groups.GroupCount = 1;
        token.groups.Groups[0].Attributes = 0xc000_0007;
        token.storage[..20].copy_from_slice(&station.0);
        token.groups.Groups[0].Sid = token.storage.as_mut_ptr().cast();
        (size_of::<TOKEN_GROUPS>() + 20) as u32
    }

    #[test]
    fn unassigned_session_or_login_cannot_receive_a_notice() {
        assert!(Owner::new(0, 12).is_none());
        assert!(Owner::new(WTS_CURRENT_SESSION, 12).is_none());
        assert!(Owner::new(3, 0).is_none());
        assert!(Owner::new(3, 12) != Owner::new(3, 13));
    }

    #[test]
    fn only_the_exact_active_unlocked_session_is_eligible() {
        let owner = Owner::new(3, 12).unwrap();
        assert!(owner.interactive(1, 3, WTSActive, WTS_SESSIONSTATE_UNLOCK as i32));
        for (level, session, state, flags) in [
            (0, 3, WTSActive, WTS_SESSIONSTATE_UNLOCK),
            (1, 4, WTSActive, WTS_SESSIONSTATE_UNLOCK),
            (1, 3, WTSDisconnected, WTS_SESSIONSTATE_UNLOCK),
            (1, 3, WTSActive, WTS_SESSIONSTATE_LOCK),
            (1, 3, WTSActive, WTS_SESSIONSTATE_UNKNOWN),
        ] {
            assert!(!owner.interactive(level, session, state, flags as i32));
        }
    }
}
