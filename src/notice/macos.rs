//! macOS desktop adapter and session ownership for the gateway inbox.
//! Current process and active console session only. No user enumeration.
//! The AppKit renderer runs on the main thread; only closed enum cards cross
//! the boundary to it.
use super::{
    Card,
    gateway::{Desktop, View, start_display},
};
use rustgateway::gateway::notices::{Notices, Session, Status};
use std::{ffi::c_void, io, ptr, sync::Arc};

#[allow(unsafe_code)]
mod ffi {
    use super::*;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn getuid() -> u32;
        fn CFRelease(cf: *const c_void);
        fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFNumberGetValue(number: *const c_void, the_type: i32, value_ptr: *mut c_void) -> u8;
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const std::os::raw::c_char,
            encoding: u32,
        ) -> *mut c_void;
        static kCFBooleanTrue: *const c_void;
    }

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyConsoleUser(
            store: *const c_void,
            uid: *mut u32,
            gid: *mut u32,
        ) -> *mut c_void;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> *mut c_void;
    }

    const UTF8: u32 = 0x0800_0100;
    const KCF_NUMBER_SINT32: i32 = 3;

    unsafe fn key(name: &[u8]) -> *mut c_void {
        unsafe { CFStringCreateWithCString(ptr::null(), name.as_ptr().cast(), UTF8) }
    }

    fn console_uid() -> Option<u32> {
        unsafe {
            let mut uid = u32::MAX;
            let name = SCDynamicStoreCopyConsoleUser(ptr::null(), &mut uid, ptr::null_mut());
            if name.is_null() {
                return None;
            }
            CFRelease(name);
            (uid != u32::MAX).then_some(uid)
        }
    }

    fn interactive(uid: u32) -> bool {
        unsafe {
            let session = CGSessionCopyCurrentDictionary();
            if session.is_null() {
                return false;
            }
            let on_console_key = key(b"kCGSSessionOnConsoleKey\0");
            let login_done_key = key(b"kCGSSessionLoginDoneKey\0");
            let uid_key = key(b"kCGSSessionUserIDKey\0");
            let locked_key = key(b"kCGSSessionScreenIsLocked\0");
            let valid_keys = !on_console_key.is_null()
                && !login_done_key.is_null()
                && !uid_key.is_null()
                && !locked_key.is_null();
            let ok = valid_keys
                && CFDictionaryGetValue(session, on_console_key) == kCFBooleanTrue
                && CFDictionaryGetValue(session, login_done_key) == kCFBooleanTrue
                && {
                    let session_uid = CFDictionaryGetValue(session, uid_key);
                    let mut value = 0i32;
                    !session_uid.is_null()
                        && CFNumberGetValue(
                            session_uid,
                            KCF_NUMBER_SINT32,
                            (&mut value as *mut i32).cast(),
                        ) != 0
                        && u32::try_from(value).is_ok_and(|v| v == uid)
                }
                && {
                    let raw = CFDictionaryGetValue(session, locked_key);
                    raw.is_null() || raw == kCFBooleanTrue || CFBooleanGetValue(raw) == 0
                };
            for k in [on_console_key, login_done_key, uid_key, locked_key] {
                if !k.is_null() {
                    CFRelease(k);
                }
            }
            CFRelease(session);
            ok
        }
    }

    pub(super) fn current_uid() -> u32 {
        unsafe { getuid() }
    }

    pub(super) fn console_matches(uid: u32) -> bool {
        console_uid() == Some(uid) && interactive(uid)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    uid: u32,
}

impl Owner {
    pub(crate) fn capture() -> io::Result<Self> {
        let uid = ffi::current_uid();
        if ffi::console_matches(uid) {
            Ok(Self { uid })
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    pub(crate) fn available(&self) -> bool {
        ffi::current_uid() == self.uid && ffi::console_matches(self.uid)
    }
}

struct LocalDesktop {
    owner: Owner,
    status: Arc<Status>,
}

impl Desktop for LocalDesktop {
    fn available(&self) -> bool {
        self.owner.available() && !self.status.retired()
    }

    fn show(&mut self, card: Card) -> bool {
        crate::mac_notice::show(card)
    }

    fn state(&mut self) -> View {
        match crate::mac_notice::state() {
            Some(true) => View::Visible,
            Some(false) => View::Dismissed,
            None => View::Lost,
        }
    }

    fn acknowledged(&self) -> bool {
        crate::mac_notice::acknowledged()
    }

    fn hide(&mut self) {
        crate::mac_notice::hide();
    }
}

pub(crate) fn start_gateway() -> io::Result<(Notices, Session)> {
    let owner = Owner::capture()?;
    start_display(move |inbox| {
        let mut ui = LocalDesktop {
            owner,
            status: inbox.queue.status().clone(),
        };
        while inbox.poll(&mut ui) {
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
    })
}
