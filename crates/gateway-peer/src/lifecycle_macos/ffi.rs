//! Darwin system event sources, registered on dedicated run-loop threads.
//! The only action taken by any callback is a monotonic generation bump.
use super::CHANGES;
use crate::lifecycle_common::Watch;
use std::{
    ffi::c_void,
    io,
    os::raw::c_char,
    ptr,
    sync::mpsc,
    thread::{self, JoinHandle},
};

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    static kCFTypeArrayCallBacks: c_void;

    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *mut c_void;
    fn CFArrayCreate(
        alloc: *const c_void,
        values: *const *const c_void,
        count: isize,
        call_backs: *const c_void,
    ) -> *mut c_void;
    fn CFRelease(cf: *const c_void);
    fn CFRunLoopGetCurrent() -> *mut c_void;
    fn CFRunLoopAddSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRemoveSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopStop(rl: *mut c_void);
    fn CFRunLoopRun();
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        alloc: *const c_void,
        name: *mut c_void,
        callout: Option<extern "C" fn(*mut c_void, *mut c_void, *mut c_void)>,
        context: *mut c_void,
    ) -> *mut c_void;
    fn SCDynamicStoreSetNotificationKeys(
        store: *mut c_void,
        keys: *mut c_void,
        patterns: *mut c_void,
    ) -> u8;
    fn SCDynamicStoreCreateRunLoopSource(
        alloc: *const c_void,
        store: *mut c_void,
        order: isize,
    ) -> *mut c_void;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IONotificationPortCreate(main_port: u32) -> *mut c_void;
    fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> *mut c_void;
    fn IONotificationPortDestroy(port: *mut c_void);
    fn IOServiceMatching(name: *const c_char) -> *mut c_void;
    fn IOServiceGetMatchingService(main_port: u32, matching: *mut c_void) -> u32;
    fn IOServiceAddInterestNotification(
        port: *mut c_void,
        service: u32,
        interest_type: *const c_char,
        callback: extern "C" fn(*mut c_void, u32, u32, *mut c_void),
        refcon: *mut c_void,
        notification: *mut u32,
    ) -> i32;
    fn IOObjectRelease(object: u32) -> i32;
}

const UTF8: u32 = 0x0800_0100;
const KCF_ALLOCATOR_DEFAULT: *const c_void = ptr::null();
const K_IO_MAIN_PORT_DEFAULT: u32 = 0;
const IO_GENERAL_INTEREST: &[u8] = b"IOGeneralInterest\0";
const IO_PM_ROOT_DOMAIN: &[u8] = b"IOPMRootDomain\0";

extern "C" fn store_callout(_store: *mut c_void, _changed: *mut c_void, _context: *mut c_void) {
    CHANGES.notify();
}

extern "C" fn power_callout(
    _refcon: *mut c_void,
    _service: u32,
    _message: u32,
    _argument: *mut c_void,
) {
    CHANGES.notify();
}

struct Installed {
    loop_ref: *mut c_void,
    source: *mut c_void,
    cf: Vec<*mut c_void>,
    port: Option<*mut c_void>,
    io_notification: Option<u32>,
}

struct Resources {
    installed: Installed,
    thread: Option<JoinHandle<()>>,
}

// SAFETY: every CF reference is owned by one Registration, is never mutated
// outside its run-loop thread, and is released only after that thread is joined.
unsafe impl Send for Installed {}
unsafe impl Sync for Installed {}
unsafe impl Send for Resources {}
unsafe impl Sync for Resources {}

pub(super) struct Registration(Resources);

impl Registration {
    pub(super) fn new(watch: Watch) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("gateway-change-watch".into())
            .spawn(move || {
                let result = unsafe { install(watch) };
                let _ = tx.send(result);
                // A failed or stopped source leaves no work on this run loop.
                unsafe { CFRunLoopRun() };
            })
            .map_err(|_| io::ErrorKind::ResourceBusy)?;
        let installed = match rx.recv() {
            Ok(Ok(res)) => res,
            Ok(Err(error)) => {
                let _ = thread.join();
                return Err(error);
            }
            Err(_) => {
                CHANGES.poison();
                let _ = thread.join();
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        };
        Ok(Self(Resources {
            installed,
            thread: Some(thread),
        }))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let r = &self.0.installed;
        unsafe {
            CFRunLoopRemoveSource(r.loop_ref, r.source, kCFRunLoopDefaultMode);
            CFRunLoopStop(r.loop_ref);
        }
        if let Some(thread) = self.0.thread.take() {
            let _ = thread.join();
        }
        unsafe {
            if let Some(notification) = r.io_notification {
                IOObjectRelease(notification);
            }
            if let Some(port) = r.port {
                IONotificationPortDestroy(port);
            }
            CFRelease(r.source);
            for cf in r.cf.iter().rev() {
                CFRelease(*cf);
            }
        }
    }
}

unsafe fn cstring(text: &[u8]) -> io::Result<*mut c_void> {
    unsafe {
        let s = CFStringCreateWithCString(KCF_ALLOCATOR_DEFAULT, text.as_ptr().cast(), UTF8);
        if s.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(s)
    }
}

unsafe fn install(watch: Watch) -> io::Result<Installed> {
    unsafe {
        let loop_ref = CFRunLoopGetCurrent();
        let mut cf: Vec<*mut c_void> = Vec::new();
        let mut port = None;
        let mut io_notification = None;

        let source = match watch {
            Watch::Power => {
                let p = IONotificationPortCreate(K_IO_MAIN_PORT_DEFAULT);
                if p.is_null() {
                    return Err(io::ErrorKind::Other.into());
                }
                port = Some(p);
                let s = IONotificationPortGetRunLoopSource(p);
                if s.is_null() {
                    return Err(io::ErrorKind::Other.into());
                }
                let matching = IOServiceMatching(IO_PM_ROOT_DOMAIN.as_ptr().cast());
                if matching.is_null() {
                    return Err(io::ErrorKind::Other.into());
                }
                cf.push(matching);
                let root = IOServiceGetMatchingService(K_IO_MAIN_PORT_DEFAULT, matching);
                if root == 0 {
                    return Err(io::ErrorKind::Other.into());
                }
                let mut notification = 0;
                let status = IOServiceAddInterestNotification(
                    p,
                    root,
                    IO_GENERAL_INTEREST.as_ptr().cast(),
                    power_callout,
                    ptr::null_mut(),
                    &mut notification,
                );
                IOObjectRelease(root);
                if status != 0 || notification == 0 {
                    return Err(io::ErrorKind::Other.into());
                }
                io_notification = Some(notification);
                s
            }
            Watch::Interface | Watch::Route | Watch::Address => {
                let name = cstring(b"RustGateway.ChangeGuard\0")?;
                cf.push(name);
                let store = SCDynamicStoreCreate(
                    KCF_ALLOCATOR_DEFAULT,
                    name,
                    Some(store_callout),
                    ptr::null_mut(),
                );
                if store.is_null() {
                    return Err(io::ErrorKind::Other.into());
                }
                cf.push(store);
                let pattern_bytes: &[u8] = match watch {
                    Watch::Interface => b"State:/Network/Interface/.*\0",
                    Watch::Route => b"State:/Network/Global/IPv[46]\0",
                    Watch::Address => b"State:/Network/Service/.*/IPv[46]\0",
                    _ => unreachable!(),
                };
                let pattern = cstring(pattern_bytes)?;
                cf.push(pattern);
                let patterns = CFArrayCreate(
                    KCF_ALLOCATOR_DEFAULT,
                    (&pattern as *const *mut c_void).cast(),
                    1,
                    &kCFTypeArrayCallBacks,
                );
                if patterns.is_null() {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                cf.push(patterns);
                if SCDynamicStoreSetNotificationKeys(store, ptr::null_mut(), patterns) == 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let s = SCDynamicStoreCreateRunLoopSource(KCF_ALLOCATOR_DEFAULT, store, 0);
                if s.is_null() {
                    return Err(io::ErrorKind::Other.into());
                }
                s
            }
        };
        CFRunLoopAddSource(loop_ref, source, kCFRunLoopDefaultMode);
        Ok(Installed {
            loop_ref,
            source,
            cf,
            port,
            io_notification,
        })
    }
}
