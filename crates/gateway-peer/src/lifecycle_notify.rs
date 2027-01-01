//! No callback receives Rust-owned context, reads a payload or waits for locks.
//! A late callback can only invalidate a new guard conservatively.
use super::{CHANGES, Watch};
use std::{ffi::c_void, io, ptr};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
    PowerUnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;

extern "system" fn power(_: *const c_void, _: u32, _: *const c_void) -> u32 {
    CHANGES.notify();
    ERROR_SUCCESS
}

extern "system" fn interface(
    _: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGES.notify();
}

extern "system" fn route(_: *const c_void, _: *const MIB_IPFORWARD_ROW2, _: MIB_NOTIFICATION_TYPE) {
    CHANGES.notify();
}

extern "system" fn address(
    _: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGES.notify();
}

pub(super) struct Registration {
    source: Watch,
    // An opaque, process-local token. It must be returned to the matching
    // notification API, never dereferenced or passed to CloseHandle.
    handle: usize,
}

impl Registration {
    pub(super) fn new(source: Watch) -> io::Result<Self> {
        const POWER: &DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS = &DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(power),
            Context: ptr::null_mut(),
        };
        let mut raw = ptr::null_mut();
        // SAFETY: Windows receives a static read-only power descriptor, static
        // callbacks, null contexts and a writable handle out-parameter. Use both
        // address families and do not request an immediate initial callback.
        let status = unsafe {
            match source {
                Watch::Power => PowerRegisterSuspendResumeNotification(
                    DEVICE_NOTIFY_CALLBACK,
                    ptr::from_ref(POWER).cast_mut().cast(),
                    &mut raw,
                ),
                Watch::Interface => {
                    NotifyIpInterfaceChange(AF_UNSPEC, Some(interface), ptr::null(), 0, &mut raw)
                }
                Watch::Route => {
                    NotifyRouteChange2(AF_UNSPEC, Some(route), ptr::null(), 0, &mut raw)
                }
                Watch::Address => {
                    NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address), ptr::null(), 0, &mut raw)
                }
            }
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            CHANGES.poison();
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            source,
            handle: raw.expose_provenance(),
        })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: each successful registration has one owner. Callbacks never
        // cancel registrations or depend on anything held by the dropping thread.
        let status = unsafe {
            match self.source {
                Watch::Power => PowerUnregisterSuspendResumeNotification(self.handle as isize),
                _ => CancelMibChangeNotify2(ptr::with_exposed_provenance_mut(self.handle)),
            }
        };
        if status != ERROR_SUCCESS {
            CHANGES.poison();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    };

    #[test]
    fn synthetic_notifications_invalidate_without_reading_payloads() {
        // Call the process callbacks directly. Never register an OS notification.
        for event in [
            PBT_APMSUSPEND,
            PBT_APMRESUMEAUTOMATIC,
            PBT_APMRESUMESUSPEND,
            u32::MAX,
        ] {
            let prior = CHANGES.subscribe(Ok).unwrap();
            assert_eq!(power(ptr::null(), event, ptr::null()), ERROR_SUCCESS);
            assert!(!CHANGES.current(&prior));
        }
        let prior = CHANGES.subscribe(Ok).unwrap();
        interface(ptr::null(), ptr::null(), 0);
        assert!(!CHANGES.current(&prior));
        let prior = CHANGES.subscribe(Ok).unwrap();
        route(ptr::null(), ptr::null(), 1);
        assert!(!CHANGES.current(&prior));
        let prior = CHANGES.subscribe(Ok).unwrap();
        address(ptr::null(), ptr::null(), -1);
        assert!(!CHANGES.current(&prior));
    }
}
