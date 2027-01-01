//! Windows 11 x64, WFP connect classification only. No packet/stream hooks,
//! user IOCTLs, installation, persistent rules, logging, or TLS code.
//! Build as an object with panic=abort. Never load unsigned development builds.
#![cfg_attr(not(test), no_std)]
#![cfg(any(not(test), all(windows, target_arch = "x86_64")))]
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
compile_error!("The WFP ABI is specific to x64 Windows.");
mod abi;
mod decision;
#[cfg(test)]
#[path = "../../src/win_egress/receipt.rs"]
mod receipt;
mod route;
#[cfg(test)]
mod test_kernel;

use abi::*;
use core::{
    ffi::c_void,
    ptr::{copy_nonoverlapping, null_mut},
    sync::atomic::{AtomicPtr, AtomicU32, Ordering::*},
};
use decision::{Connect, prepare};
use route::{PORT, Route};
const BLOCK: u32 = 0x1001;
const PERMIT: u32 = 0x1002;
const WRITE: u32 = 1;
const PROCESS_ID: u32 = 0x20;
const RECORD_HANDLE: u32 = 0x4000_0000;
const POOL_TAG: u32 = u32::from_le_bytes(*b"RGw1");
static REDIRECT: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static IDS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

// SAFETY: WFP supplies a counted array at ALE_CONNECT_REDIRECT only. Inspect
// typed fields before accessing the union. Never dereference a user pointer.
unsafe fn candidate(
    values: &Values,
    metadata: &Metadata,
    request: &Request,
    filter: &Filter,
) -> Option<(Route, [u8; 128])> {
    let family = match values.layer {
        66 => 2,
        67 => 23,
        _ => return None,
    };
    if values.count < 10
        || values.fields.is_null()
        || metadata.present & PROCESS_ID == 0
        || filter.context == 0
        || !request.previous.is_null()
        || !request.handle.is_null()
        || !request.context.is_null()
    {
        return None;
    }
    unsafe {
        let fields = core::slice::from_raw_parts(values.fields, 10);
        if fields[0].kind != 12
            || fields[5].kind != 1
            || fields[8].kind != 2
            || fields[5].data.byte != 6
            || fields[8].data.short != PORT
        {
            return None;
        }
        let image = fields[0].data.blob.as_ref()?;
        if image.data.is_null() || !(4..=65536).contains(&image.size) {
            return None;
        }
        let app_id = core::slice::from_raw_parts(image.data, image.size as usize);

        // Only an unbound source can be safely routed to our loopback-only
        // listener. Do not copy possibly uninitialised SOCKADDR padding.
        let (offset, n) = if family == 2 { (4, 4) } else { (8, 16) };
        let local = request.local.0.as_ptr().cast::<u8>();
        if core::slice::from_raw_parts(local.add(offset), n)
            .iter()
            .any(|b| *b != 0)
        {
            return None;
        }
        let remote = request.remote.0.as_ptr().cast::<u8>();
        let mut destination = [0u8; 128];
        copy_nonoverlapping(remote, destination.as_mut_ptr(), 4);
        copy_nonoverlapping(remote.add(offset), destination.as_mut_ptr().add(offset), n);
        prepare(&Connect {
            app_id,
            family,
            tcp: true,
            remote: &destination,
            source_pid: metadata.pid,
            destination: filter.context,
            filter_id: filter.id,
        })
    }
}

struct Classification(u64);
impl Drop for Classification {
    fn drop(&mut self) {
        // SAFETY: constructed exactly once for each successful acquisition.
        unsafe { FwpsReleaseClassifyHandle0(self.0) }
    }
}

unsafe fn redirect(
    values: &Values,
    meta: &Metadata,
    layer: Handle,
    context: Handle,
    filter: &Filter,
    output: *mut Output,
) -> bool {
    let handle = REDIRECT.load(Acquire);
    if handle.is_null() || context.is_null() || layer.is_null() || !matches!(values.layer, 66 | 67)
    {
        return false;
    }
    // SAFETY: the register/unregister pair bounds the callback lifetime.
    // The metadata mask determines which WFP handles are present.
    unsafe {
        if meta.present & RECORD_HANDLE != 0 {
            if meta.records.is_null() {
                return false;
            }
            match FwpsQueryConnectionRedirectState0(meta.records, handle, null_mut()) {
                0 => {}
                1 => return true,  // WFP already redirected this flow through us.
                _ => return false, // foreign redirection or a redirect loop
            }
        }
        let request = &*layer.cast::<Request>();
        let Some((route, local)) = candidate(values, meta, request, filter) else {
            return false;
        };
        let mut raw = 0;
        if FwpsAcquireClassifyHandle0(context, 0, &mut raw) < 0 {
            return false;
        }
        let claim = Classification(raw);
        // The WFP subsystem owns and frees the nonpaged context on success.
        let handoff = ExAllocatePool2(0x40, size_of::<Route>(), POOL_TAG);
        if handoff.is_null() {
            return false;
        }
        let mut writable = null_mut();
        if FwpsAcquireWritableLayerDataPointer0(claim.0, filter.id, 0, &mut writable, output) < 0
            || writable.is_null()
        {
            ExFreePoolWithTag(handoff, POOL_TAG);
            return false;
        }
        // No fallible steps between acquisition and apply. Do not keep WFP
        // pointers after the callback returns.
        handoff.cast::<Route>().write(route);
        let r = &mut *writable.cast::<Request>();
        copy_nonoverlapping(local.as_ptr(), r.remote.0.as_mut_ptr().cast(), 128);
        r.proxy_pid = route.owner as u32;
        r.handle = handle;
        r.context = handoff;
        r.context_size = size_of::<Route>();
        FwpsApplyModifiedLayerData0(claim.0, writable, 1);
        true
    }
}

unsafe extern "system" fn classify(
    values: *const Values,
    meta: *const Metadata,
    layer: Handle,
    context: Handle,
    filter: *const Filter,
    _flow: u64,
    out: *mut Output,
) {
    // SAFETY: the documented FWPS_CALLOUT_CLASSIFY_FN1 callback contract
    // provides a writable output for the duration of this invocation.
    unsafe {
        if out.is_null() {
            return;
        }
        if (*out).rights & WRITE == 0 {
            if (*out).action == PERMIT {
                (*out).action = BLOCK;
            }
            return;
        }
        let redirected = if let (Some(v), Some(m), Some(f)) =
            (values.as_ref(), meta.as_ref(), filter.as_ref())
        {
            redirect(v, m, layer, context, f, out)
        } else {
            false
        };
        if redirected {
            (*out).action = PERMIT;
            // Leave other products free to veto the connection.
            (*out).rights |= WRITE;
        } else {
            (*out).action = BLOCK;
            (*out).rights &= !WRITE;
        }
    }
}
unsafe extern "system" fn notify(_event: u32, _key: *const Guid, _filter: *mut Filter) -> i32 {
    0
}

unsafe extern "system" fn unload(driver: *mut Driver) {
    // SAFETY: runs at PASSIVE_LEVEL. Never free a callback target still in
    // use. This driver never installs a flow context or pends a classify.
    unsafe {
        for slot in IDS.iter().rev() {
            let id = slot.swap(0, AcqRel);
            if id != 0 {
                loop {
                    let status = FwpsCalloutUnregisterById0(id);
                    if status >= 0 || status as u32 == 0xc0220001 {
                        break;
                    }
                    let delay = -100_000i64;
                    KeDelayExecutionThread(0, 0, &delay);
                }
            }
        }
        let handle = REDIRECT.swap(null_mut(), AcqRel);
        if !handle.is_null() {
            FwpsRedirectHandleDestroy0(handle);
        }
        if !(*driver).device.is_null() {
            IoDeleteDevice((*driver).device);
        }
    }
}

/// # Safety
/// Called exclusively by the Windows kernel with a live DRIVER_OBJECT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DriverEntry(driver: *mut Driver, _registry: Handle) -> i32 {
    let mut device = null_mut();
    // SAFETY: no named device or user-facing I/O endpoint is created. On
    // partial registration only acquired resources are rolled back.
    unsafe {
        let rc = IoCreateDevice(driver, 0, null_mut(), 0x12, 0x100, 0, &mut device);
        if rc < 0 {
            return rc;
        }
        let mut handle = null_mut();
        let rc = FwpsRedirectHandleCreate0(&Guid::from(route::PROVIDER_ID), 0, &mut handle);
        if rc < 0 {
            IoDeleteDevice(device);
            return rc;
        }
        REDIRECT.store(handle, Release);
        for (key, slot) in [route::V4_ID, route::V6_ID].iter().zip(IDS.iter()) {
            let mut id = 0;
            let callout = Callout {
                key: Guid::from(*key),
                flags: 0,
                classify,
                notify,
                flow_delete: None,
            };
            let rc = FwpsCalloutRegister1(device, &callout, &mut id);
            if rc < 0 {
                unload(driver);
                return rc;
            }
            slot.store(id, Release);
        }
        (*driver).unload = Some(unload);
        0
    }
}
