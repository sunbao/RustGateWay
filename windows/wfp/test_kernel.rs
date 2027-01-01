//! Test-only replacements for OS calls. The production classify/registration
//! functions are compiled unchanged. This process cannot register a callout.
#![allow(non_snake_case)]
use super::{
    DriverEntry,
    abi::*,
    route::{Route, owner},
};
use std::{
    cell::RefCell,
    mem::zeroed,
    ptr::{NonNull, null_mut},
    sync::Mutex,
};
type Classify = unsafe extern "system" fn(
    *const Values,
    *const Metadata,
    Handle,
    Handle,
    *const Filter,
    u64,
    *mut Output,
);

static LOCK: Mutex<()> = Mutex::new(());
#[derive(Default)]
struct State {
    fail: &'static str,
    device: bool,
    redirect: bool,
    callbacks: Vec<(u32, Classify)>,
    released: Vec<u32>,
    claims: i32,
    allocations: i32,
    applied: usize,
    history: u32,
    handoff: Option<Route>,
    wire: Vec<u8>,
}
thread_local! { static SYSTEM:RefCell<State>=RefCell::new(State::default()); }
fn state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    SYSTEM.with(|s| f(&mut s.borrow_mut()))
}
fn marker() -> Handle {
    NonNull::<u8>::dangling().as_ptr().cast()
}
pub unsafe fn IoCreateDevice(
    d: *mut Driver,
    _size: u32,
    _name: Handle,
    _kind: u32,
    _attrs: u32,
    _exclusive: u8,
    out: *mut Handle,
) -> i32 {
    if state(|s| s.fail == "device") {
        return -1;
    }
    unsafe {
        *out = marker();
        (*d).device = marker();
    }
    state(|s| s.device = true);
    0
}
pub unsafe fn IoDeleteDevice(_device: Handle) {
    state(|s| s.device = false);
}
pub unsafe fn KeDelayExecutionThread(_mode: i8, _alertable: u8, _interval: *const i64) -> i32 {
    0
}
pub unsafe fn FwpsRedirectHandleCreate0(
    _provider: *const Guid,
    _flags: u32,
    out: *mut Handle,
) -> i32 {
    if state(|s| s.fail == "handle") {
        return -1;
    }
    unsafe {
        *out = marker();
    }
    state(|s| s.redirect = true);
    0
}
pub unsafe fn FwpsRedirectHandleDestroy0(_h: Handle) {
    state(|s| s.redirect = false);
}
pub unsafe fn FwpsCalloutRegister1(_device: Handle, c: *const Callout, id: *mut u32) -> i32 {
    state(|s| {
        if s.fail == if s.callbacks.is_empty() { "v4" } else { "v6" } {
            return -1;
        }
        let n = 40 + s.callbacks.len() as u32;
        unsafe {
            *id = n;
            s.callbacks.push((n, (*c).classify));
        }
        0
    })
}
pub unsafe fn FwpsCalloutUnregisterById0(id: u32) -> i32 {
    state(|s| {
        s.callbacks.retain(|(i, _)| *i != id);
        s.released.push(id);
    });
    0
}
pub unsafe fn FwpsQueryConnectionRedirectState0(
    _prev: Handle,
    _handle: Handle,
    _out: *mut Handle,
) -> u32 {
    state(|s| s.history)
}
pub unsafe fn FwpsAcquireClassifyHandle0(ctx: Handle, _flags: u32, out: *mut u64) -> i32 {
    if state(|s| s.fail == "claim") {
        return -1;
    }
    state(|s| s.claims += 1);
    unsafe {
        *out = ctx as u64;
    }
    0
}
pub unsafe fn FwpsReleaseClassifyHandle0(_handle: u64) {
    state(|s| s.claims -= 1);
}
pub unsafe fn ExAllocatePool2(_flags: u64, _len: usize, _tag: u32) -> Handle {
    if state(|s| s.fail == "allocation") {
        return null_mut();
    }
    state(|s| s.allocations += 1);
    Box::into_raw(Box::<Route>::default()).cast()
}
pub unsafe fn ExFreePoolWithTag(ptr: Handle, _tag: u32) {
    unsafe {
        drop(Box::from_raw(ptr.cast::<Route>()));
    }
    state(|s| s.allocations -= 1);
}
pub unsafe fn FwpsAcquireWritableLayerDataPointer0(
    h: u64,
    _id: u64,
    _flags: u32,
    request: *mut Handle,
    out: *mut Output,
) -> i32 {
    if state(|s| s.fail == "writable") {
        return -1;
    }
    // The WDK resets the action on successful writable-layer acquisition.
    unsafe {
        (*out).action = 0x1001;
        (*out).rights &= !1;
        *request = h as Handle;
    }
    0
}
pub unsafe fn FwpsApplyModifiedLayerData0(_h: u64, p: Handle, _flags: u32) {
    unsafe {
        let req = &mut *p.cast::<Request>();
        let route = *req.context.cast::<Route>();
        state(|s| {
            if req.context_size == size_of::<Route>() {
                // The callout wrote every byte of this padding-free structure.
                s.wire =
                    std::slice::from_raw_parts(req.context.cast::<u8>(), req.context_size).to_vec();
            }
            s.handoff = Some(route);
            s.applied += 1;
        });
        ExFreePoolWithTag(req.context, 0);
        req.context = null_mut();
    }
}

struct Loaded(Box<Driver>);
impl Loaded {
    fn start(fail: &'static str) -> Result<Self, i32> {
        state(|s| {
            *s = State {
                fail,
                ..Default::default()
            }
        });
        // Only integers, opaque storage, raw pointers, and nullable callbacks.
        let mut raw: Box<Driver> = Box::new(unsafe { zeroed() });
        let rc = unsafe { DriverEntry(&mut *raw, null_mut()) };
        if rc < 0 { Err(rc) } else { Ok(Self(raw)) }
    }
}
impl Drop for Loaded {
    fn drop(&mut self) {
        unsafe {
            self.0.unload.unwrap()(&mut *self.0);
        }
    }
}

#[test]
fn a_partial_driver_registration_releases_every_acquired_resource() {
    let _lock = LOCK.lock().unwrap_or_else(|err| err.into_inner());
    for failure in ["device", "handle", "v4", "v6"] {
        assert!(Loaded::start(failure).is_err());
        state(|s| {
            assert!(!s.device && !s.redirect && s.callbacks.is_empty());
            if failure == "v6" {
                assert_eq!(s.released, [40]);
            }
        });
    }
    let loaded = Loaded::start("").unwrap();
    state(|s| assert_eq!(s.callbacks.len(), 2));
    drop(loaded);
    state(|s| {
        assert!(!s.device && !s.redirect && s.callbacks.is_empty());
        assert_eq!(s.released, [41, 40]);
    });
}

fn run(af: u16, failure: &'static str, prior: u32) -> (Output, Request) {
    let is_v6 = af == 23;
    let mut path: Vec<_> = r"\device\volume\workbuddy\versions\5.13.2\workbuddy-app.exe"
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    if failure == "image" {
        let n = path.len();
        path[n - 4] = b'Z';
    }
    let blob = Blob {
        size: path.len() as u32,
        data: path.as_ptr(),
    };
    // The kernel fixture uses the real repr(C) x64 inputs and a separate
    // writable copy. There is no address-space access outside this test.
    unsafe {
        let mut fields: [Value; 10] = zeroed();
        fields[0] = Value {
            kind: 12,
            data: Data { blob: &blob },
        };
        fields[5] = Value {
            kind: 1,
            data: Data {
                byte: if failure == "udp" { 17 } else { 6 },
            },
        };
        fields[8] = Value {
            kind: 2,
            data: Data { short: 443 },
        };
        let values = Values {
            layer: if is_v6 { 67 } else { 66 },
            count: if failure == "short" { 4 } else { 10 },
            fields: fields.as_ptr(),
        };
        let mut meta: Metadata = zeroed();
        meta.present = if failure == "pid" { 0 } else { 0x20 };
        meta.pid = 1000;
        if prior != 0 {
            meta.present |= 0x40000000;
            meta.records = marker();
        }
        let mut filter: Filter = zeroed();
        filter.id = 271;
        filter.context = owner(2000, 51234);
        let mut result: Output = zeroed();
        result.rights = u32::from(failure != "no-rights");
        result.action = 0x1001;
        let mut original: Request = zeroed();
        let bytes = &mut *original.remote.0.as_mut_ptr().cast::<[u8; 128]>();
        bytes[0] = af as u8;
        bytes[2] = 1;
        bytes[3] = 187;
        if is_v6 {
            bytes[8..12].copy_from_slice(&[0x20, 1, 13, 184]);
            bytes[23] = 9;
        } else {
            bytes[4..8].copy_from_slice(&[192, 0, 2, 9]);
        }
        if failure == "bound" {
            original.local.0[if is_v6 { 8 } else { 4 }].write(10);
        }
        let mut writable: Request = zeroed();
        let callback = state(|s| {
            s.fail = failure;
            s.history = prior;
            s.applied = 0;
            s.handoff = None;
            s.wire.clear();
            s.callbacks[usize::from(is_v6)].1
        });
        callback(
            &values,
            &meta,
            (&raw mut original).cast(),
            (&raw mut writable).cast(),
            &filter,
            0,
            &mut result,
        );
        (result, writable)
    }
}

#[test]
fn callback_retargets_only_the_local_receiver_and_transfers_a_valid_receipt() {
    let _lock = LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _driver = Loaded::start("").unwrap();
    for af in [2, 23] {
        let (out, written) = run(af, "", 0);
        assert_eq!(out.action, 0x1002);
        assert_eq!(out.rights & 1, 1);
        assert_eq!(written.proxy_pid, 2000);
        assert_eq!(written.handle, marker());
        assert_eq!(written.context_size, 48);
        let local = unsafe { &*written.remote.0.as_ptr().cast::<[u8; 128]>() };
        assert_eq!(&local[..4], &[af as u8, 0, 200, 34]);
        if af == 2 {
            assert_eq!(&local[4..8], &[127, 0, 0, 1]);
        } else {
            assert_eq!(&local[8..23], &[0; 15]);
            assert_eq!(local[23], 1);
        }
        state(|s| {
            assert_eq!((s.applied, s.claims, s.allocations), (1, 0, 0));
            let r = s.handoff.unwrap();
            assert!(r.valid(owner(2000, 51234), 271, af));
            assert_eq!(r.source_pid, 1000);
            if af == 2 {
                assert_eq!(&r.ip[..4], &[192, 0, 2, 9]);
            } else {
                assert_eq!(r.ip[15], 9);
            }
        });
    }
}

#[test]
fn kernel_context_round_trips_through_the_receivers_decoder() {
    use super::receipt::{SIZE, decode};
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _driver = Loaded::start("").unwrap();
    for af in [2, 23] {
        let _ = run(af, "", 0);
        let wire = state(|s| s.wire.clone());
        let owner = owner(2000, 51234);
        // Opaque records come from a distinct socket query in the receiver.
        let records = [0x7a, 0x11];
        assert_eq!(wire.len(), SIZE);
        let received = decode(&wire, &records, owner, 271, af).expect("missing valid handoff");
        assert_eq!(received.source_pid, 1000);
        assert_eq!(received.port, 443);
        assert_eq!(received.family, af);
        if af == 2 {
            assert_eq!(&received.ip[..4], &[192, 0, 2, 9]);
        } else {
            assert_eq!(
                received.ip,
                [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]
            );
        }
        for n in 0..SIZE {
            assert!(decode(&wire[..n], &records, owner, 271, af).is_none());
        }
        assert!(decode(&wire, &[], owner, 271, af).is_none());
        assert!(decode(&wire, &records, owner, 272, af).is_none());
        let mut extended = wire;
        extended.push(0);
        assert!(decode(&extended, &records, owner, 271, af).is_none());
    }
}

#[test]
fn bad_metadata_foreign_redirect_and_allocation_failures_never_release_the_connect() {
    let _lock = LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _driver = Loaded::start("").unwrap();
    for af in [2, 23] {
        for (failure, prior) in [
            ("pid", 0),
            ("udp", 0),
            ("image", 0),
            ("short", 0),
            ("bound", 0),
            ("no-rights", 0),
            ("claim", 0),
            ("allocation", 0),
            ("writable", 0),
            ("", 2),
            ("", 3),
        ] {
            let (out, _) = run(af, failure, prior);
            assert_eq!(out.action, 0x1001);
            assert_eq!(out.rights & 1, 0);
            state(|s| assert_eq!((s.applied, s.claims, s.allocations), (0, 0, 0)));
        }
        let (out, _) = run(af, "", 1);
        assert_eq!(out.action, 0x1002);
        state(|s| assert_eq!(s.applied, 0)); // don't re-redirect an owned flow
    }
}
