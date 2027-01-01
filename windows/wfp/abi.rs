//! Minimal Windows 11 x64 WDK ABI. Field widths and offsets checked against
//! 10.0.26100.0 (wdm.h, fwpstypes.h and fwpsk.h). Opaque members are never read.
#![allow(non_snake_case)]
use core::{
    ffi::c_void,
    mem::{MaybeUninit, offset_of},
};
pub type Handle = *mut c_void;
type Reserved<const N: usize> = [MaybeUninit<u8>; N];
#[repr(C)]
pub struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
impl Guid {
    pub const fn from(id: u128) -> Self {
        Self {
            a: (id >> 96) as u32,
            b: (id >> 80) as u16,
            c: (id >> 64) as u16,
            d: (id as u64).to_be_bytes(),
        }
    }
}
#[repr(C, align(8))]
pub struct Driver {
    prefix: Reserved<8>,
    pub device: Handle,
    body: Reserved<88>,
    pub unload: Option<unsafe extern "system" fn(*mut Driver)>,
    dispatch: Reserved<224>,
}
#[repr(C)]
pub struct Blob {
    pub size: u32,
    pub data: *const u8,
}
#[repr(C)]
pub union Data {
    pub byte: u8,
    pub short: u16,
    pub blob: *const Blob,
}
#[repr(C)]
pub struct Value {
    pub kind: u32,
    pub data: Data,
}
#[repr(C)]
pub struct Values {
    pub layer: u16,
    pub count: u32,
    pub fields: *const Value,
}
#[repr(C)]
pub struct Filter {
    pub id: u64,
    body: Reserved<18>,
    pub flags: u16,
    more: Reserved<20>,
    pub context: u64,
    end: Reserved<8>,
}
#[repr(C)]
pub struct Output {
    pub action: u32,
    pad: Reserved<4>,
    rest: Reserved<16>,
    pub rights: u32,
    end: Reserved<12>,
}
#[repr(C)]
pub struct Metadata {
    pub present: u32,
    body: Reserved<60>,
    pub pid: u64,
    other: Reserved<144>,
    pub records: Handle,
    end: Reserved<56>,
}
#[repr(C, align(8))]
pub struct Address(pub Reserved<128>);
#[repr(C)]
pub struct Request {
    pub local: Address,
    pub remote: Address,
    token: Reserved<8>,
    pub proxy_pid: u32,
    pub previous: *const Request,
    modifier: Reserved<8>,
    pub handle: Handle,
    pub context: Handle,
    pub context_size: usize,
}
#[repr(C)]
pub struct Callout {
    pub key: Guid,
    pub flags: u32,
    pub classify: unsafe extern "system" fn(
        *const Values,
        *const Metadata,
        Handle,
        Handle,
        *const Filter,
        u64,
        *mut Output,
    ),
    pub notify: unsafe extern "system" fn(u32, *const Guid, *mut Filter) -> i32,
    pub flow_delete: Option<unsafe extern "system" fn(u16, u32, u64)>,
}
const _: () = {
    assert!(size_of::<usize>() == 8 && size_of::<Guid>() == 16);
    assert!(size_of::<Driver>() == 336 && offset_of!(Driver, unload) == 104);
    assert!(size_of::<Blob>() == 16 && offset_of!(Blob, data) == 8);
    assert!(size_of::<Value>() == 16 && offset_of!(Value, data) == 8);
    assert!(size_of::<Values>() == 16 && offset_of!(Values, fields) == 8);
    assert!(
        size_of::<Filter>() == 64
            && offset_of!(Filter, flags) == 26
            && offset_of!(Filter, context) == 48
    );
    assert!(size_of::<Output>() == 40 && offset_of!(Output, rights) == 24);
    assert!(
        size_of::<Metadata>() == 280
            && offset_of!(Metadata, pid) == 64
            && offset_of!(Metadata, records) == 216
    );
    assert!(
        size_of::<Request>() == 312
            && offset_of!(Request, remote) == 128
            && offset_of!(Request, proxy_pid) == 264
            && offset_of!(Request, previous) == 272
            && offset_of!(Request, handle) == 288
            && offset_of!(Request, context) == 296
            && offset_of!(Request, context_size) == 304
    );
    assert!(size_of::<Callout>() == 48 && offset_of!(Callout, classify) == 24);
};

#[cfg(test)]
pub use super::test_kernel::*;
#[cfg(not(test))]
unsafe extern "system" {
    pub fn IoCreateDevice(
        driver: *mut Driver,
        extension: u32,
        name: Handle,
        kind: u32,
        attrs: u32,
        exclusive: u8,
        out: *mut Handle,
    ) -> i32;
    pub fn IoDeleteDevice(device: Handle);
    pub fn KeDelayExecutionThread(mode: i8, alertable: u8, interval: *const i64) -> i32;
    pub fn FwpsCalloutRegister1(device: Handle, callout: *const Callout, id: *mut u32) -> i32;
    pub fn FwpsCalloutUnregisterById0(id: u32) -> i32;
    pub fn FwpsRedirectHandleCreate0(provider: *const Guid, flags: u32, out: *mut Handle) -> i32;
    pub fn FwpsRedirectHandleDestroy0(handle: Handle);
    pub fn FwpsQueryConnectionRedirectState0(
        records: Handle,
        handle: Handle,
        ctx: *mut Handle,
    ) -> u32;
    pub fn FwpsAcquireClassifyHandle0(context: Handle, flags: u32, out: *mut u64) -> i32;
    pub fn FwpsAcquireWritableLayerDataPointer0(
        classify: u64,
        id: u64,
        flags: u32,
        request: *mut Handle,
        result: *mut Output,
    ) -> i32;
    pub fn FwpsReleaseClassifyHandle0(classify: u64);
    pub fn FwpsApplyModifiedLayerData0(classify: u64, request: Handle, flags: u32);
    pub fn ExAllocatePool2(flags: u64, len: usize, tag: u32) -> Handle;
    pub fn ExFreePoolWithTag(data: Handle, tag: u32);
}
