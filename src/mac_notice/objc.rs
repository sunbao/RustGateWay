//! Minimal Objective-C runtime bindings for the native notice card.
//! Linking only against system frameworks keeps the locked dependency set
//! unchanged; no third-party crate is added for macOS.
#![allow(dead_code)]
pub(super) use std::ffi::c_void;

#[link(name = "objc", kind = "dylib")]
unsafe extern "C" {
    pub(super) fn objc_getClass(name: *const i8) -> *mut c_void;
    pub(super) fn sel_registerName(name: *const i8) -> *mut c_void;
    pub(super) fn objc_msgSend(obj: *mut c_void, sel: *mut c_void) -> *mut c_void;
    #[cfg(target_arch = "x86_64")]
    pub(super) fn objc_msgSend_stret(ret: *mut NSRect, obj: *mut c_void, sel: *mut c_void);
    pub(super) fn objc_allocateClassPair(
        superclass: *mut c_void,
        name: *const i8,
        extra_bytes: usize,
    ) -> *mut c_void;
    pub(super) fn class_addMethod(
        cls: *mut c_void,
        sel: *mut c_void,
        imp: *mut c_void,
        types: *const i8,
    ) -> u8;
    pub(super) fn objc_registerClassPair(cls: *mut c_void);
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct NSPoint {
    pub(super) x: f64,
    pub(super) y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct NSSize {
    pub(super) width: f64,
    pub(super) height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct NSRect {
    pub(super) origin: NSPoint,
    pub(super) size: NSSize,
}

/// Cast objc_msgSend to the exact C ABI of each message. A variadic Rust
/// declaration is deliberately avoided: variadic calls cannot carry NSRect by
/// value and have been observed to mis-pass arguments to AppKit setters.
macro_rules! messages {
    ($($name:ident ($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        $(
            pub(super) unsafe fn $name(
                obj: *mut c_void,
                sel: *mut c_void,
                $($arg: $ty,)*
            ) -> $ret {
                let send: unsafe extern "C" fn(*mut c_void, *mut c_void $(, $ty)*) -> $ret =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
                unsafe { send(obj, sel $(, $arg)*) }
            }
        )*
    };
}

messages! {
    msg_init_window(rect: NSRect, style: usize, backing: usize, defer: u8) -> *mut c_void;
    msg_init_frame(frame: NSRect) -> *mut c_void;
    msg_timer(interval: f64, target: *mut c_void, action: *mut c_void, info: *mut c_void, repeats: u8) -> *mut c_void;
    msg_set_frame(frame: NSRect) -> ();
    msg_bool() -> u8;
    msg_point() -> NSPoint;
    send_raw() -> *mut c_void;
    send_usize_raw(arg: usize) -> *mut c_void;
    send_ptr_raw(arg: *mut c_void) -> *mut c_void;
    send_bool_raw(arg: u32) -> *mut c_void;
    send_f64_raw(arg: f64) -> *mut c_void;
    send_str_raw(arg: *const i8) -> *mut c_void;
}

pub(super) unsafe fn msg_rect(obj: *mut c_void, sel: *mut c_void) -> NSRect {
    unsafe {
        #[cfg(target_arch = "aarch64")]
        {
            let send: unsafe extern "C" fn(*mut c_void, *mut c_void) -> NSRect =
                std::mem::transmute(objc_msgSend as *const c_void);
            send(obj, sel)
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut rect = NSRect::default();
            objc_msgSend_stret(&mut rect, obj, sel);
            rect
        }
    }
}

pub(super) unsafe fn class(name: &[u8]) -> *mut c_void {
    unsafe { objc_getClass(name.as_ptr().cast()) }
}

pub(super) unsafe fn sel(name: &[u8]) -> *mut c_void {
    unsafe { sel_registerName(name.as_ptr().cast()) }
}

pub(super) unsafe fn send(obj: *mut c_void, name: &[u8]) -> *mut c_void {
    unsafe { send_raw(obj, sel(name)) }
}

pub(super) unsafe fn send_usize(obj: *mut c_void, name: &[u8], arg: usize) -> *mut c_void {
    unsafe { send_usize_raw(obj, sel(name), arg) }
}

pub(super) unsafe fn send_ptr(obj: *mut c_void, name: &[u8], arg: *mut c_void) -> *mut c_void {
    unsafe { send_ptr_raw(obj, sel(name), arg) }
}

pub(super) unsafe fn send_bool(obj: *mut c_void, name: &[u8], arg: bool) -> *mut c_void {
    unsafe { send_bool_raw(obj, sel(name), arg as u32) }
}

pub(super) unsafe fn send_f64(obj: *mut c_void, name: &[u8], arg: f64) -> *mut c_void {
    unsafe { send_f64_raw(obj, sel(name), arg) }
}

pub(super) unsafe fn send_str(obj: *mut c_void, name: &[u8], text: &str) -> *mut c_void {
    unsafe {
        // NSString stringWithUTF8String:
        let string = send_str_raw(
            class(b"NSString\0"),
            sel(b"stringWithUTF8String:\0"),
            text.as_ptr().cast(),
        );
        send_str_raw(obj, sel(name), string.cast())
    }
}
