//! Native, non-activating AppKit notice card. Runs on the main thread and
//! receives closed enum values only. No window callback can access a payload,
//! approval token, or network socket.
use crate::notice::{
    Card,
    shared::{
        CLOSE_LABEL, DETAIL_HINT, DETAIL_LABEL, HEIGHT, MARGIN, Phase, TEXT_HEIGHT, TEXT_WIDTH,
        WIDTH,
    },
};
use std::{
    cell::RefCell,
    io,
    rc::Rc,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

#[allow(unsafe_code)]
#[path = "mac_notice/objc.rs"]
mod objc;

const ACTION_NONE: u8 = 0;
const ACTION_CLOSE: u8 = 1;
const ACTION_DETAIL: u8 = 2;
const ACTION_EXPIRE: u8 = 3;
const ACTION_PUMP: u8 = 4;
static ACTION: AtomicU8 = AtomicU8::new(ACTION_NONE);

const NS_BACKING_STORED: usize = 2;
const NS_FLOATING_LEVEL: usize = 3;
const NS_ACTIVATION_ACCESSORY: usize = 1;
const NS_WINDOW_NONACTIVATING_PANEL: usize = 1 << 7;
const NS_WINDOW_UTILITY: usize = 1 << 4;
const CAN_JOIN_ALL_SPACES: usize = 1 << 0;
const TRANSIENT: usize = 1 << 3;
const STATIONARY: usize = 1 << 4;
const IGNORES_CYCLE: usize = 1 << 6;
const NS_BEZEL_ROUNDED: usize = 1;
const TARGET_CLASS: &[u8] = b"RustGatewayNoticeTarget\0";

fn rect(x: i32, y: i32, width: f64, height: f64) -> objc::NSRect {
    objc::NSRect {
        origin: objc::NSPoint {
            x: x as f64,
            y: y as f64,
        },
        size: objc::NSSize { width, height },
    }
}

enum Command {
    Show { card: Card, reply: SyncSender<bool> },
    State { reply: SyncSender<Option<bool>> },
    Acknowledged { reply: SyncSender<bool> },
    Hide,
}

static SENDER: OnceLock<Mutex<Option<mpsc::Sender<Command>>>> = OnceLock::new();

fn channel() -> io::Result<mpsc::Receiver<Command>> {
    let (tx, rx) = mpsc::channel();
    *SENDER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| io::ErrorKind::Other)? = Some(tx);
    Ok(rx)
}

fn call<T>(make: impl FnOnce(SyncSender<T>) -> Command) -> io::Result<T> {
    let tx = SENDER
        .get()
        .and_then(|slot| slot.lock().ok())
        .and_then(|guard| guard.clone())
        .ok_or(io::ErrorKind::NotConnected)?;
    let (reply, done) = mpsc::sync_channel(1);
    tx.send(make(reply))
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    done.recv()
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
}

extern "C" fn on_close(_: *mut objc::c_void, _: *mut objc::c_void, _: *mut objc::c_void) {
    ACTION.store(ACTION_CLOSE, Ordering::Release);
}

extern "C" fn on_detail(_: *mut objc::c_void, _: *mut objc::c_void, _: *mut objc::c_void) {
    ACTION.store(ACTION_DETAIL, Ordering::Release);
}

extern "C" fn on_expire(_: *mut objc::c_void, _: *mut objc::c_void, _: *mut objc::c_void) {
    if ACTION.load(Ordering::Acquire) == ACTION_NONE {
        ACTION.store(ACTION_EXPIRE, Ordering::Release);
    }
}

extern "C" fn on_pump(_: *mut objc::c_void, _: *mut objc::c_void, _: *mut objc::c_void) {
    ACTION.store(ACTION_PUMP, Ordering::Release);
    pump();
}

struct Target(*mut objc::c_void);

impl Target {
    fn install() -> io::Result<Self> {
        unsafe {
            let mut cls = objc::class(TARGET_CLASS);
            if cls.is_null() {
                cls = objc::objc_allocateClassPair(
                    objc::class(b"NSObject\0"),
                    c"RustGatewayNoticeTarget".as_ptr(),
                    0,
                );
                if cls.is_null() {
                    return Err(io::ErrorKind::OutOfMemory.into());
                }
                let signature = c"v@:@".as_ptr();
                let ok = objc::class_addMethod(
                    cls,
                    objc::sel(b"close:\0"),
                    on_close as *mut objc::c_void,
                    signature,
                ) != 0
                    && objc::class_addMethod(
                        cls,
                        objc::sel(b"detail:\0"),
                        on_detail as *mut objc::c_void,
                        signature,
                    ) != 0
                    && objc::class_addMethod(
                        cls,
                        objc::sel(b"expire:\0"),
                        on_expire as *mut objc::c_void,
                        signature,
                    ) != 0
                    && objc::class_addMethod(
                        cls,
                        objc::sel(b"pump:\0"),
                        on_pump as *mut objc::c_void,
                        signature,
                    ) != 0;
                if !ok {
                    return Err(io::ErrorKind::Other.into());
                }
                objc::objc_registerClassPair(cls);
            }
            let instance = objc::objc_msgSend(cls, objc::sel(b"new\0"));
            if instance.is_null() {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            Ok(Self(instance))
        }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        unsafe {
            objc::send(self.0, b"release\0");
        }
    }
}

struct Window {
    handle: *mut objc::c_void,
    body: *mut objc::c_void,
    detail: *mut objc::c_void,
    close_button: *mut objc::c_void,
    timer: *mut objc::c_void,
    target: Rc<Target>,
    expanded: i32,
    phase: Phase,
    due: Instant,
}

impl Window {
    fn create(card: Card, target: Rc<Target>) -> Option<Self> {
        unsafe {
            let screen = objc::send(objc::class(b"NSScreen\0"), b"mainScreen\0");
            if screen.is_null() {
                return None;
            }
            let area = objc::msg_rect(screen, objc::sel(b"visibleFrame\0"));
            let x = (area.origin.x + area.size.width - WIDTH as f64 - MARGIN as f64).round() as i32;
            let y = (area.origin.y + MARGIN as f64).round() as i32;
            if x < area.origin.x as i32 || y < area.origin.y as i32 {
                return None;
            }
            let frame = objc::NSRect {
                origin: objc::NSPoint {
                    x: x as f64,
                    y: y as f64,
                },
                size: objc::NSSize {
                    width: WIDTH as f64,
                    height: HEIGHT as f64,
                },
            };
            let cls = objc::class(b"NSWindow\0");
            let window = objc::msg_init_window(
                objc::objc_msgSend(cls, objc::sel(b"alloc\0")),
                objc::sel(b"initWithContentRect:styleMask:backing:defer:\0"),
                frame,
                NS_WINDOW_NONACTIVATING_PANEL | NS_WINDOW_UTILITY,
                NS_BACKING_STORED,
                0,
            );
            if window.is_null() {
                return None;
            }
            objc::send_bool(window, b"setReleasedWhenClosed:\0", false);
            objc::send_usize(window, b"setLevel:\0", NS_FLOATING_LEVEL);
            objc::send_usize(
                window,
                b"setCollectionBehavior:\0",
                CAN_JOIN_ALL_SPACES | TRANSIENT | STATIONARY | IGNORES_CYCLE,
            );
            objc::send_bool(window, b"setHidesOnDeactivate:\0", false);
            objc::send_bool(window, b"setOpaque:\0", true);
            let content = objc::send(window, b"contentView\0");

            let title = label(
                rect(16, HEIGHT - 38, 370.0, 24.0),
                &card.title(),
                true,
                14.0,
            )?;
            let body = label(
                rect(16, HEIGHT - 89, TEXT_WIDTH as f64, TEXT_HEIGHT as f64),
                &card.message(),
                false,
                12.0,
            )?;
            let hint = label(rect(16, 62, 370.0, 42.0), DETAIL_HINT, false, 11.0)?;
            let detail = button(
                rect(171, 20, 100.0, 34.0),
                DETAIL_LABEL,
                NS_BEZEL_ROUNDED,
                b"detail:\0",
                target.0,
            )?;
            let close_button = button(
                rect(283, 20, 98.0, 34.0),
                CLOSE_LABEL,
                NS_BEZEL_ROUNDED,
                b"close:\0",
                target.0,
            )?;
            for view in [title, body, hint, detail, close_button] {
                objc::send_ptr(content, b"addSubview:\0", view);
                objc::send(view, b"release\0");
            }
            let timer = objc::msg_timer(
                objc::class(b"NSTimer\0"),
                objc::sel(b"scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:\0"),
                8.0,
                target.0,
                objc::sel(b"expire:\0"),
                std::ptr::null_mut(),
                0,
            );
            objc::send(window, b"orderFront:\0");
            Some(Self {
                handle: window,
                body,
                detail: hint,
                close_button,
                timer,
                target,
                expanded: 0,
                phase: Phase::Visible,
                due: Instant::now() + Duration::from_secs(8),
            })
        }
    }

    fn visible(&self) -> Option<bool> {
        unsafe { Some(objc::msg_bool(self.handle, objc::sel(b"isVisible\0")) != 0) }
    }

    fn extend(&mut self, extra_ms: u64) {
        unsafe {
            if !self.timer.is_null() {
                objc::send(self.timer, b"invalidate\0");
            }
            self.timer = objc::msg_timer(
                objc::class(b"NSTimer\0"),
                objc::sel(b"scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:\0"),
                extra_ms as f64 / 1000.0,
                self.target.0,
                objc::sel(b"expire:\0"),
                std::ptr::null_mut(),
                0,
            );
            self.due = Instant::now() + Duration::from_millis(extra_ms);
        }
    }

    fn dismiss(&mut self) -> bool {
        unsafe {
            if !self.timer.is_null() {
                objc::send(self.timer, b"invalidate\0");
                self.timer = std::ptr::null_mut();
            }
            objc::send(self.handle, b"orderOut:\0");
            let hidden = objc::msg_bool(self.handle, objc::sel(b"isVisible\0")) == 0;
            if hidden {
                self.phase = Phase::Acknowledged;
                ACTION.store(ACTION_NONE, Ordering::Release);
            }
            hidden
        }
    }

    fn show_detail(&mut self) {
        if self.expanded != 0 {
            return;
        }
        self.expanded = 12;
        unsafe {
            objc::send_bool(self.detail, b"setHidden:\0", false);
            let f = objc::msg_rect(self.body, objc::sel(b"frame\0"));
            let grown = objc::NSRect {
                origin: f.origin,
                size: objc::NSSize {
                    width: f.size.width,
                    height: f.size.height + self.expanded as f64,
                },
            };
            objc::msg_set_frame(self.body, objc::sel(b"setFrame:\0"), grown);
            let bf = objc::msg_rect(self.close_button, objc::sel(b"frame\0"));
            let moved = objc::NSRect {
                origin: objc::NSPoint {
                    x: bf.origin.x,
                    y: bf.origin.y + self.expanded as f64,
                },
                size: bf.size,
            };
            objc::msg_set_frame(self.close_button, objc::sel(b"setFrame:\0"), moved);
        }
        ACTION.store(ACTION_NONE, Ordering::Release);
        self.extend(12_000);
    }

    fn hovered(&self) -> bool {
        unsafe {
            let point = objc::msg_point(objc::class(b"NSEvent\0"), objc::sel(b"mouseLocation\0"));
            let frame = objc::msg_rect(self.handle, objc::sel(b"frame\0"));
            point.x >= frame.origin.x
                && point.x <= frame.origin.x + frame.size.width
                && point.y >= frame.origin.y
                && point.y <= frame.origin.y + frame.size.height
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            if !self.timer.is_null() {
                objc::send(self.timer, b"invalidate\0");
            }
            objc::send(self.handle, b"close\0");
            objc::send(self.handle, b"release\0");
        }
    }
}

unsafe fn label(
    frame: objc::NSRect,
    text: &str,
    bold: bool,
    size: f64,
) -> Option<*mut objc::c_void> {
    unsafe {
        let view = objc::msg_init_frame(
            objc::objc_msgSend(objc::class(b"NSTextField\0"), objc::sel(b"alloc\0")),
            objc::sel(b"initWithFrame:\0"),
            frame,
        );
        if view.is_null() {
            return None;
        }
        objc::send_bool(view, b"setBezeled:\0", false);
        objc::send_bool(view, b"setDrawsBackground:\0", false);
        objc::send_bool(view, b"setEditable:\0", false);
        objc::send_bool(view, b"setSelectable:\0", false);
        let font_name = if bold {
            b"boldSystemFontOfSize:\0".as_slice()
        } else {
            b"systemFontOfSize:\0".as_slice()
        };
        let font = objc::send_f64(objc::class(b"NSFont\0"), font_name, size);
        objc::send_ptr(view, b"setFont:\0", font);
        objc::send_str(view, b"setStringValue:\0", text);
        Some(view)
    }
}

unsafe fn button(
    frame: objc::NSRect,
    title: &str,
    bezel: usize,
    action: &[u8],
    target: *mut objc::c_void,
) -> Option<*mut objc::c_void> {
    unsafe {
        let view = objc::msg_init_frame(
            objc::objc_msgSend(objc::class(b"NSButton\0"), objc::sel(b"alloc\0")),
            objc::sel(b"initWithFrame:\0"),
            frame,
        );
        if view.is_null() {
            return None;
        }
        objc::send_usize(view, b"setBezelStyle:\0", bezel);
        objc::send_str(view, b"setTitle:\0", title);
        objc::send_ptr(view, b"setTarget:\0", target);
        objc::send_ptr(view, b"setAction:\0", objc::sel(action));
        Some(view)
    }
}

struct Ui {
    target: Rc<Target>,
    window: Option<Window>,
}

impl Ui {
    fn new() -> io::Result<Self> {
        let existing = BOOTSTRAP_TARGET.with(|slot| slot.borrow().as_ref().map(Rc::clone));
        let target = match existing {
            Some(target) => target,
            None => Rc::new(Target::install()?),
        };
        Ok(Self {
            target,
            window: None,
        })
    }

    fn show(&mut self, card: Card) -> bool {
        ACTION.store(ACTION_NONE, Ordering::Release);
        match Window::create(card, Rc::clone(&self.target)) {
            Some(window) => {
                self.window = Some(window);
                true
            }
            None => false,
        }
    }

    fn state(&mut self) -> Option<bool> {
        let window = self.window.as_mut()?;
        let action = ACTION.load(Ordering::Acquire);
        match action {
            ACTION_CLOSE => {
                if window.dismiss() {
                    Some(false)
                } else {
                    None
                }
            }
            ACTION_DETAIL => {
                window.show_detail();
                Some(true)
            }
            ACTION_EXPIRE => {
                if window.hovered() {
                    ACTION.store(ACTION_NONE, Ordering::Release);
                    window.extend(1_000);
                    Some(true)
                } else {
                    window.phase = Phase::Lost;
                    None
                }
            }
            _ => window.visible(),
        }
    }

    fn acknowledged(&self) -> bool {
        self.window.as_ref().is_some_and(|window| {
            ACTION.load(Ordering::Acquire) == ACTION_CLOSE && window.visible() == Some(false)
        })
    }

    fn hide(&mut self) {
        self.window = None;
        ACTION.store(ACTION_NONE, Ordering::Release);
    }
}

pub(crate) fn bootstrap() -> io::Result<()> {
    let rx = channel()?;
    RECEIVER.with(|slot| *slot.borrow_mut() = Some(rx));
    unsafe {
        let app = objc::send(objc::class(b"NSApplication\0"), b"sharedApplication\0");
        if app.is_null() {
            return Err(io::ErrorKind::Other.into());
        }
        objc::send_usize(app, b"setActivationPolicy:\0", NS_ACTIVATION_ACCESSORY);
        let target = Rc::new(Target::install()?);
        BOOTSTRAP_TARGET.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&target)));
        let ticker = objc::msg_timer(
            objc::class(b"NSTimer\0"),
            objc::sel(b"scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:\0"),
            0.04,
            target.0,
            objc::sel(b"pump:\0"),
            std::ptr::null_mut(),
            1,
        );
        if ticker.is_null() {
            return Err(io::ErrorKind::Other.into());
        }
    }
    Ok(())
}

pub(crate) fn pump() {
    while let Some(command) =
        RECEIVER.with(|slot| slot.borrow_mut().as_ref().and_then(|rx| rx.try_recv().ok()))
    {
        with_ui(|ui| match command {
            Command::Show { card, reply } => {
                let _ = reply.send(ui.show(card));
            }
            Command::State { reply } => {
                let _ = reply.send(ui.state());
            }
            Command::Acknowledged { reply } => {
                let _ = reply.send(ui.acknowledged());
            }
            Command::Hide => ui.hide(),
        });
    }
}

std::thread_local! {
    static RECEIVER: RefCell<Option<mpsc::Receiver<Command>>> =
        const { RefCell::new(None) };
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    static BOOTSTRAP_TARGET: RefCell<Option<Rc<Target>>> = const { RefCell::new(None) };
}

fn with_ui(f: impl FnOnce(&mut Ui)) {
    UI.with(|slot| {
        let mut guard = slot.borrow_mut();
        if guard.is_none() {
            *guard = Ui::new().ok();
        }
        if let Some(ui) = guard.as_mut() {
            f(ui);
        }
    });
}

pub(crate) fn run_loop() -> io::Result<()> {
    unsafe {
        let app = objc::send(objc::class(b"NSApplication\0"), b"sharedApplication\0");
        objc::send(app, b"run\0");
    }
    RECEIVER.with(|slot| *slot.borrow_mut() = None);
    Ok(())
}

pub(crate) fn stop() {
    unsafe {
        let app = objc::send(objc::class(b"NSApplication\0"), b"sharedApplication\0");
        if !app.is_null() {
            objc::send_ptr(app, b"stop:\0", std::ptr::null_mut());
        }
    }
}

pub(crate) fn show(card: Card) -> bool {
    call(|reply| Command::Show { card, reply }).unwrap_or(false)
}

pub(crate) fn state() -> Option<bool> {
    call(|reply| Command::State { reply }).unwrap_or(None)
}

pub(crate) fn acknowledged() -> bool {
    call(|reply| Command::Acknowledged { reply }).unwrap_or(false)
}

pub(crate) fn hide() {
    if let Some(slot) = SENDER.get()
        && let Ok(guard) = slot.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(Command::Hide);
    }
}
