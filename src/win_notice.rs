//! Native, non-activating notice. Runs on one UI thread, receives enums only.
//! No window callback has access to a payload, approval token or network socket.
use crate::notice::Card;
#[cfg(feature = "gateway-tls")]
#[path = "notice/desktop_windows.rs"]
mod desktop;
#[cfg(feature = "gateway-tls")]
pub(crate) use desktop::Owner;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::{
        COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject, GetSysColorBrush, UpdateWindow,
    },
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

const CLOSE: usize = 51;
const DETAIL: usize = 52;
const TEXT: i32 = 53;
const TITLE: i32 = 54;
const DETAILS: i32 = 55;
const WIDTH: i32 = 400;
const HEIGHT: i32 = 194;
const TEXT_WIDTH: i32 = 370;
const TEXT_HEIGHT: i32 = 44;

type Control = (&'static str, &'static str, i32, i32, i32, i32, i32);

fn controls(extra: i32) -> [Control; 5] {
    [
        ("STATIC", "", TITLE, 16, 14, 370, 24),
        ("STATIC", "", TEXT, 16, 45, TEXT_WIDTH, TEXT_HEIGHT + extra),
        (
            "STATIC",
            "请在原应用检查输入、历史、附件与工具结果。关闭提示不会发送内容。",
            DETAILS,
            16,
            90 + extra,
            370,
            42,
        ),
        (
            "BUTTON",
            "查看原因",
            DETAIL as i32,
            171,
            140 + extra,
            100,
            34,
        ),
        ("BUTTON", "知道了", CLOSE as i32, 283, 140 + extra, 98, 34),
    ]
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
/// Invoke the registered browser directly. Do not look up an executable in
/// the current directory or place the private launch link in an audit log.
pub fn launch_loopback(url: &str) -> bool {
    if !url.starts_with("http://127.0.0.1:") {
        return false;
    }
    // SAFETY: the target is generated from our bound port and random secret,
    // both strings are UTF-16, NUL-terminated, and live for the call.
    let result = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            wide(url).as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    result as usize > 32
}

#[cfg(feature = "gateway-tls")]
mod owned {
    use super::*;
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Phase {
        Preparing,
        Visible,
        Closing,
        Acknowledged,
        Lost,
    }

    // One controlled popup per inbox thread. Store values only, never a pointer
    // into a Window or an application-supplied message buffer.
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Display {
        handle: usize,
        owner: Owner,
        timer: usize,
        due: Instant,
        phase: Phase,
    }
    thread_local! {
        static DISPLAY: Cell<Option<Display>> = const { Cell::new(None) };
        static NEXT_TIMER: Cell<usize> = const { Cell::new(2) };
    }

    fn current(hwnd: HWND) -> Option<Display> {
        DISPLAY
            .try_with(Cell::get)
            .ok()
            .flatten()
            .filter(|d| d.handle == hwnd as usize)
    }

    // Win32 calls can synchronously dispatch nested messages. Only commit a
    // transition if nothing replaced or invalidated the original display.
    fn replace(old: Option<Display>, new: Option<Display>) -> bool {
        DISPLAY
            .try_with(|slot| {
                if slot.get() != old {
                    return false;
                }
                slot.set(new);
                true
            })
            .unwrap_or(false)
    }

    pub(super) fn begin(hwnd: HWND, owner: Owner) -> Option<usize> {
        let timer = NEXT_TIMER
            .try_with(|next| {
                let id = next.get();
                next.set(id.checked_add(1)?);
                Some(id)
            })
            .ok()??;
        let display = Display {
            handle: hwnd as usize,
            owner,
            timer,
            due: Instant::now(),
            phase: Phase::Preparing,
        };
        replace(None, Some(display)).then_some(timer)
    }

    pub(super) fn phase(hwnd: HWND, timer: usize) -> Option<Phase> {
        current(hwnd).filter(|d| d.timer == timer).map(|d| d.phase)
    }

    pub(super) fn arm(hwnd: HWND, timer: usize) -> bool {
        let Some(display) = current(hwnd) else {
            return false;
        };
        display.timer == timer
            && display.phase == Phase::Preparing
            && replace(
                Some(display),
                Some(Display {
                    phase: Phase::Visible,
                    due: Instant::now() + Duration::from_secs(8),
                    ..display
                }),
            )
    }

    pub(super) fn lose(hwnd: HWND, timer: usize) {
        if let Some(display) = current(hwnd).filter(|d| d.timer == timer)
            && replace(
                Some(display),
                Some(Display {
                    phase: Phase::Lost,
                    ..display
                }),
            )
        {
            // SAFETY: the current thread still owns this exact display.
            unsafe {
                KillTimer(hwnd, timer);
                ShowWindow(hwnd, SW_HIDE);
            }
        }
    }

    pub(super) fn timer_due(expected: usize, actual: WPARAM, due: Instant, now: Instant) -> bool {
        expected == actual && now >= due
    }

    pub(super) fn can_close(phase: Phase, owner_available: bool, visible: bool) -> bool {
        phase == Phase::Visible && owner_available && visible
    }

    pub(super) fn own_button(command: WPARAM, source: LPARAM, button: LPARAM) -> bool {
        matches!(command, CLOSE | DETAIL) && source != 0 && source == button
    }

    // Return true only for messages handled instead of the legacy popup code.
    pub(super) fn handle(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> bool {
        let Some(display) = current(hwnd) else {
            return false;
        };
        // SAFETY: the window procedure supplies this thread's own HWND. We
        // compare message arguments by value and never dereference LPARAM.
        unsafe {
            match msg {
                WM_NCDESTROY => {
                    replace(Some(display), None);
                    return false;
                }
                WM_SHOWWINDOW | WM_WINDOWPOSCHANGED | WM_SIZE => {
                    let shown = if msg == WM_SHOWWINDOW {
                        w != 0
                    } else {
                        IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0
                    };
                    if (display.phase == Phase::Visible && !shown)
                        || (display.phase == Phase::Acknowledged && shown)
                    {
                        replace(
                            Some(display),
                            Some(Display {
                                phase: Phase::Lost,
                                ..display
                            }),
                        );
                        KillTimer(hwnd, display.timer);
                    }
                    return false;
                }
                WM_CLOSE if w == 0 && l == 0 => {}
                WM_COMMAND
                    if matches!(w, CLOSE | DETAIL)
                        && own_button(w, l, GetDlgItem(hwnd, w as i32) as LPARAM) => {}
                WM_TIMER if l == 0 && timer_due(display.timer, w, display.due, Instant::now()) => {}
                WM_TIMER | WM_COMMAND | WM_CLOSE => return true,
                _ => return false,
            }
            if display.phase != Phase::Visible {
                return true;
            }
            if !can_close(
                display.phase,
                display.owner.available(),
                IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0,
            ) {
                lose(hwnd, display.timer);
                return true;
            }
            let extension = if msg == WM_COMMAND && w == DETAIL {
                ShowWindow(GetDlgItem(hwnd, DETAILS), SW_SHOWNOACTIVATE);
                Some(12_000)
            } else if msg == WM_TIMER {
                let mut rect = RECT::default();
                let mut point = POINT::default();
                if GetCursorPos(&mut point) == 0 || GetWindowRect(hwnd, &mut rect) == 0 {
                    lose(hwnd, display.timer);
                    return true;
                }
                ((rect.left..rect.right).contains(&point.x)
                    && (rect.top..rect.bottom).contains(&point.y))
                .then_some(1_000)
            } else {
                None
            };
            if let Some(ms) = extension {
                let due = Instant::now() + Duration::from_millis(ms);
                if replace(Some(display), Some(Display { due, ..display }))
                    && SetTimer(hwnd, display.timer, ms as u32, None) == 0
                {
                    lose(hwnd, display.timer);
                }
                return true;
            }
            let closing = Display {
                phase: Phase::Closing,
                ..display
            };
            if replace(Some(display), Some(closing)) {
                KillTimer(hwnd, display.timer);
                let hidden = ShowWindow(hwnd, SW_HIDE) != 0 && IsWindowVisible(hwnd) == 0;
                let phase = if hidden && display.owner.available() {
                    Phase::Acknowledged
                } else {
                    Phase::Lost
                };
                replace(Some(closing), Some(Display { phase, ..display }));
            }
            true
        }
    }
}

// SAFETY: Win32 supplies the HWND of this class on its owning thread.
// All strings passed synchronously are nul-terminated and live for the call.
unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    #[cfg(feature = "gateway-tls")]
    if owned::handle(hwnd, msg, w, l) {
        return 0;
    }
    unsafe {
        match msg {
            WM_MOUSEACTIVATE => MA_NOACTIVATE as _,
            WM_COMMAND if w & 65535 == DETAIL => {
                ShowWindow(GetDlgItem(hwnd, DETAILS), SW_SHOWNOACTIVATE);
                SetTimer(hwnd, 1, 12000, None);
                0
            }
            WM_TIMER => {
                let mut rect = RECT::default();
                let mut point = POINT::default();
                if GetCursorPos(&mut point) != 0
                    && GetWindowRect(hwnd, &mut rect) != 0
                    && (rect.left..rect.right).contains(&point.x)
                    && (rect.top..rect.bottom).contains(&point.y)
                {
                    SetTimer(hwnd, 1, 1000, None);
                } else {
                    KillTimer(hwnd, 1);
                    ShowWindow(hwnd, SW_HIDE);
                }
                0
            }
            WM_COMMAND if w & 65535 == CLOSE => {
                KillTimer(hwnd, 1);
                ShowWindow(hwnd, SW_HIDE);
                0
            }
            WM_CLOSE => {
                KillTimer(hwnd, 1);
                ShowWindow(hwnd, SW_HIDE);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}
fn area() -> Option<RECT> {
    let mut area = RECT::default();
    // SAFETY: SPI_GETWORKAREA writes exactly a RECT into the provided buffer.
    (unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0) } != 0)
        .then_some(area)
}

fn card_position(screen: &RECT, height: i32) -> Option<(i32, i32)> {
    // Check even an unwrapped card. The authenticated inbox keeps an
    // unpresentable notice pending for the same interactive session.
    let x = screen.right.checked_sub(WIDTH)?.checked_sub(18)?;
    let y = screen.bottom.checked_sub(height)?.checked_sub(18)?;
    (x >= screen.left && y >= screen.top).then_some((x, y))
}

pub struct Window {
    hwnd: HWND,
    extra: i32,
    #[cfg(feature = "gateway-tls")]
    timer: usize,
}

#[cfg(feature = "gateway-tls")]
fn observed_visibility(exists: bool, visible: bool, phase: owned::Phase) -> Option<bool> {
    match (exists, visible, phase) {
        (true, true, owned::Phase::Visible) => Some(true),
        (true, false, owned::Phase::Acknowledged) => Some(false),
        _ => None,
    }
}

impl Window {
    pub fn create() -> Option<Self> {
        let class = wide("RustGateway.LoopbackNotice.v1");
        // SAFETY: the class copies its name and control labels. All handles
        // originate from this thread, parent destruction owns the child windows.
        unsafe {
            let instance = GetModuleHandleW(null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                lpszClassName: class.as_ptr(),
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                class.as_ptr(),
                wide("RustGateway").as_ptr(),
                WS_POPUP | WS_BORDER,
                0,
                0,
                WIDTH,
                HEIGHT,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if hwnd.is_null() {
                return None;
            }
            let window = Self {
                hwnd,
                extra: 0,
                #[cfg(feature = "gateway-tls")]
                timer: 0,
            };
            for (kind, label, id, x, y, width, height) in controls(0) {
                let child = CreateWindowExW(
                    0,
                    wide(kind).as_ptr(),
                    wide(label).as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    x,
                    y,
                    width,
                    height,
                    hwnd,
                    id as usize as HMENU,
                    instance,
                    null(),
                );
                if child.is_null() {
                    return None;
                }
                SendMessageW(
                    child,
                    WM_SETFONT,
                    GetStockObject(DEFAULT_GUI_FONT) as WPARAM,
                    1,
                );
            }
            Some(window)
        }
    }
    pub fn show(&mut self, card: Card) {
        self.present(card, || true);
    }

    fn measured_body(&self, text: &[u16]) -> Option<i32> {
        use windows_sys::Win32::Graphics::Gdi::{
            DT_CALCRECT, DT_NOPREFIX, DT_WORDBREAK, DrawTextW, GetDC, HGDIOBJ, ReleaseDC,
            SelectObject,
        };
        let length = i32::try_from(text.strip_suffix(&[0])?.len()).ok()?;
        let mut rect = RECT {
            right: TEXT_WIDTH,
            ..Default::default()
        };
        // SAFETY: measure only this window's own fixed notice text with the
        // font assigned to its static control. DT_CALCRECT does not paint.
        // Restore the borrowed font and release the DC on the creating thread.
        unsafe {
            let body = GetDlgItem(self.hwnd, TEXT);
            if body.is_null() {
                return None;
            }
            let font = SendMessageW(body, WM_GETFONT, 0, 0) as HGDIOBJ;
            if font.is_null() {
                return None;
            }
            let dc = GetDC(body);
            if dc.is_null() {
                return None;
            }
            let old = SelectObject(dc, font);
            if old.is_null() {
                ReleaseDC(body, dc);
                return None;
            }
            let height = DrawTextW(
                dc,
                text.as_ptr(),
                length,
                &mut rect,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            SelectObject(dc, old);
            ReleaseDC(body, dc);
            (height > 0 && rect.right <= TEXT_WIDTH).then_some(height)
        }
    }

    #[cfg(feature = "gateway-tls")]
    pub(crate) fn visible(&self) -> Option<bool> {
        // SAFETY: the HWND belongs to this UI thread and is never shared.
        unsafe {
            if self.timer == 1 {
                return (IsWindow(self.hwnd) != 0).then(|| IsWindowVisible(self.hwnd) != 0);
            }
            let phase = owned::phase(self.hwnd, self.timer)?;
            observed_visibility(
                IsWindow(self.hwnd) != 0,
                IsWindowVisible(self.hwnd) != 0 && IsIconic(self.hwnd) == 0,
                phase,
            )
        }
    }

    #[cfg(feature = "gateway-tls")]
    pub(crate) fn acknowledged(&self) -> bool {
        self.timer > 1 && self.visible() == Some(false)
    }

    #[cfg(all(test, feature = "gateway-tls"))]
    pub(crate) fn queue_late_close_for_test(&self) {
        // The thread-local registration also covers a confirmed, hidden
        // popup until its owner destroys it. Deliberately do not pump here.
        assert!(self.timer > 1 && owned::phase(self.hwnd, self.timer).is_some());
        // SAFETY: post only scalar messages to this thread's own generation.
        unsafe {
            assert!(IsWindow(self.hwnd) != 0);
            assert!(PostMessageW(self.hwnd, WM_CLOSE, 0, 0) != 0);
            assert!(PostMessageW(self.hwnd, WM_TIMER, self.timer, 0) != 0);
        }
    }

    #[cfg(feature = "gateway-tls")]
    pub(crate) fn present_owned(
        &mut self,
        card: Card,
        owner: Owner,
        available: impl FnOnce() -> bool,
    ) -> bool {
        // A WM_CLOSE carries no generation. Allocate the replacement while the
        // old handle is still live so queued messages cannot close a new card.
        if self.timer != 0 {
            let Some(fresh) = Self::create() else {
                owned::lose(self.hwnd, self.timer);
                return false;
            };
            *self = fresh;
        }
        let Some(timer) = owned::begin(self.hwnd, owner) else {
            return false;
        };
        self.timer = timer;
        if self.render(card, || available() && owner.available(), timer)
            && owner.available()
            && owned::phase(self.hwnd, timer) == Some(owned::Phase::Visible)
        {
            return true;
        }
        owned::lose(self.hwnd, timer);
        false
    }

    pub(crate) fn present(&mut self, card: Card, available: impl FnOnce() -> bool) -> bool {
        #[cfg(feature = "gateway-tls")]
        {
            if self.timer > 1 {
                owned::lose(self.hwnd, self.timer);
                return false;
            }
            self.timer = 1;
        }
        self.render(card, available, 1)
    }

    fn render(&mut self, card: Card, available: impl FnOnce() -> bool, timer_id: usize) -> bool {
        let Some(screen) = area() else { return false };
        let message = wide(&card.message());
        let extra = if card.operation == rustgateway::Operation::FileUpload {
            let Some(measured) = self.measured_body(&message) else {
                return false;
            };
            (measured.saturating_add(2) - TEXT_HEIGHT).max(0)
        } else {
            0
        };
        let Some(height) = HEIGHT.checked_add(extra) else {
            return false;
        };
        let Some((x, y)) = card_position(&screen, height) else {
            return false;
        };
        // SAFETY: self owns this window on this thread. Text is restricted
        // to fixed translations of enums and a bounded repetition count.
        unsafe {
            let h = self.hwnd;
            if extra != self.extra {
                for (_, _, id, x, y, w, hgt) in controls(extra) {
                    if MoveWindow(GetDlgItem(h, id), x, y, w, hgt, 1) == 0 {
                        return false;
                    }
                }
                self.extra = extra;
            }
            if SetWindowTextW(GetDlgItem(h, TITLE), wide(&card.title()).as_ptr()) == 0
                || SetWindowTextW(GetDlgItem(h, TEXT), message.as_ptr()) == 0
            {
                return false;
            }
            ShowWindow(GetDlgItem(h, DETAILS), SW_HIDE);
            if !available() {
                return false;
            }
            let placed = SetWindowPos(
                h,
                HWND_TOPMOST,
                x,
                y,
                WIDTH,
                height,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            #[cfg(feature = "gateway-tls")]
            if timer_id > 1 && !owned::arm(h, timer_id) {
                return false;
            }
            let timer = SetTimer(h, timer_id, 8000, None);
            let painted = UpdateWindow(h);
            placed != 0 && timer != 0 && painted != 0 && IsWindowVisible(h) != 0
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        #[cfg(feature = "gateway-tls")]
        if self.timer > 1 && owned::phase(self.hwnd, self.timer).is_none() {
            // WM_NCDESTROY already detached this generation.
            return;
        }
        // SAFETY: sole owner, called from the creating thread.
        unsafe {
            DestroyWindow(self.hwnd);
        }
    }
}
pub fn pump() {
    // SAFETY: the thread processes only its own Win32 message queue.
    unsafe {
        let mut m = MSG::default();
        while PeekMessageW(&mut m, null_mut(), 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
}

pub fn probe(card: Card) -> bool {
    let Some(mut window) = Window::create() else {
        return false;
    };
    let Some(screen) = area() else { return false };
    let mut rect = RECT::default();
    window.show(card);
    pump();
    // SAFETY: these handles refer only to this test's own synthetic popup.
    unsafe {
        let h = window.hwnd;
        let visible = IsWindowVisible(h) != 0
            && GetWindowRect(h, &mut rect) != 0
            && GetForegroundWindow() != h;
        SendMessageW(h, WM_COMMAND, DETAIL, 0);
        let detail = IsWindowVisible(GetDlgItem(h, DETAILS)) != 0;
        SendMessageW(h, WM_COMMAND, CLOSE, 0);
        println!(
            "visible={visible}, detail={detail}, right gap={}, bottom gap={}, closed={}",
            screen.right - rect.right,
            screen.bottom - rect.bottom,
            IsWindowVisible(h) == 0
        );
        visible
            && detail
            && IsWindowVisible(h) == 0
            && (10..=30).contains(&(screen.right - rect.right))
            && (10..=30).contains(&(screen.bottom - rect.bottom))
    }
}
#[cfg(test)]
mod tests {
    #[cfg(feature = "gateway-tls")]
    use super::*;

    #[cfg(feature = "gateway-tls")]
    #[test]
    fn an_unexpected_hide_is_not_a_dismissal() {
        use owned::Phase::*;
        assert_eq!(observed_visibility(true, true, Visible), Some(true));
        assert_eq!(observed_visibility(true, false, Acknowledged), Some(false));
        assert_eq!(observed_visibility(false, false, Acknowledged), None);
        assert_eq!(observed_visibility(true, true, Acknowledged), None);
        for phase in [Preparing, Visible, Closing, Lost] {
            assert_eq!(observed_visibility(true, false, phase), None);
        }
    }

    #[cfg(feature = "gateway-tls")]
    #[test]
    fn only_the_original_available_owner_can_close_a_visible_presentation() {
        use owned::Phase::*;
        assert!(owned::can_close(Visible, true, true));
        assert!(!owned::can_close(Visible, false, true));
        assert!(!owned::can_close(Visible, true, false));
        for phase in [Preparing, Lost, Closing, Acknowledged] {
            assert!(!owned::can_close(phase, true, true));
        }
    }

    #[cfg(feature = "gateway-tls")]
    #[test]
    fn stale_timers_and_unrelated_commands_cannot_close_the_current_card() {
        use std::time::{Duration, Instant};
        let due = Instant::now() + Duration::from_secs(8);
        assert!(owned::timer_due(4, 4, due, due));
        assert!(!owned::timer_due(4, 3, due, due));
        assert!(!owned::timer_due(4, 4, due, due - Duration::from_millis(1)));
        assert!(!owned::timer_due(4, 4, due + Duration::from_secs(12), due));
        assert!(owned::own_button(CLOSE, 42, 42));
        assert!(!owned::own_button(CLOSE, 0, 0));
        assert!(!owned::own_button(CLOSE, 42, 43));
        assert!(!owned::own_button(CLOSE | (1 << 16), 42, 42));
    }

    #[test]
    fn every_notice_needs_room_for_the_full_card_and_both_margins() {
        use super::{HEIGHT, RECT, WIDTH, card_position};
        for height in [HEIGHT, HEIGHT + 24, HEIGHT + 90] {
            let exact = RECT {
                left: -700,
                top: -100,
                right: -700 + WIDTH + 18,
                bottom: -100 + height + 18,
            };
            assert_eq!(card_position(&exact, height), Some((-700, -100)));
            let narrow = RECT {
                right: exact.right - 1,
                ..exact
            };
            let short = RECT {
                bottom: exact.bottom - 1,
                ..exact
            };
            assert_eq!(card_position(&narrow, height), None);
            assert_eq!(card_position(&short, height), None);
        }
        let invalid = RECT {
            bottom: i32::MIN,
            right: i32::MIN,
            ..Default::default()
        };
        assert_eq!(card_position(&invalid, HEIGHT), None);
    }

    #[test]
    fn wrapped_upload_text_leaves_room_for_details_and_both_actions() {
        for extra in [0, 24, 48, 90] {
            let [_, body, details, reason, close] = super::controls(extra);
            assert_eq!(body.6, super::TEXT_HEIGHT + extra);
            assert!(body.4 + body.6 < details.4);
            for action in [reason, close] {
                assert!(details.4 + details.6 < action.4);
                assert_eq!(super::HEIGHT + extra - action.4 - action.6, 20);
            }
        }
    }

    #[cfg(feature = "gateway-tls")]
    fn lower_right(screen: RECT, card: RECT) -> bool {
        screen.left <= card.left
            && card.left < card.right
            && screen.top <= card.top
            && card.top < card.bottom
            && (10..=30).contains(&screen.right.saturating_sub(card.right))
            && (10..=30).contains(&screen.bottom.saturating_sub(card.bottom))
    }

    #[cfg(feature = "gateway-tls")]
    impl Window {
        pub(crate) fn check_and_close_gateway_card(&self, expected: Card) {
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetActiveWindow, GetFocus};

            let screen = area().expect("work area unavailable");
            let mut rect = RECT::default();
            let h = self.hwnd;
            // SAFETY: only this test thread's own popup and its controls are
            // queried. GetActiveWindow and GetFocus are local to its input
            // queue. Never look up, activate or restore a foreground window.
            unsafe {
                assert!(GetActiveWindow().is_null() && GetFocus().is_null());
                assert_ne!(GetWindowLongW(h, GWL_EXSTYLE) as u32 & WS_EX_NOACTIVATE, 0);
                assert!(IsWindowVisible(h) != 0 && GetWindowRect(h, &mut rect) != 0);
                assert!(
                    lower_right(screen, rect),
                    "card outside bottom-right work area"
                );
                if expected.operation == rustgateway::Operation::FileUpload {
                    let mut body = RECT::default();
                    let mut details = RECT::default();
                    let measured = self
                        .measured_body(&wide(&expected.message()))
                        .expect("cannot measure upload notice");
                    assert!(GetClientRect(GetDlgItem(h, TEXT), &mut body) != 0);
                    assert_eq!(body.right, TEXT_WIDTH);
                    assert!(body.bottom >= measured, "upload text clipped");
                    assert!(GetWindowRect(GetDlgItem(h, TEXT), &mut body) != 0);
                    assert!(GetWindowRect(GetDlgItem(h, DETAILS), &mut details) != 0);
                    assert!(body.bottom < details.top);
                    for id in [DETAIL, CLOSE] {
                        let mut button = RECT::default();
                        assert!(GetWindowRect(GetDlgItem(h, id as i32), &mut button) != 0);
                        assert!(details.bottom < button.top && button.bottom < rect.bottom);
                    }
                }
                for (id, expected) in [(TITLE, expected.title()), (TEXT, expected.message())] {
                    let control = GetDlgItem(h, id);
                    assert!(!control.is_null() && IsWindowVisible(control) != 0);
                    // Leave room for an extra character to detect unexpected suffixes.
                    let mut text = vec![0u16; expected.encode_utf16().count() + 2];
                    let n = GetWindowTextW(control, text.as_mut_ptr(), text.len() as i32);
                    assert!(
                        n > 0
                            && text[..n as usize]
                                .iter()
                                .copied()
                                .eq(expected.encode_utf16())
                    );
                }
                let close = GetDlgItem(h, CLOSE as i32);
                assert!(!close.is_null() && IsWindowVisible(close) != 0);
                SendMessageW(h, WM_COMMAND, CLOSE, close as LPARAM);
                assert!(IsWindowVisible(h) == 0);
                assert!(GetActiveWindow().is_null() && GetFocus().is_null());
            }
        }
    }

    #[cfg(feature = "gateway-tls")]
    #[test]
    #[ignore = "explicit interactive Windows owned notice hide and dismissal check"]
    fn owned_popup_distinguishes_unexpected_hide_from_explicit_close() {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetActiveWindow, GetFocus};
        let owner = Owner::capture().expect("gateway owner unavailable");
        assert!(owner.available(), "owner desktop cannot accept notices");
        let card = Card {
            operation: rustgateway::Operation::Request,
            verdict: rustgateway::Verdict::Privacy,
            location: rustgateway::Location::Attachment(3),
            part: Some(rustgateway::Part::HeaderImage),
            source: "本机模型入口",
            times: 1,
        };
        let mut window = Window::create().expect("synthetic popup unavailable");
        assert!(window.present_owned(card, owner, || true));
        let first = window.timer;
        // SAFETY: messages target only this test thread's own popup. No
        // foreground window lookup, focus transfer or session manipulation.
        unsafe {
            assert!(GetActiveWindow().is_null() && GetFocus().is_null());
            SendMessageW(window.hwnd, WM_COMMAND, CLOSE, 0);
            assert_eq!(window.visible(), Some(true));
            ShowWindow(window.hwnd, SW_HIDE);
            SendMessageW(window.hwnd, WM_CLOSE, 0, 0);
            assert_eq!(window.visible(), None);
            assert!(!window.acknowledged());

            assert!(window.present_owned(card, owner, || true));
            assert_ne!(window.timer, first);
            SendMessageW(window.hwnd, WM_TIMER, first, 0);
            assert_eq!(window.visible(), Some(true));
            SendMessageW(window.hwnd, WM_CLOSE, 0, 0);
            assert!(window.acknowledged());
            assert_eq!(window.visible(), Some(false));
            assert!(!window.present_owned(card, owner, || false));
            assert!(!window.acknowledged());
            assert_eq!(window.visible(), None);
            assert!(GetActiveWindow().is_null() && GetFocus().is_null());
        }
    }

    #[cfg(feature = "gateway-tls")]
    #[test]
    #[ignore = "explicit interactive Windows natural timeout check (8 to 12 seconds)"]
    fn owned_popup_expires_on_its_own_timer() {
        use std::time::{Duration, Instant};
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetActiveWindow, GetFocus};

        let owner = Owner::capture().expect("gateway owner unavailable");
        assert!(owner.available(), "owner desktop cannot accept notices");
        let card = Card {
            operation: rustgateway::Operation::Request,
            verdict: rustgateway::Verdict::Incomplete,
            location: rustgateway::Location::Request,
            part: None,
            source: "隔离自测",
            times: 1,
        };
        let mut window = Window::create().expect("synthetic popup unavailable");
        let h = window.hwnd;
        let start = Instant::now();
        let limit = Duration::from_secs(12);
        // On this fresh window the pre-show check runs after setting the labels.
        // SAFETY: only update our own hidden test controls, before first paint.
        assert!(window.present_owned(card, owner, || unsafe {
            let title = wide("RustGateway   /   隔离自测");
            IsWindowVisible(h) == 0
                && SetWindowTextW(h, title.as_ptr()) != 0
                && SetWindowTextW(GetDlgItem(h, TITLE), title.as_ptr()) != 0
                && SetWindowTextW(
                    GetDlgItem(h, TEXT),
                    wide("隔离自测，正在验证提示自动关闭。\n无需操作，约 8 秒后消失。").as_ptr(),
                ) != 0
        }));
        assert_eq!(window.visible(), Some(true));
        while start.elapsed() < limit {
            assert!(owner.available(), "owner desktop unavailable during test");
            // SAFETY: pump only this fresh popup and its controls. Never post
            // a timer, synthesize clicks, read other windows or change focus.
            unsafe {
                assert!(GetActiveWindow().is_null() && GetFocus().is_null());
                let mut msg = MSG::default();
                let queued = PeekMessageW(&mut msg, h, 0, 0, PM_REMOVE) != 0;
                assert_eq!(window.visible(), Some(true), "closed before timer dispatch");
                if queued {
                    let timer = msg.hwnd == h
                        && msg.message == WM_TIMER
                        && msg.wParam == window.timer
                        && msg.lParam == 0;
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                    if window.acknowledged() {
                        assert!(timer, "closure did not come from this card's timer");
                        assert!((Duration::from_secs(8)..limit).contains(&start.elapsed()));
                        assert_eq!(window.visible(), Some(false));
                        assert!(GetActiveWindow().is_null() && GetFocus().is_null());
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        panic!("natural timeout not observed within the bounded test interval");
    }

    #[cfg(feature = "gateway-tls")]
    #[test]
    fn gateway_probe_rejects_a_clipped_or_misplaced_card() {
        let screen = RECT {
            left: -800,
            top: 40,
            right: 0,
            bottom: 600,
        };
        let card = RECT {
            left: -418,
            top: 388,
            right: -18,
            bottom: 582,
        };
        assert!(lower_right(screen, card));
        assert!(!lower_right(screen, RECT { left: -801, ..card }));
        assert!(!lower_right(screen, RECT { top: 39, ..card }));
        assert!(!lower_right(
            screen,
            RECT {
                bottom: 609,
                ..card
            }
        ));
        assert!(!lower_right(screen, RECT { right: -95, ..card }));
    }

    #[test]
    #[ignore = "explicit interactive Windows check"]
    fn real_nonactivating_popup_is_inside_work_area_and_can_be_closed() {
        assert!(super::probe(super::Card {
            operation: rustgateway::Operation::Request,
            verdict: rustgateway::Verdict::Privacy,
            location: rustgateway::Location::Attachment(3),
            part: Some(rustgateway::Part::HeaderImage),
            source: "本机入口",
            times: 1
        }));
    }
}
