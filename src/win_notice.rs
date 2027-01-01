//! Native, non-activating notice. Runs on one UI thread, receives enums only.
//! No window callback has access to a payload, approval token or network socket.
use crate::notice::Card;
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

// SAFETY: Win32 supplies the HWND of this class on its owning thread.
// All strings passed synchronously are nul-terminated and live for the call.
unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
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
pub struct Window {
    hwnd: HWND,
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
            let window = Self { hwnd };
            for (kind, label, id, x, y, width, height) in [
                ("STATIC", "", TITLE, 16, 14, 370, 24),
                ("STATIC", "", TEXT, 16, 45, 370, 44),
                (
                    "STATIC",
                    "请在原应用检查输入、历史、附件与工具结果。关闭提示不会发送内容。",
                    DETAILS,
                    16,
                    90,
                    370,
                    42,
                ),
                ("BUTTON", "查看原因", DETAIL as i32, 171, 140, 100, 34),
                ("BUTTON", "知道了", CLOSE as i32, 283, 140, 98, 34),
            ] {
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
        let Some(screen) = area() else { return };
        // SAFETY: self owns this window on this thread. Text is restricted
        // to fixed translations of enums and a bounded repetition count.
        unsafe {
            let h = self.hwnd;
            SetWindowTextW(GetDlgItem(h, TITLE), wide(&card.title()).as_ptr());
            SetWindowTextW(GetDlgItem(h, TEXT), wide(&card.message()).as_ptr());
            ShowWindow(GetDlgItem(h, DETAILS), SW_HIDE);
            SetWindowPos(
                h,
                HWND_TOPMOST,
                screen.right - WIDTH - 18,
                screen.bottom - HEIGHT - 18,
                WIDTH,
                HEIGHT,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetTimer(h, 1, 8000, None);
            UpdateWindow(h);
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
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
    #[test]
    #[ignore = "explicit interactive Windows check"]
    fn real_nonactivating_popup_is_inside_work_area_and_can_be_closed() {
        assert!(super::probe(super::Card {
            verdict: rustgateway::Verdict::Privacy,
            location: rustgateway::Location::Attachment(3),
            part: Some(rustgateway::Part::HeaderImage),
            source: "本机入口",
            times: 1
        }));
    }
}
