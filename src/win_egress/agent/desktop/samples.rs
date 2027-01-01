//! The trial panel only copies its own fixed synthetic prompts on an explicit
//! button click. It never reads the clipboard, a chat window, or a credential.
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject, GetSysColorBrush},
    System::LibraryLoader::GetModuleHandleW,
    UI::Input::KeyboardAndMouse::{EnableWindow,IsWindowEnabled},
    UI::WindowsAndMessaging::*,
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
const RESULT: i32 = 50;
const EM_SETSEL: u32 = 0x00B1;
// A local button press is a phase boundary only, never proof of sending.
thread_local!{static COPIED:std::cell::Cell<Option<usize>>=const{std::cell::Cell::new(None)};}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: operate on this window's own read-only child edit boxes only.
    // Neither their window handles nor their contents come from another app.
    unsafe {
        let button = (w & 0xffff) as i32;
        match msg {
            WM_COMMAND
                if (10..=12).contains(&button)
                    && (w >> 16) == 0
                    && GetDlgItem(hwnd, button) == l as HWND =>
            {
                let edit = GetDlgItem(hwnd, button + 10);
                if edit.is_null() || IsWindowEnabled(GetDlgItem(hwnd,button))==0{return 0}
                SendMessageW(edit, EM_SETSEL, 0, -1);
                SendMessageW(edit, WM_COPY, 0, 0);
                COPIED.set(Some((button-10)as usize));
                SetWindowTextW(
                    GetDlgItem(hwnd, RESULT),
                    wide(&format!(
                        "已复制第 {} 条样例。请在 WorkBuddy 新任务中粘贴并核对。",
                        button - 9
                    ))
                    .as_ptr(),
                );
                0
            }
            WM_CLOSE => {
                ShowWindow(hwnd, SW_MINIMIZE);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}
pub(super) struct Panel(HWND);
impl Panel {
    pub fn take_action(&self)->Option<usize>{COPIED.take()}
    pub fn enable(&self,position:usize,enabled:bool){
        if position>=3{return;}
        // SAFETY: these controls are children of a live window on the UI thread.
        unsafe{
            let button=GetDlgItem(self.0,10+position as i32);
            if !button.is_null(){
                EnableWindow(button,enabled as i32);
                let text=GetDlgItem(self.0,20+position as i32);
                if !text.is_null(){ShowWindow(text,if enabled {SW_SHOWNOACTIVATE} else {SW_HIDE});}
            }
        }
    }
    pub fn show(questions: &[String; 3], route_only: bool) -> Option<Self> {
        COPIED.set(None);
        let class = wide("RustGateway.WorkBuddy.LabPanel");
        // SAFETY: all UTF-16 strings are live for the synchronous calls.
        // The native controls copy their captions. The parent owns all HWNDs.
        unsafe {
            let instance = GetModuleHandleW(null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                hbrBackground: GetSysColorBrush(COLOR_WINDOW),
                lpszClassName: class.as_ptr(),
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                ..Default::default()
            };
            RegisterClassW(&wc);
            let h = CreateWindowExW(
                0,
                class.as_ptr(),
                wide("RustGateway · WorkBuddy 桌面试验").as_ptr(),
                WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                710,
                310,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if h.is_null() {
                return None;
            }
            let panel = Self(h);
            let add =
                |class: &str, text: &str, id: i32, rect: [i32; 4], style: u32| -> Option<()> {
                    let c = CreateWindowExW(
                        0,
                        wide(class).as_ptr(),
                        wide(text).as_ptr(),
                        WS_CHILD | WS_VISIBLE | style,
                        rect[0],
                        rect[1],
                        rect[2],
                        rect[3],
                        h,
                        id as usize as HMENU,
                        instance,
                        null(),
                    );
                    if c.is_null() {
                        return None;
                    }
                    SendMessageW(c, WM_SETFONT, GetStockObject(DEFAULT_GUI_FONT) as WPARAM, 1);
                    Some(())
                };
            add(
                "STATIC",
                if route_only {
                    "连接诊断。只会拒绝进入诊断入口的隧道连接，未接管的请求仍会出域。"
                } else {
                    "仅供合成测试。每次新建空白任务，进入本机接收端的请求才会计数。"
                },
                1,
                [16, 14, 664, 22],
                0,
            )?;
            add(
                "STATIC",
                "若界面返回真实模型答案或没有命中本机入口，请停止测试并从“关于”菜单退出 WorkBuddy。",
                2,
                [16, 39, 664, 23],
                0,
            )?;
            for (i, q) in questions
                .iter()
                .take(if route_only { 1 } else { 3 })
                .enumerate()
            {
                let i = i as i32;
                add(
                    "EDIT",
                    q,
                    20 + i,
                    [16, 73 + 43 * i, 525, 29],
                    WS_BORDER | ES_READONLY as u32 | ES_AUTOHSCROLL as u32,
                )?;
                add(
                    "BUTTON",
                    ["复制正常题", "复制阻断题", "复制修改题"][i as usize],
                    10 + i,
                    [551, 71 + 43 * i, 122, 32],
                    WS_TABSTOP,
                )?;
            }
            add(
                "STATIC",
                "等待桌面测试请求。复制将覆盖剪贴板，不读取其原有内容。",
                RESULT,
                [16, 210, 660, 44],
                0,
            )?;
            panel.enable(1,false);
            panel.enable(2,false);
            ShowWindow(h, SW_SHOWNOACTIVATE);
            Some(panel)
        }
    }
    pub fn status(&self, text: &str) {
        // SAFETY: child belongs to this window on this thread.
        unsafe {
            SetWindowTextW(GetDlgItem(self.0, RESULT), wide(text).as_ptr());
        }
    }
}
impl Drop for Panel {
    fn drop(&mut self) {
        // SAFETY: RAII owner of the window, on the thread that created it.
        unsafe {
            DestroyWindow(self.0);
        }
    }
}
