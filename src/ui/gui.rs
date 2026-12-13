//! The progress window: plain Win32 (user32/gdi32/kernel32 only, classic BUTTON controls, no
//! comctl32 v6), everything else owner-drawn with GDI into a back buffer. Runs on its own
//! thread; events arrive through an mpsc channel plus a `WM_APP` wake-up, and a 250 ms timer
//! keeps the running counters fresh. Per-monitor DPI aware (V2) when the system supports it;
//! every size is in 96-DPI units scaled by the window's DPI.
//!
//! Re-entrancy: the window state lives in a thread-local `RefCell` and is only ever borrowed
//! with `try_borrow_mut` (a nested message loop, e.g. the MessageBox, simply skips work).
//! Windows are destroyed only from the posted [`WM_APP_CLOSE`], never while borrowed.

use std::cell::RefCell;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, BitBlt, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DEFAULT_CHARSET, DIB_RGB_COLORS, DRAW_TEXT_FORMAT, DT_CALCRECT, DT_CENTER, DT_END_ELLIPSIS,
    DT_LEFT, DT_NOPREFIX, DT_PATH_ELLIPSIS, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, GetDC, GetDIBits,
    GetDeviceCaps, GetMonitorInfoW, HDC, HFONT, HGDIOBJ, InvalidateRect, LOGPIXELSY,
    MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    ReleaseDC, SRCCOPY, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
    DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW, GetWindowRect, HMENU, IDC_ARROW,
    IDYES, KillTimer, LoadCursorW, MB_DEFBUTTON2, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK,
    MB_YESNO, MINMAXINFO, MSG, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW,
    SW_HIDE, SW_SHOW, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetTimer,
    SetWindowPos, ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_PAINT,
    WM_SETFONT, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_CHILD, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
    WS_TABSTOP,
};
use windows::core::{PCWSTR, s, w};

use super::state::{GuiState, Stage, Tone};
use super::{GuiOptions, UiEvent};

const WM_APP_EVENTS: u32 = WM_APP + 1;
const WM_APP_CLOSE: u32 = WM_APP + 2;
const WM_APP_SHOT: u32 = WM_APP + 3;
const TIMER_ID: usize = 1;

const ID_OPEN: usize = 101;
const ID_COPY: usize = 102;
const ID_SKIP: usize = 103;
const ID_CLOSE: usize = 104;

/// Client size in 96-DPI units.
const CLIENT_W: i32 = 720;
const CLIENT_H: i32 = 620;
const MARGIN: i32 = 16;

// Colours.
const BG: (u8, u8, u8) = (250, 250, 250);
const TEXT: (u8, u8, u8) = (30, 30, 30);
const GRAY: (u8, u8, u8) = (105, 105, 105);
const LIGHT: (u8, u8, u8) = (160, 160, 160);
const BLUE: (u8, u8, u8) = (0, 95, 184);
const GREEN: (u8, u8, u8) = (16, 124, 16);
const ORANGE: (u8, u8, u8) = (176, 82, 0);
const RED: (u8, u8, u8) = (196, 43, 28);
const TRACK: (u8, u8, u8) = (222, 222, 222);
const BORDER: (u8, u8, u8) = (200, 200, 200);
const DONE_BG: (u8, u8, u8) = (226, 244, 224);
const PANEL_BG: (u8, u8, u8) = (237, 242, 250);
const LOG_BG: (u8, u8, u8) = (243, 243, 243);

// Win32 bits outside the enabled windows-crate features (kept local, like stress.rs).
mod ffi {
    use std::ffi::c_void;

    #[link(name = "user32")]
    unsafe extern "system" {
        pub fn PrintWindow(hwnd: *mut c_void, hdc: *mut c_void, flags: u32) -> i32;
        pub fn OpenClipboard(hwnd: *mut c_void) -> i32;
        pub fn EmptyClipboard() -> i32;
        pub fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
        pub fn CloseClipboard() -> i32;
        pub fn EnableWindow(hwnd: *mut c_void, enable: i32) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        pub fn GlobalLock(mem: *mut c_void) -> *mut c_void;
        pub fn GlobalUnlock(mem: *mut c_void) -> i32;
        pub fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    }
    pub const GMEM_MOVEABLE: u32 = 0x0002;
    pub const CF_UNICODETEXT: u32 = 13;
    pub const PW_RENDERFULLCONTENT: u32 = 2;
}

fn rgb(c: (u8, u8, u8)) -> COLORREF {
    COLORREF(u32::from(c.0) | u32::from(c.1) << 8 | u32::from(c.2) << 16)
}

fn hwnd_of(h: isize) -> HWND {
    HWND(h as *mut c_void)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `m:ss`
fn mmss(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

// =============================================================================================
// DPI (resolved at run time: missing on old systems, never needed to start)
// =============================================================================================

fn user32_proc(name: windows::core::PCSTR) -> Option<unsafe extern "system" fn() -> isize> {
    // SAFETY: user32 is loaded (we import from it); the name is NUL-terminated.
    unsafe {
        let m = GetModuleHandleW(w!("user32.dll")).ok()?;
        GetProcAddress(m, name)
    }
}

fn set_dpi_awareness() {
    type SetCtx = unsafe extern "system" fn(isize) -> i32;
    type SetAware = unsafe extern "system" fn() -> i32;
    if let Some(f) = user32_proc(s!("SetProcessDpiAwarenessContext")) {
        // SAFETY: documented signature BOOL(DPI_AWARENESS_CONTEXT); -4 = PER_MONITOR_AWARE_V2.
        let f: SetCtx = unsafe { std::mem::transmute(f) };
        // SAFETY: plain call.
        if unsafe { f(-4) } != 0 {
            return;
        }
    }
    if let Some(f) = user32_proc(s!("SetProcessDPIAware")) {
        // SAFETY: documented signature BOOL(void).
        let f: SetAware = unsafe { std::mem::transmute(f) };
        // SAFETY: plain call.
        unsafe { f() };
    }
}

fn dpi_of(hwnd: HWND) -> u32 {
    type GetDpi = unsafe extern "system" fn(HWND) -> u32;
    if let Some(f) = user32_proc(s!("GetDpiForWindow")) {
        // SAFETY: documented signature UINT(HWND).
        let f: GetDpi = unsafe { std::mem::transmute(f) };
        // SAFETY: valid window handle.
        let d = unsafe { f(hwnd) };
        if d > 0 {
            return d;
        }
    }
    // SAFETY: screen DC, released below.
    unsafe {
        let dc = GetDC(None);
        let d = GetDeviceCaps(Some(dc), LOGPIXELSY);
        ReleaseDC(None, dc);
        if d > 0 { d as u32 } else { 96 }
    }
}

// =============================================================================================
// Window state
// =============================================================================================

struct Fonts {
    title: HFONT,
    big: HFONT,
    normal: HFONT,
    bold: HFONT,
    small: HFONT,
    mono: HFONT,
}

impl Fonts {
    fn new(dpi: u32) -> Fonts {
        let mk = |px: i32, weight: i32, face: PCWSTR| {
            // SAFETY: plain GDI object creation; deleted in Drop.
            unsafe {
                CreateFontW(
                    -(px * dpi as i32 / 96),
                    0,
                    0,
                    0,
                    weight,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    CLEARTYPE_QUALITY,
                    0,
                    face,
                )
            }
        };
        Fonts {
            title: mk(23, 600, w!("Segoe UI")),
            big: mk(18, 700, w!("Segoe UI")),
            normal: mk(15, 400, w!("Segoe UI")),
            bold: mk(15, 700, w!("Segoe UI")),
            small: mk(13, 400, w!("Segoe UI")),
            mono: mk(13, 400, w!("Consolas")),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for f in [
            self.title,
            self.big,
            self.normal,
            self.bold,
            self.small,
            self.mono,
        ] {
            // SAFETY: fonts created by us, no longer selected anywhere.
            unsafe {
                let _ = DeleteObject(f.into());
            }
        }
    }
}

struct App {
    hwnd: HWND,
    rx: mpsc::Receiver<UiEvent>,
    state: GuiState,
    dpi: u32,
    fonts: Fonts,
    /// open, copy, skip, close
    buttons: [HWND; 4],
    title: String,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Run `f` on the window state unless it is missing or already borrowed (nested message loop).
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.try_with(|a| {
        let mut b = a.try_borrow_mut().ok()?;
        b.as_mut().map(f)
    })
    .ok()
    .flatten()
}

/// Areas of the client window, in pixels.
#[derive(Default)]
struct Layout {
    grid: Option<RECT>,
    done: Option<RECT>,
    stress: Option<RECT>,
    log: RECT,
    open: Option<RECT>,
    copy: Option<RECT>,
    skip: Option<RECT>,
    close: Option<RECT>,
}

fn rect(l: i32, t: i32, r: i32, b: i32) -> RECT {
    RECT {
        left: l,
        top: t,
        right: r,
        bottom: b,
    }
}

impl App {
    fn px(&self, v: i32) -> i32 {
        v * self.dpi as i32 / 96
    }

    fn client(&self) -> RECT {
        let mut rc = RECT::default();
        // SAFETY: valid window, valid out pointer.
        unsafe {
            let _ = GetClientRect(self.hwnd, &mut rc);
        }
        rc
    }

    /// Height of `s` word-wrapped to `width` in `font`.
    fn text_height(&self, s: &str, width: i32, font: HFONT) -> i32 {
        // SAFETY: window DC, released below.
        unsafe {
            let dc = GetDC(Some(self.hwnd));
            let old = SelectObject(dc, font.into());
            let mut r = rect(0, 0, width.max(1), 0);
            let mut t: Vec<u16> = s.encode_utf16().collect();
            DrawTextW(dc, &mut t, &mut r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            SelectObject(dc, old);
            ReleaseDC(Some(self.hwnd), dc);
            r.bottom - r.top
        }
    }

    fn verdict_text(&self) -> Option<String> {
        self.state.result.as_ref().map(|r| r.verdict.clone())
    }

    fn layout(&self) -> Layout {
        let rc = self.client();
        let (w, h) = (rc.right, rc.bottom);
        let m = self.px(MARGIN);
        let p = |v| self.px(v);
        let mut lay = Layout::default();
        // Header: title 34, mode line 24, progress 26 (+8), activity 24 (+6).
        let mut y = p(12) + p(34) + p(24) + p(34) + p(30);
        let bottom_bar = if self.state.stage >= Stage::Done {
            p(44)
        } else {
            0
        };
        let btn_h = p(30);
        let btn_w = p(120);
        if self.state.stage == Stage::Collecting {
            let n = self.state.rows.len().max(1) as i32;
            let cols = if w >= p(560) { 2 } else { 1 };
            let rows = (n + cols - 1) / cols;
            let gh = rows * p(20) + p(4);
            lay.grid = Some(rect(m, y, w - m, y + gh));
            y += gh + p(10);
        } else {
            if self.state.archive.is_some() {
                let files = self.state.files_to_send().len().max(1) as i32;
                let warn = self
                    .state
                    .archive
                    .as_ref()
                    .is_some_and(|a| a.warning.is_some());
                let ph = p(12)
                    + p(26)
                    + files * p(22)
                    + if warn { p(22) } else { 0 }
                    + p(22)
                    + btn_h
                    + p(14);
                let r = rect(m, y, w - m, y + ph);
                lay.open = Some(rect(
                    r.left + p(12),
                    r.bottom - p(10) - btn_h,
                    r.left + p(12) + btn_w,
                    r.bottom - p(10),
                ));
                lay.copy = Some(rect(
                    r.left + p(20) + btn_w,
                    r.bottom - p(10) - btn_h,
                    r.left + p(20) + 2 * btn_w,
                    r.bottom - p(10),
                ));
                lay.done = Some(r);
                y += ph + p(10);
            }
            let stress_h = if let Some(v) = self.verdict_text() {
                let vh = self.text_height(&v, w - 2 * m - p(24), self.fonts.normal);
                Some(p(12) + p(30) + vh + p(14))
            } else if self.state.stage == Stage::Stress && self.state.stress.is_some() {
                Some(p(12) + p(26) + p(24) + p(28) + p(40) + btn_h + p(12))
            } else if self.state.stress_skipped.is_some() {
                Some(p(12) + p(24) + p(12))
            } else {
                None
            };
            if let Some(sh) = stress_h {
                let r = rect(m, y, w - m, y + sh);
                if self.state.stage == Stage::Stress && self.state.result.is_none() {
                    lay.skip = Some(rect(
                        r.right - p(12) - btn_w,
                        r.bottom - p(12) - btn_h,
                        r.right - p(12),
                        r.bottom - p(12),
                    ));
                }
                lay.stress = Some(r);
                y += sh + p(10);
            }
        }
        lay.log = rect(m, y, w - m, (h - m - bottom_bar).max(y + p(20)));
        if self.state.stage == Stage::Finished {
            lay.close = Some(rect(w - m - btn_w, h - m - btn_h, w - m, h - m));
        }
        lay
    }

    /// Show, hide and move the buttons for the current stage.
    fn place_buttons(&mut self) {
        let lay = self.layout();
        let skipping = self.state.skipping;
        for (i, r) in [lay.open, lay.copy, lay.skip, lay.close]
            .into_iter()
            .enumerate()
        {
            let b = self.buttons[i];
            // SAFETY: our child windows.
            unsafe {
                match r {
                    Some(r) => {
                        let _ = SetWindowPos(
                            b,
                            None,
                            r.left,
                            r.top,
                            r.right - r.left,
                            r.bottom - r.top,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                        let _ = ShowWindow(b, SW_SHOW);
                    }
                    None => {
                        let _ = ShowWindow(b, SW_HIDE);
                    }
                }
                if i == 2 {
                    ffi::EnableWindow(b.0, i32::from(!skipping));
                }
            }
        }
    }

    fn set_fonts(&mut self) {
        self.fonts = Fonts::new(self.dpi);
        for b in self.buttons {
            // SAFETY: our child windows; the font outlives them (replaced only here).
            unsafe {
                SendMessageW(
                    b,
                    WM_SETFONT,
                    Some(WPARAM(self.fonts.normal.0 as usize)),
                    Some(LPARAM(1)),
                );
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Painting
    // ---------------------------------------------------------------------------------------

    fn fill(&self, dc: HDC, r: RECT, c: (u8, u8, u8)) {
        // SAFETY: brush created and deleted here.
        unsafe {
            let b = CreateSolidBrush(rgb(c));
            FillRect(dc, &r, b);
            let _ = DeleteObject(b.into());
        }
    }

    fn frame(&self, dc: HDC, r: RECT, c: (u8, u8, u8)) {
        // SAFETY: brush created and deleted here.
        unsafe {
            let b = CreateSolidBrush(rgb(c));
            FrameRect(dc, &r, b);
            let _ = DeleteObject(b.into());
        }
    }

    fn text(
        &self,
        dc: HDC,
        s: &str,
        r: RECT,
        font: HFONT,
        c: (u8, u8, u8),
        flags: DRAW_TEXT_FORMAT,
    ) {
        if s.is_empty() {
            return;
        }
        let mut t: Vec<u16> = s.encode_utf16().collect();
        let mut r = r;
        // SAFETY: valid DC and buffers.
        unsafe {
            SelectObject(dc, font.into());
            SetTextColor(dc, rgb(c));
            DrawTextW(dc, &mut t, &mut r, flags | DT_NOPREFIX);
        }
    }

    fn line(&self, dc: HDC, s: &str, r: RECT, font: HFONT, c: (u8, u8, u8)) {
        self.text(
            dc,
            s,
            r,
            font,
            c,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );
    }

    fn bar(&self, dc: HDC, r: RECT, frac: f64, c: (u8, u8, u8), label: &str) {
        self.fill(dc, r, TRACK);
        let fw = ((r.right - r.left) as f64 * frac.clamp(0.0, 1.0)) as i32;
        if fw > 0 {
            self.fill(dc, rect(r.left, r.top, r.left + fw, r.bottom), c);
        }
        self.frame(dc, r, BORDER);
        // Label in dark text on the light part, white on the filled part.
        let flags = DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS;
        self.text(
            dc,
            label,
            r,
            self.fonts.small,
            if frac > 0.55 { (255, 255, 255) } else { TEXT },
            flags,
        );
    }

    fn paint(&self, dc: HDC, now: Instant) {
        let rc = self.client();
        let st = &self.state;
        let p = |v| self.px(v);
        let m = p(MARGIN);
        let (w, _h) = (rc.right, rc.bottom);
        self.fill(dc, rc, BG);
        // SAFETY: valid DC.
        unsafe {
            SetBkMode(dc, TRANSPARENT);
        }
        let lay = self.layout();

        // Title + elapsed.
        let mut y = p(12);
        let (title, tcol) = match st.stage {
            Stage::Collecting if st.archive_error.is_some() => ("Something went wrong", RED),
            Stage::Collecting if st.cancelling => {
                ("Stopping - saving what was collected...", ORANGE)
            }
            Stage::Collecting => ("Collecting crash information...", TEXT),
            Stage::Done | Stage::Stress => ("Done - the file is saved", GREEN),
            Stage::Finished if st.archive.is_none() => ("Finished - no file could be written", RED),
            Stage::Finished => ("Finished", GREEN),
        };
        self.line(
            dc,
            title,
            rect(m, y, w - m - p(90), y + p(34)),
            self.fonts.title,
            tcol,
        );
        let el = st
            .collect_secs
            .map_or(st.elapsed(now).as_secs(), |s| s as u64);
        self.text(
            dc,
            &mmss(el),
            rect(w - m - p(90), y, w - m, y + p(34)),
            self.fonts.normal,
            GRAY,
            DT_RIGHT | DT_SINGLELINE | DT_VCENTER,
        );
        y += p(34);

        // Mode line.
        let admin = match st.admin {
            Some(true) => "Administrator: yes".to_string(),
            Some(false) => "Administrator: NO - some data will be missing".to_string(),
            None => String::new(),
        };
        let mut parts: Vec<String> = Vec::new();
        if !st.mode.is_empty() {
            parts.push(st.mode.clone());
        }
        if !admin.is_empty() {
            parts.push(admin);
        }
        if st.days > 0 {
            parts.push(format!("last {} days", st.days));
        }
        let mode_col = if st.admin == Some(false) {
            ORANGE
        } else {
            GRAY
        };
        self.line(
            dc,
            &parts.join("    |    "),
            rect(m, y, w - m, y + p(24)),
            self.fonts.normal,
            mode_col,
        );
        y += p(24) + p(4);

        // Overall progress.
        let (done, total) = st.counts();
        let frac = st.progress(now);
        let label = if st.stage >= Stage::Done || st.archive.is_some() {
            let s = st.summary();
            if s.is_empty() {
                "Collection finished".to_string()
            } else {
                format!("Collection finished: {s}")
            }
        } else if done == total && total > 0 {
            format!(
                "{done} of {total} parts collected - finishing the file ({:.0} %)",
                frac * 100.0
            )
        } else {
            format!("{done} of {total} parts collected ({:.0} %)", frac * 100.0)
        };
        let col = if st.stage >= Stage::Done { GREEN } else { BLUE };
        self.bar(dc, rect(m, y, w - m, y + p(24)), frac, col, &label);
        y += p(24) + p(10);

        // Current activity.
        let running = st.running_text(now);
        let act = if st.stage == Stage::Collecting && !running.is_empty() && !st.cancelling {
            format!("Working on: {running}")
        } else {
            st.activity.clone()
        };
        self.line(
            dc,
            &act,
            rect(m, y, w - m, y + p(24)),
            self.fonts.normal,
            TEXT,
        );

        if let Some(g) = lay.grid {
            self.paint_grid(dc, g, now);
        }
        if let Some(r) = lay.done {
            self.paint_done(dc, r);
        }
        if let Some(r) = lay.stress {
            self.paint_stress(dc, r);
        }
        self.paint_log(dc, lay.log);
    }

    fn paint_grid(&self, dc: HDC, g: RECT, now: Instant) {
        let p = |v| self.px(v);
        let n = self.state.rows.len() as i32;
        if n == 0 {
            return;
        }
        let cols = if g.right - g.left >= p(528) { 2 } else { 1 };
        let per = (n + cols - 1) / cols;
        let cw = (g.right - g.left) / cols;
        for (i, r) in self.state.rows.iter().enumerate() {
            let (c, row) = (i as i32 / per, i as i32 % per);
            let x = g.left + c * cw;
            let y = g.top + row * p(20);
            let (tag, time, tone) = r.display(now);
            let (tcol, ncol) = match tone {
                Tone::Waiting => (LIGHT, GRAY),
                Tone::Running => (BLUE, TEXT),
                Tone::Ok => (GREEN, TEXT),
                Tone::Warn => (ORANGE, TEXT),
                Tone::Bad => (RED, TEXT),
                Tone::Skipped => (LIGHT, GRAY),
            };
            let tag_font = if matches!(tone, Tone::Bad | Tone::Running) {
                self.fonts.bold
            } else {
                self.fonts.normal
            };
            let tag_w = p(74);
            let time_w = p(48);
            self.line(dc, tag, rect(x, y, x + tag_w, y + p(20)), tag_font, tcol);
            self.line(
                dc,
                &r.name,
                rect(x + tag_w, y, x + cw - time_w - p(10), y + p(20)),
                self.fonts.normal,
                ncol,
            );
            self.text(
                dc,
                &time,
                rect(x + cw - time_w - p(10), y, x + cw - p(10), y + p(20)),
                self.fonts.normal,
                GRAY,
                DT_RIGHT | DT_SINGLELINE | DT_VCENTER,
            );
        }
    }

    fn paint_done(&self, dc: HDC, r: RECT) {
        let p = |v| self.px(v);
        let st = &self.state;
        self.fill(dc, r, DONE_BG);
        self.frame(dc, r, GREEN);
        let files = st.files_to_send();
        let (x, xr) = (r.left + p(12), r.right - p(12));
        let mut y = r.top + p(10);
        let head = if files.len() > 1 {
            format!("DONE - please send ALL {} of these files:", files.len())
        } else {
            "DONE - please send this file:".to_string()
        };
        self.line(dc, &head, rect(x, y, xr, y + p(26)), self.fonts.big, GREEN);
        y += p(26);
        if let Some(wn) = st.archive.as_ref().and_then(|a| a.warning.as_deref()) {
            self.line(dc, wn, rect(x, y, xr, y + p(22)), self.fonts.normal, ORANGE);
            y += p(22);
        }
        for f in &files {
            self.text(
                dc,
                &f.display().to_string(),
                rect(x + p(8), y, xr, y + p(22)),
                self.fonts.bold,
                TEXT,
                DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_PATH_ELLIPSIS,
            );
            y += p(22);
        }
        if let Some(a) = &st.archive {
            let mut s = format!(
                "{:.1} MB, collected in {}",
                a.bytes as f64 / 1_048_576.0,
                mmss(a.secs as u64)
            );
            if files.len() > a.files.len() {
                s.push_str(". The small -stress.txt file has the stability test result.");
            }
            self.line(
                dc,
                &s,
                rect(x + p(8), y, xr, y + p(22)),
                self.fonts.small,
                GRAY,
            );
        }
    }

    fn paint_stress(&self, dc: HDC, r: RECT) {
        let p = |v| self.px(v);
        let st = &self.state;
        let (x, xr) = (r.left + p(12), r.right - p(12));
        let mut y = r.top + p(10);
        if let Some(res) = &st.result {
            let col = match res.result.as_str() {
                "PASS" => GREEN,
                "FAIL" => RED,
                "ABORTED" => ORANGE,
                _ => GRAY,
            };
            self.fill(dc, r, PANEL_BG);
            self.frame(dc, r, col);
            self.line(
                dc,
                &format!("STABILITY TEST: {}", res.result),
                rect(x, y, xr, y + p(30)),
                self.fonts.big,
                col,
            );
            y += p(30);
            self.text(
                dc,
                &res.verdict,
                rect(x, y, xr, r.bottom - p(6)),
                self.fonts.normal,
                TEXT,
                DT_LEFT | DT_WORDBREAK,
            );
            return;
        }
        if let Some(why) = &st.stress_skipped {
            self.fill(dc, r, LOG_BG);
            self.frame(dc, r, BORDER);
            self.line(
                dc,
                &format!("Stability test not run: {why}"),
                rect(x, y, xr, y + p(24)),
                self.fonts.normal,
                GRAY,
            );
            return;
        }
        let Some(s) = &st.stress else { return };
        self.fill(dc, r, PANEL_BG);
        self.frame(dc, r, BLUE);
        let head = if s.checking {
            "Stability test: checking the Windows hardware error log...".to_string()
        } else if st.skipping {
            "Stability test: stopping...".to_string()
        } else if s.steps > 0 && s.step > 0 {
            format!(
                "Stability test (CPU and memory): step {} of {} - {}",
                s.step, s.steps, s.phase
            )
        } else {
            "Stability test (CPU and memory): starting...".to_string()
        };
        self.line(dc, &head, rect(x, y, xr, y + p(26)), self.fonts.bold, TEXT);
        y += p(26);
        let label = if s.step > 0 {
            format!("{} left in this step", mmss(s.phase_left))
        } else {
            String::new()
        };
        self.bar(
            dc,
            rect(x, y, xr, y + p(20)),
            s.phase_fraction(),
            BLUE,
            &label,
        );
        y += p(24);
        let errs_col = if s.errors > 0 { RED } else { TEXT };
        let total = format!("Total time left: {}", mmss(s.total_left));
        self.line(
            dc,
            &total,
            rect(x, y, x + p(200), y + p(24)),
            self.fonts.normal,
            TEXT,
        );
        self.line(
            dc,
            &format!("Errors so far: {}", s.errors),
            rect(x + p(200), y, x + p(360), y + p(24)),
            if s.errors > 0 {
                self.fonts.bold
            } else {
                self.fonts.normal
            },
            errs_col,
        );
        self.line(
            dc,
            &s.detail,
            rect(x + p(360), y, xr, y + p(24)),
            self.fonts.normal,
            GRAY,
        );
        y += p(28);
        let skip_w = p(132);
        self.text(
            dc,
            "The PC may get loud and warm. The file above is already saved: if the PC crashes or freezes now, restart it and run crashlogs.exe again.",
            rect(x, y, xr - skip_w, r.bottom - p(8)),
            self.fonts.small,
            GRAY,
            DT_LEFT | DT_WORDBREAK,
        );
    }

    fn paint_log(&self, dc: HDC, r: RECT) {
        let p = |v| self.px(v);
        if r.bottom - r.top < p(16) {
            return;
        }
        self.fill(dc, r, LOG_BG);
        self.frame(dc, r, BORDER);
        let lh = p(16);
        let inner = rect(r.left + p(8), r.top + p(4), r.right - p(8), r.bottom - p(4));
        let n = ((inner.bottom - inner.top) / lh).max(0) as usize;
        let log = &self.state.log;
        let start = log.len().saturating_sub(n);
        let mut y = inner.top;
        for l in log.iter().skip(start) {
            let col = if l.starts_with("[fail]") || l.starts_with("ERROR") {
                RED
            } else if l.starts_with("[warn]") || l.starts_with("WARNING") {
                ORANGE
            } else {
                GRAY
            };
            self.line(
                dc,
                l,
                rect(inner.left, y, inner.right, y + lh),
                self.fonts.mono,
                col,
            );
            y += lh;
        }
    }
}

// =============================================================================================
// Thread, window class, message loop
// =============================================================================================

/// Start the window thread. Returns its handle and the HWND (as isize) once the window is
/// up, or why it could not be created.
pub fn spawn(
    opts: GuiOptions,
    rx: mpsc::Receiver<UiEvent>,
) -> Result<(JoinHandle<()>, isize), String> {
    let (init_tx, init_rx) = mpsc::channel::<Result<isize, String>>();
    let handle = thread::Builder::new()
        .name(format!("{}gui", crate::runner::THREAD_PREFIX))
        .spawn(move || {
            let tx2 = init_tx.clone();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                run(opts, rx, init_tx)
            }));
            if res.is_err() {
                let _ = tx2.send(Err("the window thread panicked".into()));
            }
            APP.with(|a| {
                if let Ok(mut b) = a.try_borrow_mut() {
                    b.take();
                }
            });
        })
        .map_err(|e| format!("cannot start the window thread: {e}"))?;
    match init_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(hwnd)) => Ok((handle, hwnd)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("the window did not come up".into()),
    }
}

fn run(opts: GuiOptions, rx: mpsc::Receiver<UiEvent>, init: mpsc::Sender<Result<isize, String>>) {
    set_dpi_awareness();
    let hwnd = match create(&opts, rx) {
        Ok(h) => h,
        Err(e) => {
            let _ = init.send(Err(e));
            return;
        }
    };
    let _ = init.send(Ok(hwnd.0 as isize));
    let mut msg = MSG::default();
    // SAFETY: standard message loop on this thread's window.
    unsafe {
        loop {
            let r = GetMessageW(&mut msg, None, 0, 0).0;
            if r == 0 || r == -1 {
                break;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn create(opts: &GuiOptions, rx: mpsc::Receiver<UiEvent>) -> Result<HWND, String> {
    let class = w!("crashlogs_progress");
    // SAFETY: plain window class/window creation with static strings; the window procedure
    // lives for the whole process.
    unsafe {
        let hinst: HINSTANCE = GetModuleHandleW(None)
            .map_err(|e| format!("GetModuleHandle: {e}"))?
            .into();
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class,
            ..Default::default()
        };
        if RegisterClassExW(&wc) == 0 {
            return Err(format!(
                "RegisterClassEx: {}",
                windows::core::Error::from_thread()
            ));
        }
        let title = if opts.version.is_empty() {
            "crashlogs".to_string()
        } else {
            format!("crashlogs {}", opts.version)
        };
        let tw = wide(&title);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            PCWSTR(tw.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CLIENT_W,
            CLIENT_H,
            None,
            None,
            Some(hinst),
            None,
        )
        .map_err(|e| format!("CreateWindowEx: {e}"))?;
        let mut buttons = [HWND::default(); 4];
        for (i, (id, label)) in [
            (ID_OPEN, w!("Open folder")),
            (ID_COPY, w!("Copy path")),
            (ID_SKIP, w!("Skip test")),
            (ID_CLOSE, w!("Close")),
        ]
        .into_iter()
        .enumerate()
        {
            buttons[i] = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("BUTTON"),
                label,
                WS_CHILD | WS_TABSTOP,
                0,
                0,
                10,
                10,
                Some(hwnd),
                Some(HMENU(id as *mut c_void)),
                Some(hinst),
                None,
            )
            .map_err(|e| format!("CreateWindowEx(BUTTON): {e}"))?;
        }
        let dpi = dpi_of(hwnd);
        let mut app = App {
            hwnd,
            rx,
            state: GuiState::new(Instant::now()),
            dpi,
            fonts: Fonts::new(dpi),
            buttons,
            title,
        };
        app.set_fonts();
        APP.with(|a| *a.borrow_mut() = Some(app));
        size_and_center(hwnd, dpi);
        with_app(App::place_buttons);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        SetTimer(Some(hwnd), TIMER_ID, 250, None);
        Ok(hwnd)
    }
}

/// Size the window for `dpi` (fitting the monitor's work area) and center it there.
fn size_and_center(hwnd: HWND, dpi: u32) {
    let sc = |v: i32| v * dpi as i32 / 96;
    // SAFETY: valid window; out pointers are valid.
    unsafe {
        let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
        let mut r = rect(0, 0, sc(CLIENT_W), sc(CLIENT_H));
        type AdjForDpi = unsafe extern "system" fn(*mut RECT, u32, i32, u32, u32) -> i32;
        let adjusted = match user32_proc(s!("AdjustWindowRectExForDpi")) {
            Some(f) => {
                let f: AdjForDpi = std::mem::transmute(f);
                f(&mut r, style.0, 0, 0, dpi) != 0
            }
            None => false,
        };
        if !adjusted {
            let _ = AdjustWindowRectEx(&mut r, style, false, WINDOW_EX_STYLE(0));
        }
        let (mut ww, mut wh) = (r.right - r.left, r.bottom - r.top);
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let (mut x, mut y) = (CW_USEDEFAULT, CW_USEDEFAULT);
        if GetMonitorInfoW(mon, &mut mi).as_bool() {
            let wa = mi.rcWork;
            ww = ww.min(wa.right - wa.left);
            wh = wh.min(wa.bottom - wa.top);
            x = wa.left + (wa.right - wa.left - ww) / 2;
            y = wa.top + (wa.bottom - wa.top - wh) / 2;
        }
        if x == CW_USEDEFAULT {
            let mut cur = RECT::default();
            let _ = GetWindowRect(hwnd, &mut cur);
            x = cur.left;
            y = cur.top;
        }
        let _ = SetWindowPos(hwnd, None, x, y, ww, wh, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

/// Wake the window: events are waiting.
pub fn wake(hwnd: isize) {
    // SAFETY: posting to a window that may be gone fails harmlessly.
    unsafe {
        let _ = PostMessageW(Some(hwnd_of(hwnd)), WM_APP_EVENTS, WPARAM(0), LPARAM(0));
    }
}

/// Close the window (end of the run with `--no-pause`).
pub fn request_close(hwnd: isize) {
    // SAFETY: as in `wake`.
    unsafe {
        let _ = PostMessageW(Some(hwnd_of(hwnd)), WM_APP_CLOSE, WPARAM(0), LPARAM(0));
    }
}

struct ShotRequest {
    path: PathBuf,
    reply: mpsc::Sender<Result<(), String>>,
}

/// Save a PNG capture of the window (for `--gui-demo --gui-screenshot`).
pub fn screenshot(hwnd: isize, path: &Path) -> Result<(), String> {
    let (tx, rx) = mpsc::channel();
    let req = Box::into_raw(Box::new(ShotRequest {
        path: path.to_path_buf(),
        reply: tx,
    }));
    // SAFETY: on success the window thread takes ownership of `req`; on failure we free it.
    unsafe {
        if PostMessageW(
            Some(hwnd_of(hwnd)),
            WM_APP_SHOT,
            WPARAM(0),
            LPARAM(req as isize),
        )
        .is_err()
        {
            drop(Box::from_raw(req));
            return Err("the window is gone".into());
        }
    }
    rx.recv_timeout(Duration::from_secs(10))
        .map_err(|_| "no answer from the window".to_string())?
}

fn capture(hwnd: HWND, path: &Path) -> Result<(), String> {
    // SAFETY: GDI objects created here are released here; buffers are sized for the bitmap.
    unsafe {
        let mut wr = RECT::default();
        GetWindowRect(hwnd, &mut wr).map_err(|e| e.to_string())?;
        let (w, h) = (wr.right - wr.left, wr.bottom - wr.top);
        if w <= 0 || h <= 0 {
            return Err("empty window".into());
        }
        let screen = GetDC(None);
        let mem = CreateCompatibleDC(Some(screen));
        let bmp = CreateCompatibleBitmap(screen, w, h);
        let old = SelectObject(mem, bmp.into());
        let ok = ffi::PrintWindow(hwnd.0, mem.0, ffi::PW_RENDERFULLCONTENT) != 0;
        SelectObject(mem, old);
        let mut bi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut px = vec![0u8; (w * h * 4) as usize];
        let lines = GetDIBits(
            mem,
            bmp,
            0,
            h as u32,
            Some(px.as_mut_ptr().cast()),
            &mut bi,
            DIB_RGB_COLORS,
        );
        let _ = DeleteObject(HGDIOBJ::from(bmp));
        let _ = DeleteDC(mem);
        ReleaseDC(None, screen);
        if !ok || lines == 0 {
            return Err("PrintWindow/GetDIBits failed".into());
        }
        let rgb: Vec<u8> = px
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|c| [c[2], c[1], c[0]])
            .collect();
        std::fs::write(path, super::png::encode_rgb(w as u32, h as u32, &rgb))
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// Put `text` on the clipboard.
fn copy_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let data: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: standard clipboard sequence; the memory belongs to the clipboard after a
    // successful SetClipboardData and is freed by us otherwise.
    unsafe {
        if ffi::OpenClipboard(hwnd.0) == 0 {
            return false;
        }
        ffi::EmptyClipboard();
        let mem = ffi::GlobalAlloc(ffi::GMEM_MOVEABLE, data.len() * 2);
        let mut ok = false;
        if !mem.is_null() {
            let p = ffi::GlobalLock(mem);
            if !p.is_null() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), p.cast::<u16>(), data.len());
                ffi::GlobalUnlock(mem);
                ok = !ffi::SetClipboardData(ffi::CF_UNICODETEXT, mem).is_null();
            }
            if !ok {
                ffi::GlobalFree(mem);
            }
        }
        ffi::CloseClipboard();
        ok
    }
}

fn message(
    hwnd: HWND,
    text: &str,
    flags: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE,
) -> bool {
    let t = wide(text);
    // SAFETY: valid strings; modal message box on our window.
    unsafe { MessageBoxW(Some(hwnd), PCWSTR(t.as_ptr()), w!("crashlogs"), flags) == IDYES }
}

fn invalidate(hwnd: HWND) {
    // SAFETY: valid window.
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
    }
}

fn close_later(hwnd: HWND) {
    // SAFETY: own window.
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_APP_CLOSE, WPARAM(0), LPARAM(0));
    }
}

/// The close box / Alt+F4.
fn on_close(hwnd: HWND) {
    let Some((stage, cancelling, finished)) = with_app(|a| {
        (
            a.state.stage,
            a.state.cancelling,
            a.state.finished_ok.is_some(),
        )
    }) else {
        return;
    };
    if finished || stage == Stage::Finished {
        close_later(hwnd);
        return;
    }
    match stage {
        Stage::Collecting => {
            if cancelling {
                return;
            }
            if message(
                hwnd,
                "Stop collecting? The file will be incomplete.",
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            ) {
                with_app(|a| {
                    a.state.cancelling = true;
                    a.state.activity =
                        "Stopping: saving what was collected so far (this can take a minute)..."
                            .into();
                });
                super::request_collect_cancel();
                invalidate(hwnd);
            }
        }
        // The archive is saved: closing skips/ends the stability test (it writes its
        // CANCELLED line before the process exits).
        Stage::Done | Stage::Stress | Stage::Finished => {
            super::request_close();
            crate::stress::request_cancel();
            close_later(hwnd);
        }
    }
}

fn on_command(hwnd: HWND, id: usize) {
    match id {
        ID_OPEN => {
            if let Some(f) = with_app(|a| a.state.files_to_send().into_iter().next()).flatten()
                && !super::open_explorer(&f)
            {
                message(
                    hwnd,
                    &format!(
                        "Explorer is not available here. The file is:\n\n{}",
                        f.display()
                    ),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
        ID_COPY => {
            let files = with_app(|a| a.state.files_to_send()).unwrap_or_default();
            let text: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
            let ok = copy_to_clipboard(hwnd, &text.join("\r\n"));
            with_app(|a| {
                a.state.activity = if ok {
                    "Copied the path to the clipboard.".into()
                } else {
                    "Could not copy to the clipboard.".into()
                };
            });
            invalidate(hwnd);
        }
        ID_SKIP => {
            crate::stress::request_cancel();
            with_app(|a| {
                a.state.skipping = true;
                a.state.activity = "Stopping the stability test...".into();
                a.place_buttons();
            });
            invalidate(hwnd);
        }
        ID_CLOSE => close_later(hwnd),
        _ => {}
    }
}

/// Apply queued events; update the buttons when the stage changed.
fn on_events(hwnd: HWND) {
    let changed = with_app(|a| {
        let before = (
            a.state.stage,
            a.state.archive.is_some(),
            a.state.result.is_some(),
        );
        let now = Instant::now();
        while let Ok(ev) = a.rx.try_recv() {
            a.state.apply(ev, now);
        }
        let after = (
            a.state.stage,
            a.state.archive.is_some(),
            a.state.result.is_some(),
        );
        if before != after {
            a.place_buttons();
            let t = match a.state.stage {
                Stage::Collecting => a.title.clone(),
                Stage::Done | Stage::Stress => format!("{} - DONE, stability test", a.title),
                Stage::Finished => format!("{} - finished", a.title),
            };
            let tw = wide(&t);
            // SAFETY: own window, valid string.
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                    a.hwnd,
                    PCWSTR(tw.as_ptr()),
                );
            }
        }
        before != after
    });
    if changed.is_some() {
        invalidate(hwnd);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(hwnd, msg, wp, lp)));
    match r {
        Ok(Some(res)) => res,
        // SAFETY: default processing.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn handle(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
    match msg {
        WM_APP_EVENTS => {
            on_events(hwnd);
            Some(LRESULT(0))
        }
        WM_TIMER => {
            // Running counters / elapsed time.
            let live = with_app(|a| a.state.stage != Stage::Finished).unwrap_or(false);
            if live {
                invalidate(hwnd);
            }
            // Events may have arrived while a modal loop swallowed the wake-up.
            on_events(hwnd);
            Some(LRESULT(0))
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            // SAFETY: paired BeginPaint/EndPaint; back-buffer objects released here.
            unsafe {
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let (w, h) = (rc.right.max(1), rc.bottom.max(1));
                let mem = CreateCompatibleDC(Some(hdc));
                let bmp = CreateCompatibleBitmap(hdc, w, h);
                let old = SelectObject(mem, bmp.into());
                let painted = with_app(|a| a.paint(mem, Instant::now())).is_some();
                if painted {
                    let _ = BitBlt(hdc, 0, 0, w, h, Some(mem), 0, 0, SRCCOPY);
                }
                SelectObject(mem, old);
                let _ = DeleteObject(bmp.into());
                let _ = DeleteDC(mem);
                let _ = EndPaint(hwnd, &ps);
            }
            Some(LRESULT(0))
        }
        WM_ERASEBKGND => Some(LRESULT(1)),
        WM_SIZE => {
            with_app(App::place_buttons);
            invalidate(hwnd);
            Some(LRESULT(0))
        }
        WM_GETMINMAXINFO => {
            let dpi = with_app(|a| a.dpi).unwrap_or(96) as i32;
            // SAFETY: lParam points to a MINMAXINFO for this message.
            unsafe {
                let mmi = lp.0 as *mut MINMAXINFO;
                if !mmi.is_null() {
                    (*mmi).ptMinTrackSize.x = 480 * dpi / 96;
                    (*mmi).ptMinTrackSize.y = 420 * dpi / 96;
                }
            }
            Some(LRESULT(0))
        }
        WM_DPICHANGED => {
            let dpi = ((wp.0 >> 16) & 0xFFFF) as u32;
            with_app(|a| {
                a.dpi = dpi.max(48);
                a.set_fonts();
            });
            // SAFETY: lParam points to the suggested window RECT for this message.
            unsafe {
                let r = lp.0 as *const RECT;
                if !r.is_null() {
                    let r = *r;
                    let _ = SetWindowPos(
                        hwnd,
                        None,
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            with_app(App::place_buttons);
            invalidate(hwnd);
            Some(LRESULT(0))
        }
        WM_COMMAND => {
            on_command(hwnd, wp.0 & 0xFFFF);
            Some(LRESULT(0))
        }
        WM_CLOSE => {
            on_close(hwnd);
            Some(LRESULT(0))
        }
        WM_ENDSESSION => {
            if wp.0 != 0 {
                // Logoff/shutdown: mark a running stability test as cancelled, not crashed.
                crate::stress::session_ending();
            }
            Some(LRESULT(0))
        }
        WM_APP_CLOSE => {
            // SAFETY: own window, not borrowed here.
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            Some(LRESULT(0))
        }
        WM_APP_SHOT => {
            // SAFETY: `lp` is the Box posted by `screenshot`, owned from here on.
            let req = unsafe { Box::from_raw(lp.0 as *mut ShotRequest) };
            on_events(hwnd);
            // Paint the latest state before capturing.
            // SAFETY: own window.
            unsafe {
                let _ = windows::Win32::Graphics::Gdi::UpdateWindow(hwnd);
            }
            let _ = req.reply.send(capture(hwnd, &req.path));
            Some(LRESULT(0))
        }
        WM_DESTROY => {
            // SAFETY: own window/timer.
            unsafe {
                let _ = KillTimer(Some(hwnd), TIMER_ID);
            }
            // Drop the state (and the event receiver): later events are discarded.
            APP.with(|a| {
                if let Ok(mut b) = a.try_borrow_mut() {
                    b.take();
                }
            });
            // SAFETY: plain call.
            unsafe { PostQuitMessage(0) };
            Some(LRESULT(0))
        }
        _ => None,
    }
}
