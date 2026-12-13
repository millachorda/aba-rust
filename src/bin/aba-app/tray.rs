//! The tray icon, on a thread of its own with its own hidden window and
//! message loop: it keeps running while the window is closed to the tray.
//! It also refreshes the status every 2 s (for the window too) and pops a
//! notification when an alert is new.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use aba::app::{self, Badge, Seen};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON, MF_SEPARATOR, MF_STRING,
    MSG, PostMessageW, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SetForegroundWindow,
    SetTimer, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE,
    WM_APP, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{PCWSTR, w};

use crate::Shared;

/// The hidden window's class: a second copy of the app finds the first by it.
pub const CLASS: PCWSTR = w!("ABA-rust-app-tray");
/// Clicks on the icon come back as this message.
const WM_TRAY: u32 = WM_APP + 1;
/// "Show the window": from a second copy of the app.
pub const WM_OPEN: u32 = WM_APP + 2;
/// The notification was clicked.
const NIN_BALLOONUSERCLICK: u32 = 0x0405;

struct Tray {
    shared: Arc<Shared>,
    load: crate::Loader,
    seen: Seen,
    badge: Option<Badge>,
    icons: HashMap<Badge, HICON>,
    hwnd: HWND,
    taskbar_created: u32,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

/// run is the tray thread: it returns only if the icon can't be made.
pub fn run(shared: Arc<Shared>, load: crate::Loader) {
    // SAFETY: plain Win32 calls; the class name is static and the window lives
    // as long as this thread.
    unsafe {
        let Ok(inst) = GetModuleHandleW(None) else {
            return;
        };
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            lpszClassName: CLASS,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS,
            w!("A Better Antivirus tray"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(inst.into()),
            None,
        ) else {
            return;
        };
        let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
        TRAY.with(|t| {
            *t.borrow_mut() = Some(Tray {
                shared,
                load,
                seen: Seen::default(),
                badge: None,
                icons: HashMap::new(),
                hwnd,
                taskbar_created,
            });
        });
        refresh();
        SetTimer(Some(hwnd), 1, 2000, None);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Asks the copy of the app already running (if any) to show its window.
pub fn wake_other() -> bool {
    // SAFETY: plain Win32 calls.
    unsafe {
        match windows::Win32::UI::WindowsAndMessaging::FindWindowW(CLASS, PCWSTR::null()) {
            Ok(h) => PostMessageW(Some(h), WM_OPEN, WPARAM(0), LPARAM(0)).is_ok(),
            Err(_) => false,
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => refresh(),
        WM_OPEN => open(),
        WM_TRAY => match lp.0 as u32 {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK => open(),
            WM_RBUTTONUP => menu(hwnd),
            _ => {}
        },
        m if m != 0
            && TRAY.with(|t| t.borrow().as_ref().is_some_and(|t| t.taskbar_created == m)) =>
        {
            // Explorer restarted: the icon is gone, put it back.
            with_tray(|t| {
                t.badge = None;
                notify(t, NIM_ADD, None);
            });
        }
        _ => {}
    }
    // SAFETY: the default handling for everything.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

/// with_tray runs f on the tray's state, unless it's already in use further
/// up this thread (a menu's modal loop can deliver a timer tick).
fn with_tray(f: impl FnOnce(&mut Tray)) {
    TRAY.with(|t| {
        if let Ok(mut g) = t.try_borrow_mut()
            && let Some(t) = g.as_mut()
        {
            f(t);
        }
    });
}

fn shared() -> Option<Arc<Shared>> {
    TRAY.with(|t| t.try_borrow().ok()?.as_ref().map(|t| t.shared.clone()))
}

/// refresh reads the status, hands it to the window, recolours the icon and
/// pops a notification for new alerts.
fn refresh() {
    with_tray(|t| {
        let d = Arc::new((t.load)());
        let note = t.seen.update(&d);
        let (b, why) = app::badge(&d, chrono::Local::now());
        *t.shared.data.lock().unwrap() = d;
        let tip = format!("A Better Antivirus: {}\n{why}", b.label());
        let first = t.badge.is_none();
        if t.badge != Some(b) || note.is_some() {
            t.badge = Some(b);
            notify(t, if first { NIM_ADD } else { NIM_MODIFY }, note.as_ref());
        }
        set_tip(t, &tip);
        if let Some(ctx) = t.shared.ctx.get() {
            ctx.request_repaint();
        }
    });
}

/// The icon for a status, made once.
fn icon(t: &mut Tray, b: Badge) -> HICON {
    *t.icons.entry(b).or_insert_with(|| {
        // SAFETY: plain Win32 call.
        let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 64);
        let rgba = app::shield_rgba(size as u32, b.rgb(), b == Badge::Protected);
        let bgra: Vec<u8> = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|&[r, g, b, a]| [b, g, r, a])
            .collect();
        // All-zero AND mask: the alpha channel does the shape.
        let mask = vec![0u8; (size as usize).div_ceil(16) * 2 * size as usize];
        // SAFETY: the buffers are the sizes CreateIcon reads for size×size at 32 bits.
        unsafe { CreateIcon(None, size, size, 1, 32, mask.as_ptr(), bgra.as_ptr()) }
            .unwrap_or_default()
    })
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn base(t: &Tray) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: t.hwnd,
        uID: 1,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    }
}

/// notify adds or updates the icon, with a notification if there's one.
fn notify(
    t: &mut Tray,
    how: windows::Win32::UI::Shell::NOTIFY_ICON_MESSAGE,
    note: Option<&app::Note>,
) {
    let b = t.badge.unwrap_or(Badge::NotInstalled);
    let mut d = base(t);
    d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    d.hIcon = icon(t, b);
    copy_wide(&mut d.szTip, &format!("A Better Antivirus: {}", b.label()));
    if let Some((title, body)) = note {
        d.uFlags |= NIF_INFO;
        copy_wide(&mut d.szInfoTitle, title);
        copy_wide(&mut d.szInfo, body);
        d.dwInfoFlags = NIIF_WARNING;
    }
    // SAFETY: d is a valid NOTIFYICONDATAW for our window.
    unsafe {
        let _ = Shell_NotifyIconW(how, &d);
    }
}

fn set_tip(t: &Tray, tip: &str) {
    let mut d = base(t);
    d.uFlags = NIF_TIP;
    copy_wide(&mut d.szTip, tip);
    // SAFETY: as in notify.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
    }
}

/// open shows the window (it stays alive, hidden, while closed to the tray).
fn open() {
    if let Some(s) = shared() {
        s.show();
    }
}

const ID_OPEN: usize = 1;
const ID_CHECK: usize = 2;
const ID_QUIT: usize = 3;

fn menu(hwnd: HWND) {
    // SAFETY: the menu is ours and destroyed before returning; the strings are static.
    let cmd = unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(m, MF_STRING, ID_OPEN, w!("Open A Better Antivirus"));
        let _ = AppendMenuW(m, MF_STRING, ID_CHECK, w!("Check decoys now"));
        let _ = AppendMenuW(m, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(m, MF_STRING, ID_QUIT, w!("Quit"));
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        // Without this the menu doesn't close when clicking elsewhere.
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            m,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            None,
            hwnd,
            None,
        );
        let _ = DestroyMenu(m);
        cmd.0 as usize
    };
    match cmd {
        ID_OPEN => open(),
        ID_CHECK => {
            if let Some(s) = shared() {
                let msg = s.check_now(true).unwrap_or_else(|e| e);
                with_tray(|t| {
                    let mut d = base(t);
                    d.uFlags = NIF_INFO;
                    copy_wide(&mut d.szInfoTitle, "A Better Antivirus");
                    copy_wide(&mut d.szInfo, &msg);
                    // SAFETY: as in notify.
                    unsafe {
                        let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
                    }
                });
            }
        }
        ID_QUIT => {
            with_tray(|t| {
                let d = base(t);
                // SAFETY: as in notify.
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &d);
                }
            });
            std::process::exit(0);
        }
        _ => {}
    }
}
