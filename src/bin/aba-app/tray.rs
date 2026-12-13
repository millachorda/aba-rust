//! `aba-app --tray`: the notification-area icon (Go: main.runTray, trayApp,
//! internal/tray). One per Windows session; the service starts it at sign-in.
//! It shows how ABA is doing in its tooltip and opens the window.

use std::cell::RefCell;
use std::collections::HashMap;

use chrono::{DateTime, Local, TimeDelta};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MSG, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON,
    SetForegroundWindow, SetTimer, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP,
    WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{HSTRING, PCWSTR, w};

use aba::appapi::types::Locked;
use aba::config::PublicAlert;

const WM_TRAY: u32 = WM_APP + 1;

/// What the icon says (Go: tray.Msg / tray.Decide's answer).
#[derive(Debug, PartialEq)]
pub struct Decision {
    /// "protected", "look", "caught" or "off": picks the icon.
    pub icon: &'static str,
    pub tip: &'static str,
    /// When the tip is about a catch: how long ago.
    pub ago: Option<TimeDelta>,
    /// Second menu item: "tray.latest", "tray.caught" or "tray.noAlerts".
    pub second: &'static str,
    pub has_alerts: bool,
}

/// How long a catch keeps the tooltip on it. guess: one day.
const RECENT: TimeDelta = TimeDelta::hours(24);

/// recent_catch: the latest alert, if it's recent and worth showing.
fn recent_catch(latest: Option<&PublicAlert>, now: DateTime<Local>) -> Option<&PublicAlert> {
    let a = latest?;
    let t = a.time?;
    if t > now || t + RECENT <= now || !(a.open || a.test) {
        return None;
    }
    Some(a)
}

/// decide is tray.Decide: service state, the locked view and the latest
/// alert make the icon, tip and menu.
pub fn decide(
    running: bool,
    v: &Locked,
    latest: Option<&PublicAlert>,
    alerts: bool,
    now: DateTime<Local>,
) -> Decision {
    let second = if alerts {
        "tray.latest"
    } else {
        "tray.noAlerts"
    };
    if !running || v.state == "stopped" {
        return Decision {
            icon: "off",
            tip: "tray.tip.off",
            ago: None,
            second,
            has_alerts: alerts,
        };
    }
    let caught = |tip| Decision {
        icon: "caught",
        tip,
        ago: None,
        second,
        has_alerts: alerts,
    };
    let mut d = match v.state.as_str() {
        "isolated" => caught("tray.tip.isolated"),
        "frozen" => caught("tray.tip.frozen"),
        _ if v.something_frozen => caught("tray.tip.frozen"),
        _ => match recent_catch(latest, now) {
            Some(a) => Decision {
                ago: a.time.map(|t| now - t),
                ..caught(if a.test {
                    "tray.tip.caughtTest"
                } else {
                    "tray.tip.caught"
                })
            },
            None if v.state == "attention" => Decision {
                icon: "look",
                tip: "tray.tip.look",
                ago: None,
                second,
                has_alerts: alerts,
            },
            None => Decision {
                icon: "protected",
                tip: "tray.tip.protected",
                ago: None,
                second,
                has_alerts: alerts,
            },
        },
    };
    if d.icon == "caught" && alerts {
        d.second = "tray.caught";
    }
    d
}

/// Words come from the page's own translations (js/i18n/<lang>.js).
struct Words(HashMap<String, String>);

impl Words {
    fn load(lang: &str) -> Words {
        let mut m = parse_catalog("en");
        m.extend(parse_catalog(lang));
        Words(m)
    }

    fn text(&self, key: &str, n: Option<i64>) -> String {
        let s = self.0.get(key).cloned().unwrap_or_else(|| key.to_string());
        match n {
            Some(n) => s.replace("{n}", &n.to_string()),
            None => s,
        }
    }

    fn ago(&self, d: TimeDelta) -> String {
        let s = d.num_seconds();
        if s < 60 {
            self.text("ago.now", None)
        } else if s < 3600 {
            self.text("ago.min", Some(s / 60))
        } else if s < 86400 {
            self.text("ago.h", Some(s / 3600))
        } else if s < 2 * 86400 {
            self.text("ago.yesterday", None)
        } else {
            self.text("ago.days", Some(s / 86400))
        }
    }

    fn tip(&self, d: &Decision) -> String {
        let t = self.text(d.tip, None);
        match d.ago {
            Some(a) => t.replace("{ago}", &self.ago(a)),
            None => t,
        }
    }
}

/// parse_catalog reads `"key": "value",` lines of a page translation file.
fn parse_catalog(lang: &str) -> HashMap<String, String> {
    let name = format!("js/i18n/{lang}.js");
    let Some((_, data)) = crate::host::FRONTEND.iter().find(|(p, _)| *p == name) else {
        return HashMap::new();
    };
    let text = String::from_utf8_lossy(data);
    text.lines()
        .filter_map(|l| {
            let l = l.trim().trim_end_matches(',');
            let (k, v) = l.split_once(": ")?;
            let k: String = serde_json::from_str(k).ok()?;
            let v: String = serde_json::from_str(v).ok()?;
            Some((k, v))
        })
        .collect()
}

struct Tray {
    hwnd: HWND,
    words: Words,
    icons: HashMap<&'static str, HICON>,
    decision: Option<Decision>,
    taskbar_created: u32,
    version: String,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

/// run is `aba-app --tray`: returns when the icon is hidden or can't be made.
pub fn run(lang: String, version: String) {
    // SAFETY: plain Win32 calls; the window lives as long as this thread.
    unsafe {
        let Ok(_m) = CreateMutexW(None, false, w!(r"Local\ABA.Tray")) else {
            return;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return;
        }
        let Ok(inst) = GetModuleHandleW(None) else {
            return;
        };
        let class = w!("ABATrayWindow");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("ABA"),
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
                hwnd,
                words: Words::load(&lang),
                icons: HashMap::new(),
                decision: None,
                taskbar_created,
                version,
            });
        });
        refresh();
        SetTimer(Some(hwnd), 1, 5000, None);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        with_tray(|t| {
            let d = base(t.hwnd);
            let _ = Shell_NotifyIconW(NIM_DELETE, &d);
        });
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TIMER => refresh(),
        WM_TRAY => match lp.0 as u32 {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => open(&[]),
            WM_RBUTTONUP => menu(hwnd),
            _ => {}
        },
        m if m != 0
            && TRAY.with(|t| t.borrow().as_ref().is_some_and(|t| t.taskbar_created == m)) =>
        {
            // Explorer restarted: put the icon back.
            with_tray(|t| t.decision = None);
            refresh();
        }
        _ => {}
    }
    // SAFETY: default handling.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

fn with_tray<R>(f: impl FnOnce(&mut Tray) -> R) -> Option<R> {
    TRAY.with(|t| t.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

fn base(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    }
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn icon(t: &mut Tray, kind: &'static str) -> HICON {
    *t.icons.entry(kind).or_insert_with(|| {
        let rgb = match kind {
            "protected" => aba::app::SHIELD_GREEN,
            "look" => [214, 158, 46],
            "caught" => [214, 69, 65],
            _ => [128, 128, 128],
        };
        // SAFETY: plain Win32 call.
        let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 64);
        let rgba = aba::app::shield_rgba(size as u32, rgb, kind == "protected");
        let bgra: Vec<u8> = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|&[r, g, b, a]| [b, g, r, a])
            .collect();
        let mask = vec![0u8; (size as usize).div_ceil(16) * 2 * size as usize];
        // SAFETY: buffers sized for size×size at 32 bits.
        unsafe { CreateIcon(None, size, size, 1, 32, mask.as_ptr(), bgra.as_ptr()) }
            .unwrap_or_default()
    })
}

fn refresh() {
    let pubc = aba::config::load_public().ok();
    let running = aba::svcctl::status().is_ok_and(|s| s == aba::svcctl::State::Running);
    if pubc.as_ref().is_some_and(|p| p.tray_off) {
        // SAFETY: ends this thread's message loop.
        unsafe { PostQuitMessage(0) };
        return;
    }
    with_tray(|t| {
        let v = aba::appapi::locked::load_locked(&t.version);
        let latest = pubc.as_ref().and_then(|p| p.latest.as_ref());
        let alerts = latest.is_some() || v.open_alerts > 0;
        let d = decide(running, &v, latest, alerts, Local::now());
        let first = t.decision.is_none();
        let mut n = base(t.hwnd);
        n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        n.hIcon = icon(t, d.icon);
        copy_wide(&mut n.szTip, &t.words.tip(&d));
        // SAFETY: n is a valid NOTIFYICONDATAW for our window.
        unsafe {
            let _ = Shell_NotifyIconW(if first { NIM_ADD } else { NIM_MODIFY }, &n);
        }
        t.decision = Some(d);
    });
}

/// open starts the window (it brings itself forward if it's open already).
fn open(args: &[&str]) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).args(args).spawn();
    }
}

const ID_OPEN: usize = 1;
const ID_SECOND: usize = 2;
const ID_HIDE: usize = 3;

fn menu(hwnd: HWND) {
    let Some((open_t, second_t, second_on, hide_t)) = with_tray(|t| {
        let d = t.decision.as_ref();
        let second = d.map_or("tray.noAlerts", |d| d.second);
        (
            t.words.text("tray.open", None),
            t.words.text(second, None),
            d.is_some_and(|d| d.has_alerts),
            t.words.text("tray.hide", None),
        )
    }) else {
        return;
    };
    // SAFETY: the menu is ours and destroyed before returning.
    let cmd = unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        let _ = AppendMenuW(m, MF_STRING, ID_OPEN, &HSTRING::from(open_t));
        let flags = if second_on {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let _ = AppendMenuW(m, flags, ID_SECOND, &HSTRING::from(second_t));
        let _ = AppendMenuW(m, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(m, MF_STRING, ID_HIDE, &HSTRING::from(hide_t));
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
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
        ID_OPEN => open(&[]),
        ID_SECOND => open(&["--elevate", "--latest"]),
        ID_HIDE => hide(),
        _ => {}
    }
}

/// hide runs `aba tray off` as administrator (Go: trayApp.hide); the icon
/// goes when the setting lands.
fn hide() {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let Some(cli) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("aba.exe")))
    else {
        return;
    };
    std::thread::spawn(move || {
        // SAFETY: valid wide strings.
        unsafe {
            ShellExecuteW(
                None,
                w!("runas"),
                &HSTRING::from(cli.as_os_str()),
                w!("tray off"),
                PCWSTR::null(),
                SW_HIDE,
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(state: &str) -> Locked {
        Locked {
            state: state.into(),
            ..Default::default()
        }
    }

    #[test]
    fn decisions() {
        let now = Local::now();
        let d = decide(false, &locked("protected"), None, false, now);
        assert_eq!(
            (d.icon, d.tip, d.second),
            ("off", "tray.tip.off", "tray.noAlerts")
        );
        let d = decide(true, &locked("isolated"), None, true, now);
        assert_eq!(
            (d.icon, d.tip, d.second),
            ("caught", "tray.tip.isolated", "tray.caught")
        );
        let test = PublicAlert {
            time: Some(now - TimeDelta::minutes(5)),
            test: true,
            open: false,
        };
        let d = decide(true, &locked("protected"), Some(&test), true, now);
        assert_eq!(d.tip, "tray.tip.caughtTest");
        let old = PublicAlert {
            time: Some(now - TimeDelta::days(3)),
            test: false,
            open: true,
        };
        let d = decide(true, &locked("attention"), Some(&old), true, now);
        assert_eq!((d.icon, d.second), ("look", "tray.latest"));
    }

    #[test]
    fn words() {
        let w = Words::load("es");
        assert_eq!(w.text("tray.open", None), "Abrir ABA");
        assert_eq!(w.ago(TimeDelta::minutes(5)), "hace 5 min");
    }
}
