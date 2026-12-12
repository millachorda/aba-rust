//! The harmless clipper `aba clipboard test` catches (Go: `fake_windows.go`).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use windows::Win32::Foundation::HWND;
use windows::Win32::System::DataExchange::AddClipboardFormatListener;
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, MSG};

use super::guard_windows::{
    ClipGuard, empty_clipboard, make_window, open_clip, read_text, set_text,
};
use super::{COINS, Coin, PATTERNS, lookalike};

const WM_CLIPBOARDUPDATE: u32 = 0x031D;

/// The harmless clipper `aba clipboard test` catches: it does what a real one
/// does (a hidden window Windows tells about every clipboard change; any
/// wallet address on it is swapped) except that what it swaps in is a
/// lookalike of its own, an invalid address. It ends this process after d.
pub fn run_fake_clipper(d: Duration) {
    let swaps: HashMap<Coin, String> = COINS.iter().map(|c| (c.clone(), lookalike(c))).collect();
    let mine: HashSet<String> = swaps.values().cloned().collect();
    let h = make_window();
    if h.is_invalid() {
        return;
    }
    // SAFETY: our own window.
    let _ = unsafe { AddClipboardFormatListener(h) };
    std::thread::spawn(move || {
        std::thread::sleep(d);
        std::process::exit(0);
    });
    let mut m = MSG::default();
    loop {
        // SAFETY: valid MSG.
        if unsafe { GetMessageW(&mut m, None, 0, 0) }.0 <= 0 {
            return;
        }
        if m.message == WM_CLIPBOARDUPDATE {
            for _ in 0..20 {
                if fake_swap(h, &swaps, &mine) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // SAFETY: a message GetMessageW filled in.
        unsafe { DispatchMessageW(&m) };
    }
}

/// Swaps an address on the clipboard; false: couldn't open it.
fn fake_swap(h: HWND, swaps: &HashMap<Coin, String>, mine: &HashSet<String>) -> bool {
    if !open_clip(Some(h)) {
        return false;
    }
    let _close = ClipGuard;
    let t = read_text();
    if t.is_empty() || mine.contains(&t) {
        return true;
    }
    if let Some((c, _)) = PATTERNS.iter().find(|(_, re)| re.is_match(&t)) {
        empty_clipboard();
        set_text(swaps.get(c).map_or("", String::as_str));
    }
    true
}
