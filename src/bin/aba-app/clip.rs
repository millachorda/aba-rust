//! The clipboard (Go: Wails' ClipboardSetText).

use windows::Win32::Foundation::{HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

const CF_UNICODETEXT: u32 = 13;

pub fn set_text(t: &str) {
    let w: Vec<u16> = t.encode_utf16().chain(Some(0)).collect();
    // SAFETY: the clipboard owns the memory once SetClipboardData succeeds.
    unsafe {
        if OpenClipboard(None).is_err() {
            return;
        }
        let _ = EmptyClipboard();
        if let Ok(h) = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2) {
            let p = GlobalLock(h) as *mut u16;
            if !p.is_null() {
                std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
                let _ = GlobalUnlock(h);
                let _ = SetClipboardData(CF_UNICODETEXT, Some(HANDLE(h.0)));
            } else {
                let _ = windows::Win32::Foundation::GlobalFree(Some(HGLOBAL(h.0)));
            }
        }
        let _ = CloseClipboard();
    }
}
