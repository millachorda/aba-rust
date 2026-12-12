//! Taking the clipboard from a frozen program (Go: `release_windows.go`).

use super::guard_windows::{
    CF_UNICODETEXT, ClipGuard, clipboard_owner, destroy_window, empty_clipboard, make_window,
    open_clip, read_text, set_text,
};
use super::looks;
use windows::Win32::System::DataExchange::IsClipboardFormatAvailable;

/// Makes sure none of frozen (processes ABA has frozen) owns the clipboard of
/// this session. While a frozen program owns it, everyone who copies
/// anything waits about five seconds for its window to answer, on every
/// copy, for as long as it stays frozen.
///
/// If one does, this takes the clipboard over. What's on it goes back as it
/// was, unless it looks like a wallet address: then it's wiped, because a
/// frozen program is most likely malware, and an address it left behind is
/// most likely the attacker's. It says what it did ("" if nothing).
///
/// One thing it can't fix: a program frozen while it had the clipboard open
/// keeps it open, and nobody can copy until it's let go or killed.
pub fn free_from_frozen(frozen: &[u32]) -> anyhow::Result<String> {
    free_from_frozen_with(frozen, None)
}

/// free_from_frozen on a thread of its own, which on_thread (tests: put it on
/// a private desktop) prepares first.
pub(super) fn free_from_frozen_with(
    frozen: &[u32],
    on_thread: Option<Box<dyn FnOnce() -> anyhow::Result<()> + Send + Sync>>,
) -> anyhow::Result<String> {
    let frozen = frozen.to_vec();
    std::thread::spawn(move || {
        if let Some(f) = on_thread {
            f()?;
        }
        free_on_this_thread(&frozen)
    })
    .join()
    .unwrap_or_else(|_| Err(anyhow::anyhow!("clipbait: freeing the clipboard panicked")))
}

fn free_on_this_thread(frozen: &[u32]) -> anyhow::Result<String> {
    let owner = clipboard_owner();
    if owner == 0 || !frozen.contains(&owner) {
        return Ok(String::new());
    }
    let hwnd = make_window();
    if hwnd.is_invalid() {
        anyhow::bail!("clipbait: could not create a window");
    }
    let r = take_from(owner, hwnd);
    destroy_window(hwnd); // the window goes away with this; the text stays
    r
}

fn take_from(owner: u32, hwnd: windows::Win32::Foundation::HWND) -> anyhow::Result<String> {
    if !open_clip(Some(hwnd)) {
        anyhow::bail!(
            "pid {owner} owns the clipboard, and it couldn't be opened (frozen while it had it open?)"
        );
    }
    let _close = ClipGuard;
    // Only text that's already there: asking a frozen owner to hand over
    // what it only promised would wait for it as well.
    let mut text = String::new();
    // SAFETY: the clipboard is open.
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok() {
        text = read_text();
    }
    empty_clipboard(); // the frozen owner is told, and doesn't answer: the last wait
    if text.is_empty() {
        return Ok(format!(
            "took the clipboard from frozen pid {owner} (it held no text)"
        ));
    }
    if looks(&text) {
        return Ok(format!(
            "took the clipboard from frozen pid {owner} and wiped the wallet address it held ({text})"
        ));
    }
    set_text(&text);
    Ok(format!(
        "took the clipboard from frozen pid {owner}, keeping its text"
    ))
}
