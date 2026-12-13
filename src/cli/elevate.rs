//! Most commands need administrator rights (see `require_admin`, which is up
//! to the operating system: elevate_windows.rs).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::ui;

/// PAUSE_FLAG is added when we relaunch ourselves elevated, so the new
/// console window stays open long enough to read the result.
pub(super) const PAUSE_FLAG: &str = "--elevated-pause";

/// The command continued in the administrator window (Go's `errRelaunched`):
/// not a failure. Returned inside `anyhow::Error`; find it with `downcast_ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrRelaunched;

impl std::fmt::Display for ErrRelaunched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("continued in the administrator window")
    }
}

impl std::error::Error for ErrRelaunched {}

/// NO_PAUSE: this command's window closes at the end, even where it would
/// otherwise wait for Enter (started from the Start menu), unless it failed.
pub(super) static NO_PAUSE: AtomicBool = AtomicBool::new(false);

pub(super) fn set_no_pause() {
    NO_PAUSE.store(true, Ordering::SeqCst);
}

pub(super) fn pause() {
    use std::io::Write;
    print!(
        "\n {}",
        ui::FAINTER.render("Press Enter to close this window…")
    );
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}
