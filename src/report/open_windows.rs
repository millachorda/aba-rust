//! Opening the browser (Go: `open_windows.go`).

use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, w};

use crate::{paths, winsec};

/// Where is how to get back to the reports, said at the bottom of the page
/// and in the popup.
pub const WHERE: &str = "Start menu > ABA reports";

/// Open opens url in the default browser, as the person at the screen.
///
/// Run as administrator (`aba report` asks Windows for that, to read the
/// report), it doesn't start the browser itself, which would then run with
/// administrator rights too: it asks Explorer, which hands the address to
/// the browser in your own, ordinary rights.
pub fn open(url: &str) -> anyhow::Result<()> {
    if winsec::is_elevated() {
        let root = std::env::var("SystemRoot").unwrap_or_default();
        let explorer = if root.is_empty() {
            r"C:\Windows\explorer.exe".to_string()
        } else {
            paths::join(&[&root, "explorer.exe"])
        };
        // (Explorer's exit code says nothing about whether it worked.)
        // Go's exec.Command gives the child no stdin/stdout/stderr.
        use std::process::{Command, Stdio};
        Command::new(explorer)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        return Ok(());
    }
    // SAFETY: both strings outlive the call; no window, parameters or directory.
    let h = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &HSTRING::from(url),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    // Go's windows.ShellExecute: 32 or less is an error.
    if h.0 as isize <= 32 {
        return Err(windows::core::Error::from_thread().into());
    }
    Ok(())
}
