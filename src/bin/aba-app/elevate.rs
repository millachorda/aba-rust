//! Administrator rights and Windows' message boxes.

use std::os::windows::ffi::OsStrExt;

use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_ICONQUESTION, MB_YESNO, MessageBoxW, SW_SHOWNORMAL,
};
use windows::core::{HSTRING, PCWSTR, w};

/// is_elevated: this process runs with administrator rights.
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: plain token query on our own process.
    unsafe {
        let mut tok = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok).is_err() {
            return false;
        }
        let mut e = TOKEN_ELEVATION::default();
        let mut n = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            Some(&mut e as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        )
        .is_ok();
        let _ = CloseHandle(tok);
        ok && e.TokenIsElevated != 0
    }
}

/// relaunch starts this app again through the UAC prompt (Go:
/// relaunchElevated). The answer is an error for the person, if any.
pub fn relaunch(args: &[String]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let params = args
        .iter()
        .map(|a| aba::session::escape_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(params);
    // SAFETY: ShellExecuteW with valid wide strings.
    let r = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &file,
            &params,
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if r.0 as isize > 32 {
        Ok(())
    } else {
        Err("Windows didn't start ABA as administrator (the prompt was declined?).".into())
    }
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(Some(0))
        .collect()
}

/// confirm asks yes or no in a message box (Go: confirmBox).
pub fn confirm(title: &str, text: &str) -> bool {
    let (t, x) = (wide(title), wide(text));
    // SAFETY: valid null-terminated wide strings.
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(x.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_YESNO | MB_ICONQUESTION,
        ) == IDYES
    }
}

/// message shows a problem that keeps the window from opening (Go: messageBox).
pub fn message(title: &str, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::MB_ICONERROR;
    let (t, x) = (wide(title), wide(text));
    // SAFETY: as above.
    unsafe {
        MessageBoxW(None, PCWSTR(x.as_ptr()), PCWSTR(t.as_ptr()), MB_ICONERROR);
    }
}

/// show_private shows text only this person should see, in a box of its own
/// rather than the page (Go: showPrivate).
pub fn show_private(title: &str, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::MB_ICONINFORMATION;
    let (t, x) = (wide(title), wide(text));
    // SAFETY: valid null-terminated wide strings.
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(x.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_ICONINFORMATION,
        );
    }
}
