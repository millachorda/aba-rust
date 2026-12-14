//! Relaunching through UAC when a command needs administrator rights.

use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE};
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::{SHOW_WINDOW_CMD, SW_SHOWNORMAL};
use windows::core::{HSTRING, PCWSTR, w};

use super::elevate::{ErrRelaunched, PAUSE_FLAG, set_no_pause};
use crate::session::escape_arg;
use crate::{procinfo, ui, winsec};

/// SW_SHOWMINNOACTIVE
const SW_SHOWMINNOACTIVE: SHOW_WINDOW_CMD = SHOW_WINDOW_CMD(7);

/// Returns Ok if elevated. Otherwise it relaunches the same command through
/// UAC, waits for it, and returns `ErrRelaunched`.
pub(super) fn require_admin() -> anyhow::Result<()> {
    if winsec::is_elevated() {
        return Ok(());
    }
    if super::json::yes() {
        // guess: the wording; with --yes upstream fails instead of asking.
        anyhow::bail!("this needs administrator rights");
    }
    println!();
    println!(
        " {} {}{}",
        ui::WARN.bold(true).render("!"),
        ui::PLAIN.render("This needs administrator rights."),
        ui::DIM.render(" Approve the Windows prompt and it carries on in a new window.")
    );
    relaunch_elevated(SW_SHOWNORMAL, true)?;
    println!(
        " {} {}{}",
        ui::GOOD.render(ui::ICON_OK),
        ui::PLAIN.render("Done"),
        ui::DIM.render(" (in the administrator window).")
    );
    Err(ErrRelaunched.into())
}

/// `require_admin` for a command that only opens something (a report page):
/// the administrator copy runs in a minimized window that closes by itself,
/// and this one closes too once it's done. why says what the administrator
/// rights are for.
pub(super) fn require_admin_quietly(why: &str) -> anyhow::Result<()> {
    if winsec::is_elevated() {
        return Ok(());
    }
    println!();
    println!(" {}", ui::PLAIN.render(why));
    println!(
        " {}",
        ui::DIM.render("Approve the Windows prompt. This window closes by itself.")
    );
    relaunch_elevated(SW_SHOWMINNOACTIVE, false)?;
    set_no_pause();
    Err(ErrRelaunched.into())
}

/// Runs this same command again through UAC and waits for it. pause: the new
/// window waits for Enter at the end.
fn relaunch_elevated(show: SHOW_WINDOW_CMD, pause: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .filter(|a| a != PAUSE_FLAG)
        .map(|a| escape_arg(&a))
        .collect();
    if pause {
        args.push(PAUSE_FLAG.into());
    }
    let file = HSTRING::from(exe);
    let params = HSTRING::from(args.join(" "));
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = HSTRING::from(cwd);
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR(dir.as_ptr()),
        nShow: show.0,
        ..Default::default()
    };
    // SAFETY: sei and the strings it points to outlive the call.
    if let Err(e) = unsafe { ShellExecuteExW(&mut sei) } {
        if e.code() == ERROR_CANCELLED.to_hresult() {
            anyhow::bail!("administrator permission was declined");
        }
        anyhow::bail!("could not elevate: {}", e.message());
    }
    if sei.hProcess != HANDLE::default() && !sei.hProcess.is_invalid() {
        let mut code = 0u32;
        // SAFETY: hProcess is ours (SEE_MASK_NOCLOSEPROCESS); closed once.
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let _ = GetExitCodeProcess(sei.hProcess, &mut code);
            let _ = CloseHandle(sei.hProcess);
        }
        if code != 0 {
            anyhow::bail!("the administrator window reported an error (exit code {code})");
        }
    }
    Ok(())
}

/// Keep the window open when we were relaunched elevated or double-clicked
/// from Explorer (the console would vanish instantly otherwise).
pub(super) fn should_pause() -> bool {
    if std::env::args_os().any(|a| a == PAUSE_FLAG) {
        return true;
    }
    let Ok(snap) = procinfo::snapshot() else {
        return false;
    };
    let Some(me) = snap.get(&std::process::id()) else {
        return false;
    };
    snap.get(&me.ppid)
        .is_some_and(|p| p.exe.eq_ignore_ascii_case("explorer.exe"))
}
