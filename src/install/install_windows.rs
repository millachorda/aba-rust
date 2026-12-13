//! The Windows half of package install: who the user is, file auditing, the
//! PATH, and deleting a program that's still running.

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::bail;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, LPARAM, WIN32_ERROR, WPARAM,
};
use windows::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData,
    FOLDERID_Profile, FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::{GUID, HSTRING, PCWSTR, w};

use super::{Step, detail, go_remove, remove_all};
use crate::config::{self, UserInfo};
use crate::regkey::Key;
use crate::{gofs, paths, procinfo, winsec};

/// `CREATE_NO_WINDOW`: helper programs run without a console window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `windows.KnownFolderPath`, "" when Windows doesn't know it.
pub(super) fn known_folder(id: &GUID) -> String {
    // SAFETY: SHGetKnownFolderPath returns a CoTaskMem-allocated string we free.
    unsafe {
        match SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) {
            Ok(p) => {
                let s = p.to_string().unwrap_or_default();
                CoTaskMemFree(Some(p.0 as *const _));
                s
            }
            Err(_) => String::new(),
        }
    }
}

/// CurrentUser resolves the user being protected (whoever ran the installer).
pub fn current_user() -> anyhow::Result<UserInfo> {
    let (sid, name) = winsec::current_user_sid()?;
    let u = UserInfo {
        sid,
        name,
        profile: known_folder(&FOLDERID_Profile),
        desktop: known_folder(&FOLDERID_Desktop),
        documents: known_folder(&FOLDERID_Documents),
        downloads: known_folder(&FOLDERID_Downloads),
        local_app_data: known_folder(&FOLDERID_LocalAppData),
        roaming_app_data: known_folder(&FOLDERID_RoamingAppData),
        ..Default::default()
    };
    if u.profile.is_empty() {
        bail!("could not resolve your user profile folder");
    }
    Ok(u)
}

/// cleanupSteps run right after the first check: clearing away what earlier
/// generations of ABA left behind.
pub(super) fn cleanup_steps() -> Vec<Step> {
    vec![Step::new("Cleaning up older versions", migrate_legacy).soft()]
}

/// detectionSteps switch on what Windows needs to notice a bait being read:
/// the "File System" audit policy (and remember how it was, for uninstall).
pub(super) fn detection_steps() -> Vec<Step> {
    vec![Step::new("Turning on Windows file auditing", || {
        config::update_state(|st| {
            if st.audit_original.is_none() {
                st.audit_original = Some(winsec::file_system_audit()?);
            }
            Ok(())
        })?;
        detail(
            "how ABA sees who opens a bait",
            winsec::ensure_file_system_audit().map(|_| ()),
        )
    })]
}

/// restoreSteps undo detection_steps on uninstall, and take the flight
/// recorder's audit rules off the folders of your real data.
pub(super) fn restore_steps() -> Vec<Step> {
    vec![
        Step::new(
            "Restoring Windows audit settings",
            || match config::load_state().ok().and_then(|st| st.audit_original) {
                None => Ok("left as is".into()),
                Some(a) => detail("", winsec::set_file_system_audit(a)),
            },
        )
        .soft(),
        Step::new("Removing the flight recorder's audit rules", || {
            let st = config::load_state()?;
            let (d, r) = clear_recorder_rules(&st.recorder_dirs);
            detail(d, r)
        })
        .soft(),
    ]
}

/// Whether e is one of these Win32 errors (Go's `errors.Is`).
fn is_win32(e: &anyhow::Error, codes: &[WIN32_ERROR]) -> bool {
    e.downcast_ref::<windows::core::Error>()
        .is_some_and(|w| codes.iter().any(|c| w.code() == c.to_hresult()))
}

/// ClearRecorderRules takes the flight recorder's audit rule off dirs (and
/// only that rule: see winsec::clear_recorder_audit). The line comes back
/// even with an error (Go returns both).
pub fn clear_recorder_rules(dirs: &[String]) -> (String, anyhow::Result<()>) {
    let (mut n, mut failed) = (0, 0);
    let mut first = None;
    for d in dirs {
        if let Err(e) = winsec::clear_recorder_audit(d) {
            if is_win32(&e, &[ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND]) {
                continue;
            }
            failed += 1;
            first.get_or_insert_with(|| e.context(d.clone()));
            continue;
        }
        n += 1;
    }
    match first {
        Some(e) => (format!("{n} folder(s) done, {failed} not"), Err(e)),
        None => (format!("{n} folder(s)"), Ok(())),
    }
}

/// deleteProgramFiles removes the install folder on uninstall, including the
/// program that's doing the uninstalling.
pub(super) fn delete_program_files() -> anyhow::Result<String> {
    let self_exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = paths::install_dir();
    if paths::under(&self_exe, &dir) {
        // Can't delete ourselves while running: let cmd do it after we exit.
        return detail(
            "finishes after this window closes",
            delete_dir_after_exit(&dir),
        );
    }
    // Close leftover ABA processes (e.g. an alert popup nobody clicked).
    if let Ok(snap) = procinfo::snapshot() {
        for &pid in snap.keys() {
            if pid != std::process::id()
                && procinfo::image_path(pid).is_ok_and(|img| paths::under(&img, &dir))
            {
                let _ = procinfo::kill(pid);
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    if remove_all(&dir).is_err() {
        // Something still holds a file: delete what's left at next reboot.
        // Register children before their folders so the folders are empty by then.
        let mut left = Vec::new();
        gofs::walk(&dir, &mut |p, _| left.push(p.to_string()));
        for p in left.iter().rev() {
            schedule_delete(p);
        }
        return Ok("some files were in use; they'll be deleted at the next restart".into());
    }
    Ok(String::new())
}

fn system_directory() -> anyhow::Result<String> {
    let mut buf = [0u16; 260];
    // SAFETY: buf is a valid buffer.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return Err(windows::core::Error::from_thread().into());
    }
    Ok(String::from_utf16_lossy(&buf[..n]))
}

/// deleteDirAfterExit removes dir once nothing in it is running any more. A
/// program can't delete its own file, so a hidden cmd.exe does it: it tries
/// about once a second for a quarter of an hour (the window may be waiting on
/// "Press Enter to close") and stops as soon as the folder is gone.
pub(super) fn delete_dir_after_exit(dir: &str) -> anyhow::Result<()> {
    if dir.contains(['"', '%', '&', '|', '<', '>', '^']) {
        bail!("not deleting {dir}: unexpected characters in the path");
    }
    let sys = system_directory()?;
    // cmd.exe has its own quoting rules, so the command line is given as is:
    // the usual escaping (\") would hand rmdir a path it can't find.
    Command::new(gofs::j(&[&sys, "cmd.exe"]))
        .raw_arg(format!(
            r#"/d /c "for /l %i in (1,1,900) do @(ping -n 2 127.0.0.1 >nul & rmdir /s /q "{dir}" 2>nul & if not exist "{dir}" exit)""#
        ))
        .creation_flags(CREATE_NO_WINDOW)
        .current_dir(&sys) // not the folder being deleted
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// scheduleDelete deletes p now, or at the next restart if it's still in use.
pub(super) fn schedule_delete(p: &str) {
    if go_remove(p).is_ok() {
        return;
    }
    // SAFETY: plain Win32 call with a valid string.
    let _ = unsafe {
        MoveFileExW(
            &HSTRING::from(p),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    };
}

/// Runs a helper program hidden, its output discarded; reports whether it succeeded.
fn run_quiet(exe: &str, args: &[&str]) -> bool {
    Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn migrate_legacy() -> anyhow::Result<String> {
    let mut did = Vec::new();
    for tn in [r"\Honeypot\Responder", r"\Honeypot\Notify"] {
        if run_quiet("schtasks.exe", &["/Delete", "/TN", tn, "/F"]) {
            did.push(format!("task {tn}"));
        }
    }
    run_quiet("schtasks.exe", &["/Delete", "/TN", r"\Honeypot", "/F"]);
    let legacy = gofs::j(&[
        &std::env::var("ProgramFiles").unwrap_or_default(),
        "Honeypot",
    ]);
    if std::fs::metadata(&legacy).is_ok() && remove_all(&legacy).is_ok() {
        did.push(legacy);
    }
    if did.is_empty() {
        return Ok("nothing to clean up".into());
    }
    Ok(format!(
        "removed {} (its baits are adopted)",
        did.join(", ")
    ))
}

// ---- PATH ----

const ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

pub fn add_to_path(dir: &str) -> anyhow::Result<()> {
    edit_path(dir, true)
}

pub fn remove_from_path(dir: &str) -> anyhow::Result<()> {
    edit_path(dir, false)
}

fn edit_path(dir: &str, add: bool) -> anyhow::Result<()> {
    let k = Key::open(HKEY_LOCAL_MACHINE, ENV_KEY, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let (cur, typ) = k.get_string_value("Path")?;
    let Some(val) = edited_path(&cur, dir, add) else {
        return Ok(());
    };
    k.set_wide(
        "Path",
        if typ == REG_EXPAND_SZ {
            REG_EXPAND_SZ
        } else {
            REG_SZ
        },
        &val,
    )?;
    broadcast_env_change();
    Ok(())
}

/// The new PATH with dir added or taken out, None when there's nothing to change.
fn edited_path(cur: &str, dir: &str, add: bool) -> Option<String> {
    let mut parts = Vec::new();
    let mut found = false;
    for p in cur.split(';') {
        if p.is_empty() {
            continue;
        }
        if paths::same(p.trim_end_matches('\\'), dir.trim_end_matches('\\')) {
            found = true;
            if !add {
                continue;
            }
        }
        parts.push(p);
    }
    if add == found {
        return None;
    }
    if add {
        parts.push(dir);
    }
    Some(parts.join(";"))
}

fn broadcast_env_change() {
    let mut res = 0usize;
    // SAFETY: "Environment" is a static wide string; res is a valid out pointer.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(w!("Environment").as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            3000,
            Some(&mut res),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::edited_path;

    #[test]
    fn edited_path_adds_once_and_removes() {
        let cur = r"C:\Windows;;C:\Tools\";
        assert_eq!(
            edited_path(cur, r"C:\ABA", true).as_deref(),
            Some(r"C:\Windows;C:\Tools\;C:\ABA")
        );
        assert_eq!(edited_path(r"C:\Windows;c:\aba\", r"C:\ABA", true), None);
        assert_eq!(
            edited_path(r"C:\Windows;c:\aba\;C:\x", r"C:\ABA", false).as_deref(),
            Some(r"C:\Windows;C:\x")
        );
        assert_eq!(edited_path(cur, r"C:\ABA", false), None);
    }
}
