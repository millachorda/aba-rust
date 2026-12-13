//! The app entry, under a scratch key of the current user's registry
//! (`HKCU\Software\ABA-test-<pid>-<test>`, not an Uninstall key) and in a temp
//! folder: the real thing needs administrator rights and would show up in
//! Windows' list. Only `AppEntry` methods are called here, never
//! register_app/refresh_app/unregister_app.

use std::collections::HashMap;
use std::fs;

use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Com::{IPersistFile, STGM_READ};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface};

use super::appentry_windows::{AppEntry, Com};
use crate::regkey::{Key, delete_key};
use crate::{gofs, paths};

/// The entry plus what cleans up after it.
struct TestEntry {
    e: AppEntry,
    _dir: tempfile::TempDir,
}

impl Drop for TestEntry {
    fn drop(&mut self) {
        let _ = delete_key(self.e.root, &self.e.key_path);
    }
}

impl std::ops::Deref for TestEntry {
    type Target = AppEntry;
    fn deref(&self) -> &AppEntry {
        &self.e
    }
}

fn test_entry(name: &str) -> TestEntry {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let prog = gofs::j(&[&root, "File Access Monitor"]);
    fs::create_dir_all(gofs::j(&[&prog, "updates"])).unwrap();
    // Two "copies of ABA" of 3 KB and 2 KB, and a download that mustn't be counted.
    for (n, size) in [
        ("aba.exe", 3 << 10),
        ("famsvc.exe", 2 << 10),
        (r"updates\aba-v9.exe", 64 << 10),
    ] {
        fs::write(gofs::j(&[&prog, n]), vec![0u8; size]).unwrap();
    }
    let e = AppEntry {
        root: HKEY_CURRENT_USER,
        key_path: format!(r"Software\ABA-test-{}-{name}", std::process::id()),
        menu_dir: gofs::j(&[&root, "Start Menu", "Programs"]),
        exe: gofs::j(&[&prog, "aba.exe"]),
        app: gofs::j(&[&prog, "aba-app.exe"]),
        dir: prog,
    };
    TestEntry { e, _dir: dir }
}

const STRINGS: &[&str] = &[
    "DisplayName",
    "DisplayVersion",
    "Publisher",
    "URLInfoAbout",
    "InstallLocation",
    "DisplayIcon",
    "UninstallString",
    "QuietUninstallString",
    "InstallDate",
];
const NUMBERS: &[&str] = &["NoModify", "NoRepair", "EstimatedSize"];

/// Go reads every value; the entry's values are known, so they're asked by name.
fn read_key(e: &AppEntry) -> (HashMap<String, String>, HashMap<String, u64>) {
    let k = Key::open(e.root, &e.key_path, KEY_QUERY_VALUE)
        .unwrap_or_else(|err| panic!("the Installed apps entry is missing: {err}"));
    let mut strs = HashMap::new();
    let mut nums = HashMap::new();
    for n in STRINGS {
        if let Ok((s, _)) = k.get_string_value(n) {
            strs.insert(n.to_string(), s);
        }
    }
    for n in NUMBERS {
        if let Ok(v) = k.get_integer(n) {
            nums.insert(n.to_string(), v);
        }
    }
    (strs, nums)
}

fn exists(p: &str) -> bool {
    fs::metadata(p).is_ok()
}

#[test]
fn register_app_writes_the_entry_and_the_shortcut() {
    let e = test_entry("register");
    e.register("v1.2.3").unwrap();
    let (strs, nums) = read_key(&e);
    for (name, want) in [
        ("DisplayName", "A Better Antivirus".to_string()),
        ("DisplayVersion", "1.2.3".into()),
        ("InstallLocation", e.dir.clone()),
        ("DisplayIcon", e.exe.clone()),
        (
            "UninstallString",
            format!("\"{}\" uninstall --elevated-pause", e.exe),
        ),
        (
            "QuietUninstallString",
            format!("\"{}\" uninstall --yes", e.exe),
        ),
    ] {
        assert_eq!(strs.get(name), Some(&want), "{name}");
    }
    assert!(
        strs.get("Publisher").is_some_and(|s| !s.is_empty())
            && strs.get("URLInfoAbout").is_some_and(|s| !s.is_empty()),
        "Publisher and URLInfoAbout should be filled in: {strs:?}"
    );
    assert_eq!(
        strs.get("InstallDate").map(String::len),
        Some(8),
        "InstallDate want YYYYMMDD"
    );
    assert_eq!(
        (nums.get("NoModify"), nums.get("NoRepair")),
        (Some(&1), Some(&1))
    );
    assert_eq!(
        nums.get("EstimatedSize"),
        Some(&5),
        "the two programs, not the downloaded update"
    );

    // The shortcut is named after the app, sits in the Start menu folder and
    // opens the installed aba.exe (asked of Windows, the way the Start menu does).
    let target = shortcut_target(&gofs::j(&[&e.menu_dir, "A Better Antivirus.lnk"]))
        .expect("the Start menu shortcut can't be read");
    assert!(
        paths::same(&paths::long(&target), &paths::long(&e.exe)),
        "the shortcut opens {target}, want {}",
        e.exe
    );
    // And "ABA reports" next to it, which runs `aba reports`.
    let reports = gofs::j(&[&e.menu_dir, "ABA reports.lnk"]);
    let target = shortcut_target(&reports).expect("the reports shortcut can't be read");
    assert!(
        paths::same(&paths::long(&target), &paths::long(&e.exe)),
        "the reports shortcut opens {target}, want {}",
        e.exe
    );
    assert_eq!(shortcut_args(&reports).unwrap(), "reports");
    assert_eq!(
        shortcut_args(&e.shortcut()).unwrap(),
        "",
        "the main shortcut runs the dashboard"
    );
}

// Port-only: with aba-app.exe installed, the main shortcut opens the window.
#[test]
fn register_app_points_the_shortcut_at_the_window_when_installed() {
    let e = test_entry("register-app");
    fs::write(&e.app, b"app").unwrap();
    e.register("v1.2.3").unwrap();
    let target = shortcut_target(&e.shortcut()).expect("the Start menu shortcut can't be read");
    assert!(
        paths::same(&paths::long(&target), &paths::long(&e.app)),
        "the shortcut opens {target}, want {}",
        e.app
    );
}

/// Which IShellLinkW getter to ask.
enum Get {
    Path,
    Args,
}

fn shortcut_target(lnk: &str) -> windows::core::Result<String> {
    shortcut_get(lnk, Get::Path)
}

fn shortcut_args(lnk: &str) -> windows::core::Result<String> {
    shortcut_get(lnk, Get::Args)
}

/// shortcutGet loads a .lnk and asks it IShellLinkW's GetPath or GetArguments.
fn shortcut_get(lnk: &str, what: Get) -> windows::core::Result<String> {
    let _com = Com::init().unwrap();
    // SAFETY: COM interfaces used and released within the scope of _com.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        let file: IPersistFile = link.cast()?;
        file.Load(&HSTRING::from(lnk), STGM_READ)?;
        let mut buf = vec![0u16; 32767];
        match what {
            // No WIN32_FIND_DATA, no flags.
            Get::Path => link.GetPath(&mut buf, std::ptr::null_mut(), 0)?,
            Get::Args => link.GetArguments(&mut buf)?,
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(String::from_utf16_lossy(&buf[..n]))
    }
}

#[test]
fn register_app_twice_is_fine() {
    let e = test_entry("twice");
    for i in 0..2 {
        e.register("v1.0.0")
            .unwrap_or_else(|err| panic!("run {}: {err:#}", i + 1));
    }
}

#[test]
fn refresh_app_after_an_update() {
    let e = test_entry("refresh");
    e.register("v1.0.0").unwrap();
    // Installed a while ago, and the owner removed the shortcut since.
    Key::open(e.root, &e.key_path, KEY_SET_VALUE)
        .unwrap()
        .set_string("InstallDate", "20200102")
        .unwrap();
    for lnk in [e.shortcut(), e.reports_shortcut()] {
        fs::remove_file(lnk).unwrap();
    }

    e.refresh("v1.1.0").unwrap();
    let (strs, _) = read_key(&e);
    assert_eq!(strs["DisplayVersion"], "1.1.0");
    assert_eq!(
        strs["InstallDate"], "20200102",
        "an update must not change it"
    );
    assert!(
        !exists(&e.shortcut()) && !exists(&e.reports_shortcut()),
        "an update put back a shortcut the owner had deleted"
    );
}

#[test]
fn refresh_app_adds_the_reports_shortcut_once() {
    // Listed by a version from before there were reports: an entry and the
    // one shortcut, no reports shortcut and no note that it was ever made.
    let e = test_entry("reports-once");
    e.write_key("v0.9.0").unwrap();
    fs::create_dir_all(&e.menu_dir).unwrap();
    e.refresh("v0.10.0").unwrap();
    assert!(
        exists(&e.reports_shortcut()),
        "the update didn't add the ABA reports shortcut"
    );
    assert!(
        !exists(&e.shortcut()),
        "the update put back the main shortcut, which this install didn't have"
    );
    // Deleted by the owner afterwards: the next update leaves it deleted.
    fs::remove_file(e.reports_shortcut()).unwrap();
    e.refresh("v0.10.1").unwrap();
    assert!(
        !exists(&e.reports_shortcut()),
        "a second update put back the reports shortcut the owner had deleted"
    );
}

#[test]
fn refresh_app_gives_an_older_install_its_entry() {
    // An install from before ABA listed itself: the first update adds both.
    let e = test_entry("older");
    e.refresh("v2.0.0").unwrap();
    let (strs, _) = read_key(&e);
    assert_eq!(strs["DisplayVersion"], "2.0.0");
    assert!(
        exists(&e.shortcut()) && exists(&e.reports_shortcut()),
        "no Start menu shortcuts after the update"
    );
}

#[test]
fn unregister_app_removes_both() {
    let e = test_entry("unregister");
    e.register("v1.0.0").unwrap();
    e.unregister().unwrap();
    assert!(!e.registered(), "the Installed apps entry is still there");
    assert!(
        !exists(&e.shortcut()) && !exists(&e.reports_shortcut()),
        "a Start menu shortcut is still there"
    );
    // Uninstalling something that was never listed (an older install) is not an error.
    e.unregister().unwrap();
}

#[test]
fn uninstall_command_forms() {
    // (Go: cli/appentry_windows_test.go checks the same strings.)
    let exe = r"C:\Program Files\File Access Monitor\aba.exe";
    assert_eq!(
        super::uninstall_command(exe, false),
        format!("\"{exe}\" uninstall --elevated-pause")
    );
    assert_eq!(
        super::uninstall_command(exe, true),
        format!("\"{exe}\" uninstall --yes")
    );
}
