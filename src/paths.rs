//! Every on-disk location and name ABA uses (Go: `internal/paths`).
//!
//! The installed footprint deliberately uses neutral names ("File Access Monitor")
//! so that a stealer enumerating services or Program Files does not immediately
//! spot a honeypot tool and skip its file-grabbing stage. This is low-profile,
//! not hidden: everything is documented and visible to an administrator.

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    GetLongPathNameW, OPEN_EXISTING,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::HSTRING;

pub const PRODUCT_NAME: &str = "ABA";

pub const SERVICE_NAME: &str = "FileAccessMonitor";
pub const SERVICE_DISPLAY_NAME: &str = "File Access Monitor";
/// Anything running as you can read a service's description. It used to say
/// "watches decoy files": no need to tell a stealer what this is in so many words.
pub const SERVICE_DESCRIPTION: &str = "Monitors file access and reports unusual activity.";

const INSTALL_DIR_NAME: &str = "File Access Monitor";
const DATA_DIR_NAME: &str = "FileAccessMonitor";

/// What users type; on PATH.
pub const CLI_EXE: &str = "aba.exe";
/// Identical copy the service runs from.
pub const SERVICE_EXE: &str = "famsvc.exe";
/// Port-only: ABA's window and tray icon (src/bin/aba-app), installed next to
/// aba.exe when it sits next to the aba.exe that installs.
pub const APP_EXE: &str = "aba-app.exe";
/// Next to the installing aba.exe (or in the program folder): leave the app out,
/// now and on later installs (upstream's install.ps1 writes it for ABA_NO_APP).
pub const APP_OFF: &str = "aba-app.off";

/// Windows compares file names ignoring case.
const FOLD_CASE: bool = true;

/// Joins path elements with `\` and cleans the result, like Go's `filepath.Join`.
pub fn join(elems: &[&str]) -> String {
    let parts: Vec<&str> = elems.iter().copied().filter(|e| !e.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    clean_lexical(&parts.join("\\"))
}

/// InstallDir is admin-write-only (Program Files), so the SYSTEM service can
/// never be made to run attacker-controlled code.
pub fn install_dir() -> String {
    join(&[&program_files(), INSTALL_DIR_NAME])
}

/// DataDir holds config, state, alerts and logs. Only SYSTEM and
/// Administrators can get in: it lists every bait and every program you
/// trusted, which is exactly what a stealer would like to read. What `aba`
/// shows without admin rights comes from `public_status_file`.
pub fn data_dir() -> String {
    let pd = std::env::var("ProgramData")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    join(&[&pd, DATA_DIR_NAME])
}

fn program_files() -> String {
    // SAFETY: SHGetKnownFolderPath returns a CoTaskMem-allocated string we free.
    unsafe {
        if let Ok(p) = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None) {
            let s = p.to_string().unwrap_or_default();
            CoTaskMemFree(Some(p.0 as *const _));
            if !s.is_empty() {
                return s;
            }
        }
    }
    match std::env::var("ProgramFiles") {
        Ok(p) if !p.is_empty() => p,
        _ => r"C:\Program Files".to_string(),
    }
}

pub fn installed_cli() -> String {
    join(&[&install_dir(), CLI_EXE])
}
pub fn installed_app() -> String {
    join(&[&install_dir(), APP_EXE])
}
pub fn installed_service() -> String {
    join(&[&install_dir(), SERVICE_EXE])
}

pub fn config_file() -> String {
    join(&[&data_dir(), "config.json"])
}
pub fn state_file() -> String {
    join(&[&data_dir(), "state.json"])
}
/// Admin-only, and encrypted where the OS offers it.
pub fn secrets_file() -> String {
    join(&[&data_dir(), "secrets.json"])
}
pub fn alerts_dir() -> String {
    join(&[&data_dir(), "alerts"])
}
/// What the autopsy of a caught program saved (one folder per alert):
/// admin-only, like everything in the data folder but public/.
pub fn evidence_dir() -> String {
    join(&[&data_dir(), "evidence"])
}
pub fn log_file() -> String {
    join(&[&data_dir(), "service.log"])
}
pub fn test_file() -> String {
    join(&[&data_dir(), "pending-test.json"])
}
/// How a bait put out for `aba clipboard test` went, when the guard caught
/// nothing (clipbait::TestResult).
pub fn clipboard_test_file() -> String {
    join(&[&data_dir(), "clipboard-test.json"])
}
/// The one corner of the data folder anyone may read.
pub fn public_dir() -> String {
    join(&[&data_dir(), "public"])
}
pub fn public_status_file() -> String {
    join(&[&public_dir(), "status.json"])
}

/// Normalises a path for comparison (ignoring case where the operating
/// system does).
pub fn clean(p: &str) -> String {
    let p = clean_lexical(p);
    if FOLD_CASE { p.to_lowercase() } else { p }
}

/// Reports whether two paths refer to the same location.
pub fn same(a: &str, b: &str) -> bool {
    clean(a) == clean(b)
}

/// Reports whether p is inside dir.
pub fn under(p: &str, dir: &str) -> bool {
    if dir.is_empty() {
        return false;
    }
    let p = clean(p);
    let mut dir = clean(dir);
    if !dir.ends_with('\\') {
        dir.push('\\');
    }
    p.starts_with(&dir)
}

/// The canonical form used to look paths up in maps.
pub fn key(p: &str) -> String {
    clean(&long(p))
}

/// Whether this operating system's file names ignore case (so a command line
/// naming them does too).
pub fn folds_case() -> bool {
    FOLD_CASE
}

fn is_sep(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// Length of the volume name: `C:`, `\\host\share`, `\\.\X` / `\\?\X`
/// (`\\?\UNC\host\share`). Mirrors Go's Windows `volumeNameLen`.
fn volume_name_len(p: &[u8]) -> usize {
    if p.len() >= 2 && p[1] == b':' && p[0].is_ascii_alphabetic() {
        return 2;
    }
    if p.len() < 2 || !is_sep(p[0]) || !is_sep(p[1]) {
        return 0;
    }
    // Device path: \\.\X or \\?\X, X being one component (or UNC\host\share).
    if p.len() >= 3 && (p[2] == b'.' || p[2] == b'?') && (p.len() == 3 || is_sep(p[3])) {
        let mut i = 4.min(p.len());
        let comp_end = |from: usize| {
            let mut j = from;
            while j < p.len() && !is_sep(p[j]) {
                j += 1;
            }
            j
        };
        let first = comp_end(i);
        if p[i..first].eq_ignore_ascii_case(b"UNC") {
            i = first;
            for _ in 0..2 {
                if i < p.len() {
                    i = comp_end(i + 1);
                }
            }
            return i;
        }
        return first;
    }
    // UNC: \\host\share
    if p.len() >= 3 && is_sep(p[2]) {
        return 0; // \\\ is not a UNC name
    }
    let mut i = 2;
    while i < p.len() && !is_sep(p[i]) {
        i += 1;
    }
    if i >= p.len() {
        return 0; // \\host alone
    }
    i += 1;
    if i >= p.len() || is_sep(p[i]) {
        return 0; // no share
    }
    while i < p.len() && !is_sep(p[i]) {
        i += 1;
    }
    i
}

/// Go's `filepath.Clean` for Windows: purely lexical, `/` becomes `\`.
pub fn clean_lexical(path: &str) -> String {
    let b = path.as_bytes();
    let vol_len = volume_name_len(b);
    let vol = &path[..vol_len];
    let rest = &b[vol_len..];
    if rest.is_empty() {
        if vol_len > 1 && is_sep(b[0]) && is_sep(b[1]) {
            return vol.replace('/', "\\");
        }
        return format!("{vol}.");
    }
    let rooted = is_sep(rest[0]);
    let n = rest.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.push(b'\\');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if is_sep(rest[r]) || (rest[r] == b'.' && (r + 1 == n || is_sep(rest[r + 1]))) {
            // empty element or "."
            r += 1;
        } else if rest[r] == b'.' && rest[r + 1] == b'.' && (r + 2 == n || is_sep(rest[r + 2])) {
            r += 2;
            if out.len() > dotdot {
                out.pop();
                while out.len() > dotdot && !is_sep(out[out.len() - 1]) {
                    out.pop();
                }
                // Go keeps w at the separator position: drop it too.
                if out.len() > dotdot && is_sep(out[out.len() - 1]) {
                    out.pop();
                }
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'\\');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'\\');
            }
            while r < n && !is_sep(rest[r]) {
                out.push(rest[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    // A relative path whose first element holds a colon would read as a
    // volume: Go prefixes `.\`.
    if vol_len == 0 {
        for &c in &out {
            if is_sep(c) {
                break;
            }
            if c == b':' {
                out.splice(0..0, *b".\\");
                break;
            }
        }
    }
    // Only ASCII bytes were inserted or removed at component boundaries, so
    // the result is still valid UTF-8.
    let body = String::from_utf8(out).expect("clean keeps UTF-8");
    format!("{}{}", vol.replace('/', "\\"), body)
}

/// Expands 8.3 short names (C:\Users\VULNIX~1 -> C:\Users\vulnix0x4) so
/// the same file always compares equal. It only queries directory entries,
/// never file contents, so it's safe to call on baits. Paths that don't exist
/// are returned unchanged.
pub fn long(p: &str) -> String {
    if !p.contains('~') {
        return p.to_string();
    }
    let mut buf = vec![0u16; 32767];
    // SAFETY: buffer is valid for its length.
    let n = unsafe { GetLongPathNameW(&HSTRING::from(p), Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return p.to_string();
    }
    String::from_utf16_lossy(&buf[..n])
}

/// Opens p for its attributes only (nothing read, no audit event, no oplock
/// broken) and returns what Windows says about the file.
pub fn file_info(p: &str) -> Option<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: plain Win32 calls; the handle is closed before returning.
    unsafe {
        let h: HANDLE = CreateFileW(
            &HSTRING::from(p),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        .ok()?;
        let mut fi = BY_HANDLE_FILE_INFORMATION::default();
        let ok = GetFileInformationByHandle(h, &mut fi).is_ok();
        let _ = CloseHandle(h);
        ok.then_some(fi)
    }
}

/// Identifies the file at p whatever name it's reached by (two hard links to
/// one file have the same ID). It asks only for the file's attributes.
pub fn file_id(p: &str) -> Option<String> {
    let fi = file_info(p)?;
    Some(format!(
        "{:08x}{:08x}{:08x}",
        fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Under and Same decide things like "is this update file really in ABA's own
    // folder" and "is this program in Program Files": they must not be fooled by
    // a sibling folder with a longer name, and must follow the operating system
    // on whether case matters.
    #[test]
    fn under_and_same() {
        let root = join(&["\\data", "File Access Monitor"]);
        let inside = join(&[&root, "updates", "aba.bin"]);

        assert!(under(&inside, &root) && under(&inside, &format!("{root}\\")));
        for not in [
            root.clone(),
            format!("{root} 2"),
            join(&["\\data", "other", "aba.bin"]),
        ] {
            assert!(!under(&not, &root), "{not} is not under {root}");
        }
        assert!(!under(&inside, ""), "nothing is under an unknown folder");
        assert!(same(&root, &format!("{root}\\")));
        assert!(same(&join(&[&root, "updates", ".."]), &root));
        assert_eq!(same(&inside, &inside.to_uppercase()), FOLD_CASE);
        assert_eq!(key(&inside), clean(&inside));
    }

    // Rewritten intention: Go's filepath.Clean comes from the standard library;
    // here it's ported by hand, so its cases are checked against Go's output.
    #[test]
    fn clean_matches_go() {
        for (input, want) in [
            ("", "."),
            ("a/b/../c", r"a\c"),
            (r"C:\a\.\b\..\..\c", r"C:\c"),
            (r"C:\..\a", r"C:\a"),
            ("C:", "C:."),
            (r"C:\", r"C:\"),
            (r"..\..\a", r"..\..\a"),
            (r"a\..\..", ".."),
            (r"\\host\share\x\..", r"\\host\share\"),
            (r"\\host\share", r"\\host\share"),
            ("a:b", "a:b"),
            ("a/../c:", r".\c:"),
            (r"C:\a\\b\", r"C:\a\b"),
            (r"\a\b\..\..\..", r"\"),
        ] {
            assert_eq!(clean_lexical(input), want, "clean({input:?})");
        }
    }

    #[test]
    fn file_id_is_stable() {
        let exe = std::env::current_exe().unwrap();
        let p = exe.to_str().unwrap();
        let id = file_id(p).expect("id of our own exe");
        assert_eq!(id.len(), 24);
        assert_eq!(file_id(&p.to_uppercase()), Some(id));
        assert_eq!(file_id(r"C:\definitely\not\here.exe"), None);
    }
}
