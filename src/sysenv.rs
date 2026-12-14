//! Go: closed package `internal/sysenv` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! A clean, machine-derived environment for child processes: the Windows
//! folders read from HKLM instead of trusting the (possibly tampered)
//! inherited environment, plus the user profile folders of a token.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_WOW64_64KEY, RegEnumValueW,
};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::core::PWSTR;

use crate::regkey::Key;

/// The machine-wide folders a clean environment is built from. Empty fields
/// are filled in by [`Values::defaults`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values {
    pub system_root: String,
    pub system_drive: String,
    pub program_data: String,
    pub public: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub common_files: String,
    pub common_files_x86: String,
    pub path: String,
    pub path_ext: String,
    pub ps_module_path: String,
}

const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC";

impl Values {
    /// Fills every empty field from the ones before it, ending at the stock
    /// Windows layout under `C:\Windows`.
    pub fn defaults(&self) -> Values {
        let mut v = self.clone();
        if v.system_root.is_empty() {
            v.system_root = r"C:\Windows".to_string();
        }
        if v.system_drive.is_empty() {
            v.system_drive = drive_of(&v.system_root);
        }
        let sd = v.system_drive.clone();
        if v.program_data.is_empty() {
            v.program_data = sd.clone() + r"\ProgramData";
        }
        if v.public.is_empty() {
            v.public = sd.clone() + r"\Users\Public";
        }
        if v.program_files.is_empty() {
            v.program_files = sd.clone() + r"\Program Files";
        }
        if v.program_files_x86.is_empty() {
            v.program_files_x86 = sd + r"\Program Files (x86)";
        }
        if v.common_files.is_empty() {
            v.common_files = v.program_files.clone() + r"\Common Files";
        }
        if v.common_files_x86.is_empty() {
            v.common_files_x86 = v.program_files_x86.clone() + r"\Common Files";
        }
        let sr = &v.system_root;
        if v.path.is_empty() {
            v.path = format!(
                r"{sr}\system32;{sr};{sr}\System32\Wbem;{sr}\System32\WindowsPowerShell\v1.0\"
            );
        }
        if v.path_ext.is_empty() {
            v.path_ext = DEFAULT_PATHEXT.to_string();
        }
        if v.ps_module_path.is_empty() {
            v.ps_module_path = format!(
                r"{}\WindowsPowerShell\Modules;{sr}\system32\WindowsPowerShell\v1.0\Modules",
                v.program_files
            );
        }
        v
    }

    /// The folder variables these values stand for, by their Windows names.
    pub fn vars(&self) -> BTreeMap<String, String> {
        [
            ("SystemRoot", &self.system_root),
            ("windir", &self.system_root),
            ("SystemDrive", &self.system_drive),
            ("ProgramData", &self.program_data),
            ("ALLUSERSPROFILE", &self.program_data),
            ("PUBLIC", &self.public),
            ("ProgramFiles", &self.program_files),
            ("ProgramW6432", &self.program_files),
            ("ProgramFiles(x86)", &self.program_files_x86),
            ("CommonProgramFiles", &self.common_files),
            ("CommonProgramW6432", &self.common_files),
            ("CommonProgramFiles(x86)", &self.common_files_x86),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
    }
}

/// `X:` of a `X:\...` path, else `C:`.
fn drive_of(root: &str) -> String {
    let b = root.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        root[..2].to_string()
    } else {
        "C:".to_string()
    }
}

pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// A variable by exact name, else by case-insensitive name.
fn lookup_fold<'a>(vars: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    if let Some(v) = vars.get(name) {
        return Some(v);
    }
    vars.iter()
        .find(|(k, _)| equal_fold(k, name))
        .map(|(_, v)| v.as_str())
}

/// Expands `%NAME%` references from `vars` only. Any unknown name (`%%`
/// included) fails the whole expansion; a lone `%` is kept as is.
pub fn expand(s: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    let mut b = String::new();
    let mut s = s;
    loop {
        let Some(i) = s.find('%') else {
            b.push_str(s);
            return Some(b);
        };
        let Some(j) = s[i + 1..].find('%') else {
            b.push_str(s);
            return Some(b);
        };
        let v = lookup_fold(vars, &s[i + 1..i + 1 + j])?;
        b.push_str(&s[..i]);
        b.push_str(v);
        s = &s[i + j + 2..];
    }
}

/// Expands each entry of a `;` list, dropping empty entries and those that
/// do not expand.
pub fn expand_list(s: &str, vars: &BTreeMap<String, String>) -> String {
    s.split(';')
        .filter(|p| !p.is_empty())
        .filter_map(|p| expand(p, vars))
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(";")
}

/// Variables never passed on: loader and runtime hooks a malicious parent
/// could plant (.NET profilers, compatibility shims, Go runtime knobs).
const DROPPED_PREFIXES: [&str; 4] = ["COR_", "CORECLR_", "COMPLUS_", "DOTNET_"];
const DROPPED_NAMES: [&str; 5] = [
    "__COMPAT_LAYER",
    "__PSLockdownPolicy",
    "GODEBUG",
    "GOTRACEBACK",
    "ABA_USER",
];

fn dropped(k: &str) -> bool {
    let up = k.to_uppercase();
    DROPPED_PREFIXES.iter().any(|p| up.starts_with(p))
        || DROPPED_NAMES.iter().any(|n| equal_fold(n, k))
}

fn sorted_keys(m: &BTreeMap<String, String>) -> Vec<&String> {
    let mut keys: Vec<_> = m.keys().collect();
    keys.sort_by_key(|k| k.to_lowercase());
    keys
}

/// `env` (Go's `os.Environ` form, `K=V`) with the folder, shell and profile
/// variables replaced by the ones derived from `v` and `profile`, and the
/// dangerous hooks dropped. Everything else passes through.
// guess: Go's argument order of `v` and `profile` is not recoverable from the binary.
pub fn clean(env: &[String], v: &Values, profile: &str) -> Vec<String> {
    let m = v.defaults();
    let mut vars = m.vars();
    vars.insert(
        "ComSpec".into(),
        m.system_root.clone() + r"\system32\cmd.exe",
    );
    vars.insert("Path".into(), m.path.clone());
    vars.insert("PATHEXT".into(), m.path_ext.clone());
    vars.insert("PSModulePath".into(), m.ps_module_path.clone());
    if !profile.is_empty() {
        vars.insert("USERPROFILE".into(), profile.to_string());
        vars.insert("APPDATA".into(), profile.to_string() + r"\AppData\Roaming");
        vars.insert(
            "LOCALAPPDATA".into(),
            profile.to_string() + r"\AppData\Local",
        );
        vars.insert("TEMP".into(), profile.to_string() + r"\AppData\Local\Temp");
        vars.insert("TMP".into(), profile.to_string() + r"\AppData\Local\Temp");
    }
    let mut out = Vec::new();
    for kv in env {
        match kv.split_once('=') {
            Some((k, _)) if !k.is_empty() => {
                if dropped(k) || lookup_fold(&vars, k).is_some() {
                    continue;
                }
                out.push(kv.clone());
            }
            _ => out.push(kv.clone()),
        }
    }
    for k in sorted_keys(&vars) {
        let v = &vars[k];
        if !v.is_empty() {
            out.push(format!("{k}={v}"));
        }
    }
    out
}

// guess: a link-time `-X` string var, "0" in the shipped binary; "1" lets the
// process environment override the registry folders (test builds).
const ENV_OVERRIDES: bool = false;

/// The machine's folders and Path as HKLM has them (read once per process).
pub fn machine() -> Values {
    static MACHINE: OnceLock<Values> = OnceLock::new();
    let mut v = MACHINE.get_or_init(read_machine).clone();
    if ENV_OVERRIDES {
        let first = |names: &[&str]| {
            names
                .iter()
                .map(|n| std::env::var(n).unwrap_or_default())
                .find(|s| !s.is_empty())
        };
        if let Some(s) = first(&["ProgramData"]) {
            v.program_data = s;
        }
        if let Some(s) = first(&["ProgramW6432", "ProgramFiles"]) {
            v.program_files = s;
        }
        if let Some(s) = first(&["ProgramFiles(x86)"]) {
            v.program_files_x86 = s;
        }
    }
    v
}

/// Go's `filepath.IsAbs` on Windows: `X:\...` or a UNC/device path.
// shortcut: no reserved-name (`NUL`) case, upgrade if such paths reach here.
fn is_abs(p: &str) -> bool {
    let b = p.as_bytes();
    let sep = |c: u8| c == b'\\' || c == b'/';
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && sep(b[2]))
        || (b.len() >= 3 && sep(b[0]) && sep(b[1]) && !sep(b[2]))
}

fn string_value(k: &Key, name: &str) -> String {
    k.get_string_value(name).map(|(s, _)| s).unwrap_or_default()
}

/// Go's `registry.Key.ReadValueNames(-1)` (crate::regkey has no such call).
fn value_names(k: &Key) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut buf = [0u16; 16384]; // value names are at most 16383 characters
    for i in 0.. {
        let mut n = buf.len() as u32;
        // SAFETY: buf holds n characters; the other out-params are optional.
        let r = unsafe {
            RegEnumValueW(
                k.0,
                i,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut n,
                None,
                None,
                None,
                None,
            )
        };
        match r {
            ERROR_SUCCESS => out.push(String::from_utf16_lossy(&buf[..n as usize])),
            ERROR_NO_MORE_ITEMS => break,
            _ => return None,
        }
    }
    Some(out)
}

fn read_machine() -> Values {
    let mut v = Values::default();
    let mut buf = [0u16; 260];
    // SAFETY: buf is a valid output buffer.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n > 0 && n < buf.len() {
        let dir = String::from_utf16_lossy(&buf[..n]);
        if is_abs(&dir) {
            v.system_root = dir;
        }
    }
    v.system_drive = drive_of(&v.defaults().system_root);

    // Registry folders may only use SystemRoot and SystemDrive.
    let base = v.defaults().vars();
    let abs = |raw: String| match expand(&raw, &base) {
        Some(s) if is_abs(&s) => crate::paths::clean_lexical(&s),
        _ => String::new(),
    };
    if let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        KEY_QUERY_VALUE,
    ) {
        v.program_data = abs(string_value(&k, "ProgramData"));
        v.public = abs(string_value(&k, "Public"));
    }
    if let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion",
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    ) {
        v.program_files = abs(string_value(&k, "ProgramFilesDir"));
        v.program_files_x86 = abs(string_value(&k, "ProgramFilesDir (x86)"));
        v.common_files = abs(string_value(&k, "CommonFilesDir"));
        v.common_files_x86 = abs(string_value(&k, "CommonFilesDir (x86)"));
    }

    let d = v.defaults();
    if let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        KEY_QUERY_VALUE,
    ) {
        let mut vars = d.vars();
        // Other machine variables (JAVA_HOME...) so Path can use them; each
        // expands against the folder variables only.
        if let Some(names) = value_names(&k) {
            for name in names {
                if lookup_fold(&vars, &name).is_some() {
                    continue;
                }
                let raw = string_value(&k, &name);
                if let Some(s) = expand(&raw, &d.vars()) {
                    vars.insert(name, s);
                }
            }
        }
        v.path = expand_list(&string_value(&k, "Path"), &vars);
        v.path_ext = string_value(&k, "PATHEXT");
        v.ps_module_path = expand_list(&string_value(&k, "PSModulePath"), &vars);
    }
    v
}

/// The profile folder of a user SID, from HKLM's ProfileList; "" if unknown.
pub fn profile_dir(sid: &str) -> String {
    if sid.is_empty() || sid.contains(['\\', '/']) {
        return String::new();
    }
    let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"),
        KEY_QUERY_VALUE,
    ) else {
        return String::new();
    };
    let raw = string_value(&k, "ProfileImagePath");
    match expand(&raw, &machine().defaults().vars()) {
        Some(s) if is_abs(&s) => crate::paths::clean_lexical(&s),
        _ => String::new(),
    }
}

/// Go's `windows.GetCurrentProcessToken()` pseudo-handle.
pub const CURRENT_PROCESS_TOKEN: HANDLE = HANDLE(-4isize as *mut core::ffi::c_void);

/// The SID string of a token's user.
pub(crate) fn token_user_sid(t: HANDLE) -> Option<String> {
    let mut n = 0u32;
    // SAFETY: first call sizes the buffer, second fills it.
    unsafe {
        let _ = GetTokenInformation(t, TokenUser, None, 0, &mut n);
        let mut buf = vec![0u64; (n as usize).div_ceil(8)];
        GetTokenInformation(t, TokenUser, Some(buf.as_mut_ptr() as *mut _), n, &mut n).ok()?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        crate::winsec::sid_string(tu.User.Sid).ok()
    }
}

/// The profile folder of a token's user; "" if unknown.
pub fn token_profile(t: HANDLE) -> String {
    match token_user_sid(t) {
        Some(sid) => profile_dir(&sid),
        None => String::new(),
    }
}

/// `%LOCALAPPDATA%` of the current process user, from the registry.
pub fn local_app_data() -> String {
    let p = token_profile(CURRENT_PROCESS_TOKEN);
    if p.is_empty() {
        return String::new();
    }
    crate::paths::join(&[&p, "AppData", "Local"])
}

/// Go's `syscall.Environ()`: `K=V` strings, including the `=C:=...` ones.
pub(crate) fn process_env() -> Vec<String> {
    std::env::vars_os()
        .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
        .collect()
}

/// The current environment, cleaned with the machine folders and the
/// process user's profile.
pub fn environ() -> Vec<String> {
    clean(
        &process_env(),
        &machine(),
        &token_profile(CURRENT_PROCESS_TOKEN),
    )
}

/// Replaces this process's environment with [`environ`].
pub fn clean_process() {
    let mut want: BTreeMap<String, String> = BTreeMap::new();
    for kv in environ() {
        if let Some((k, _)) = kv.split_once('=')
            && !k.is_empty()
        {
            want.insert(k.to_uppercase(), kv.clone());
        }
    }
    for kv in process_env() {
        if let Some((k, _)) = kv.split_once('=')
            && !k.is_empty()
            && want.get(&k.to_uppercase()) != Some(&kv)
        {
            // SAFETY: Go's syscall.Unsetenv; callers run this at startup.
            unsafe { std::env::remove_var(k) };
        }
    }
    for kv in want.values() {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if std::env::var(k).unwrap_or_default() != v {
            // SAFETY: as above.
            unsafe { std::env::set_var(k, v) };
        }
    }
}

/// [`clean_process`] when elevated, except as LocalSystem (a service, whose
/// environment comes from the SCM).
pub fn clean_process_if_elevated() {
    if !crate::winsec::is_elevated() {
        return;
    }
    if token_user_sid(CURRENT_PROCESS_TOKEN).as_deref() == Some("S-1-5-18") {
        return;
    }
    clean_process();
}

/// Every profile folder on the machine, by SID.
pub fn profiles() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        KEY_ENUMERATE_SUB_KEYS,
    ) else {
        return m;
    };
    let Ok(names) = k.sub_key_names() else {
        return m;
    };
    for sid in names {
        let dir = profile_dir(&sid);
        if !dir.is_empty() {
            m.insert(sid, dir);
        }
    }
    m
}

fn ci_value(name: &str) -> Option<u64> {
    let k = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\CI\Policy",
        KEY_QUERY_VALUE,
    )
    .ok()?;
    k.get_integer(name).ok()
}

/// Smart App Control state: "on", "evaluating", "off", or "" if unknown.
pub fn smart_app_control() -> String {
    match ci_value("VerifiedAndReputablePolicyState") {
        None => "",
        Some(1) => "on",
        Some(2) => "evaluating",
        Some(_) => "off",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn defaults_fill_stock_layout() {
        let d = Values::default().defaults();
        assert_eq!(d.system_root, r"C:\Windows");
        assert_eq!(d.system_drive, "C:");
        assert_eq!(d.program_data, r"C:\ProgramData");
        assert_eq!(d.public, r"C:\Users\Public");
        assert_eq!(d.common_files_x86, r"C:\Program Files (x86)\Common Files");
        assert_eq!(
            d.path,
            r"C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\"
        );
        assert_eq!(d.path_ext, DEFAULT_PATHEXT);
        assert_eq!(
            d.ps_module_path,
            r"C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules"
        );
        let d = Values {
            system_root: r"D:\Win".into(),
            ..Default::default()
        }
        .defaults();
        assert_eq!(d.system_drive, "D:");
        assert_eq!(d.program_files, r"D:\Program Files");
        let d = Values {
            system_root: r"\\?\X".into(),
            ..Default::default()
        }
        .defaults();
        assert_eq!(d.system_drive, "C:");
    }

    #[test]
    fn vars_names() {
        let v = Values::default().defaults().vars();
        assert_eq!(v.len(), 12);
        assert_eq!(v["windir"], r"C:\Windows");
        assert_eq!(v["ALLUSERSPROFILE"], r"C:\ProgramData");
        assert_eq!(v["CommonProgramW6432"], r"C:\Program Files\Common Files");
    }

    #[test]
    fn expand_rules() {
        let v = m(&[("SystemRoot", r"C:\Windows"), ("Empty", "")]);
        assert_eq!(
            expand(r"%SystemRoot%\x", &v).as_deref(),
            Some(r"C:\Windows\x")
        );
        assert_eq!(expand(r"%SYSTEMROOT%", &v).as_deref(), Some(r"C:\Windows"));
        assert_eq!(expand("a%Empty%b", &v).as_deref(), Some("ab"));
        assert_eq!(expand("100% sure", &v).as_deref(), Some("100% sure"));
        assert_eq!(expand("%Nope%", &v), None);
        assert_eq!(expand("a%%b", &v), None);
        assert_eq!(expand("", &v).as_deref(), Some(""));
    }

    #[test]
    fn expand_list_drops_bad_and_empty() {
        let v = m(&[("A", r"C:\a"), ("E", "")]);
        assert_eq!(expand_list(r";%A%\bin;;%B%;%E%;x;", &v), r"C:\a\bin;x");
    }

    #[test]
    fn dropped_names() {
        assert!(dropped("cor_enable_profiling"));
        assert!(dropped("DOTNET_STARTUP_HOOKS"));
        assert!(dropped("__compat_layer"));
        assert!(dropped("aba_user"));
        assert!(!dropped("PATH"));
        assert!(!dropped("CORE"));
    }

    #[test]
    fn clean_replaces_and_drops() {
        let env: Vec<String> = [
            "=C:=C:\\x",
            "noequals",
            "path=C:\\evil",
            "COR_PROFILER={x}",
            "Foo=bar",
            "windir=Z:\\",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let out = clean(&env, &Values::default(), r"C:\Users\u");
        assert_eq!(&out[..3], ["=C:=C:\\x", "noequals", "Foo=bar"]);
        assert!(
            !out.iter()
                .any(|s| s.contains("evil") || s.starts_with("COR_"))
        );
        assert!(out.contains(&r"windir=C:\Windows".to_string()));
        assert!(out.contains(&r"TMP=C:\Users\u\AppData\Local\Temp".to_string()));
        assert!(out.contains(&r"ComSpec=C:\Windows\system32\cmd.exe".to_string()));
        let keys: Vec<String> = out[3..]
            .iter()
            .map(|s| s.split_once('=').unwrap().0.to_lowercase())
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        // No profile: no profile variables.
        let out = clean(&[], &Values::default(), "");
        assert!(!out.iter().any(|s| s.starts_with("USERPROFILE=")));
    }

    #[test]
    fn is_abs_like_go() {
        assert!(is_abs(r"C:\x"));
        assert!(is_abs(r"\\server\share"));
        assert!(!is_abs(r"C:x"));
        assert!(!is_abs(r"\x"));
        assert!(!is_abs("x"));
    }

    // Reads HKLM only (no writes).
    #[test]
    fn machine_reads_registry() {
        let v = machine();
        assert!(is_abs(&v.system_root), "{v:?}");
        assert!(!v.path.is_empty());
        assert!(!v.path.contains('%'), "{}", v.path);
        assert!(["on", "off", "evaluating", ""].contains(&smart_app_control().as_str()));
    }
}
