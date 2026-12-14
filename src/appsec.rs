//! Go: closed package `internal/appsec` (re-implemented from ABA 0.12.3's
//! aba-app.exe): the desktop app's own hardening. One app per session (a
//! mutex in a private namespace only admins can create), a WebView2 runtime
//! that only admins can change, no WEBVIEW2_* variables steering it, and an
//! app folder only SYSTEM and Administrators may write.

use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, anyhow, bail};
use regex::Regex;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError, HANDLE, HLOCAL, HWND,
    LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAce,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, WinBuiltinAdministratorsSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    AddSIDToBoundaryDescriptor, ClosePrivateNamespace, CreateBoundaryDescriptorW, CreateMutexW,
    CreatePrivateNamespaceW, DeleteBoundaryDescriptor, GetCurrentProcessId, OpenPrivateNamespaceW,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::HSTRING;

use crate::config::UserInfo;
use crate::regkey::Key;
use crate::sysenv;

static RX_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,5}(\.[0-9]{1,5}){3}$").unwrap());
static RX_DRIVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z]:\\").unwrap());
static RX_ALERT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").unwrap());

/// The WEBVIEW2_* variables the app sets, and to what; every other
/// WEBVIEW2_* variable is removed.
const FORCED: [(&str, &str); 5] = [
    ("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", ""),
    ("WEBVIEW2_USER_DATA_FOLDER", ""),
    ("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", ""),
    ("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "0"),
    ("WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER", ""),
];

/// Go: the boundary, namespace and mutex names of [`single_instance`].
const BOUNDARY: &str = "ABA-app-boundary";
const NAMESPACE: &str = "ABAApp";
const NAMESPACE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const WEBVIEW2_CLIENT: &str =
    r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const RUNTIME_SUBDIR: &str = r"Microsoft\EdgeWebView\Application";

const SID_SYSTEM: &str = "S-1-5-18";
const SID_ADMINS: &str = "S-1-5-32-544";
const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// GENERIC_WRITE | GENERIC_ALL | WRITE_OWNER | WRITE_DAC | DELETE |
/// FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD.
const WRITE_RIGHTS: u32 = 0x500d_0046;

/// Go: the sentinel "ABA is already open" ([`single_instance`]).
// guess: Go name ErrAlreadyRunning (only the message is in the binary).
#[derive(Debug)]
pub struct ErrAlreadyRunning;

impl std::fmt::Display for ErrAlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ABA is already open")
    }
}

impl std::error::Error for ErrAlreadyRunning {}

/// Go: `fmt.Errorf("%w: ...", ErrUntrusted...)`, the sentinel "WebView2
/// runtime is not in a trusted place" with its detail; `errors.Is` is
/// `downcast_ref::<UntrustedRuntime>()`.
// guess: Go name ErrUntrustedRuntime (only the message is in the binary).
#[derive(Debug)]
pub struct UntrustedRuntime(pub String);

impl std::fmt::Display for UntrustedRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebView2 runtime is not in a trusted place: {}", self.0)
    }
}

impl std::error::Error for UntrustedRuntime {}

fn untrusted(dir: &str, why: &str) -> anyhow::Error {
    UntrustedRuntime(format!("{dir} ({why})")).into()
}

// ---- single instance ----

/// The running app's claim: a per-session mutex in the "ABAApp" private
/// namespace, whose boundary holds the Administrators SID so a standard
/// process can't create the namespace first and squat on the name.
#[derive(Debug)]
pub struct Instance {
    ns: HANDLE,
    mutex: HANDLE,
}

// SAFETY: the two handles are kernel handles, usable from any thread.
unsafe impl Send for Instance {}

/// Claims this session's app instance; `ErrAlreadyRunning` if another app
/// in the session holds it.
pub fn single_instance() -> anyhow::Result<Instance> {
    single_instance_named(BOUNDARY, NAMESPACE)
}

fn single_instance_named(boundary: &str, namespace: &str) -> anyhow::Result<Instance> {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut n = sid.len() as u32;
    let psid = PSID(sid.as_mut_ptr().cast());
    // SAFETY: sid is SECURITY_MAX_SID_SIZE bytes, n says so.
    unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(psid), &mut n)? };

    // SAFETY: plain Win32 calls; bd is deleted on every path below.
    unsafe {
        let mut bd = CreateBoundaryDescriptorW(&HSTRING::from(boundary), 0);
        if bd.is_invalid() {
            return Err(anyhow!(
                "CreateBoundaryDescriptor: {}",
                windows::core::Error::from_thread()
            ));
        }
        let r = with_boundary(&mut bd, psid, namespace);
        DeleteBoundaryDescriptor(bd);
        r
    }
}

/// SAFETY: bd is a live boundary descriptor, psid a valid SID.
unsafe fn with_boundary(bd: &mut HANDLE, psid: PSID, namespace: &str) -> anyhow::Result<Instance> {
    unsafe {
        AddSIDToBoundaryDescriptor(bd, psid).context("AddSIDToBoundaryDescriptor")?;
        let sd = Sddl::new(NAMESPACE_SDDL)?;
        let sa = sd.attributes();
        let alias = HSTRING::from(namespace);
        let mut ns = CreatePrivateNamespaceW(Some(&sa), bd.0, &alias);
        if ns.is_invalid() {
            let e = windows::core::Error::from_thread();
            if e.code() != ERROR_ALREADY_EXISTS.to_hresult() {
                bail!("CreatePrivateNamespace: {e}");
            }
            ns = OpenPrivateNamespaceW(bd.0, &alias);
            if ns.is_invalid() {
                bail!(
                    "OpenPrivateNamespace: {}",
                    windows::core::Error::from_thread()
                );
            }
        }
        let mut session = 0u32;
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session);
        let name = HSTRING::from(format!(r"{namespace}\app-session-{session}"));
        let mutex = match CreateMutexW(Some(&sa), false, &name) {
            Ok(m) => m,
            Err(e) => {
                ClosePrivateNamespace(ns, 0);
                bail!("CreateMutex: {e}");
            }
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(mutex);
            ClosePrivateNamespace(ns, 0);
            return Err(ErrAlreadyRunning.into());
        }
        Ok(Instance { ns, mutex })
    }
}

impl Instance {
    /// Gives the claim up.
    pub fn release(self) {
        // SAFETY: both handles are ours and closed once (self is consumed).
        unsafe {
            let _ = CloseHandle(self.mutex);
            ClosePrivateNamespace(self.ns, 0);
        }
    }
}

/// A security descriptor from SDDL, freed on drop.
struct Sddl(PSECURITY_DESCRIPTOR);

impl Sddl {
    fn new(sddl: &str) -> anyhow::Result<Sddl> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: sd receives a LocalAlloc'd descriptor, freed in drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?
        };
        Ok(Sddl(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for Sddl {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptor... with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

// ---- environment ----

/// Splits `K=V` strings into the ones kept and the names of the WEBVIEW2_*
/// ones (any case), which are dropped.
pub fn scrub_webview2_env(env: &[String]) -> (Vec<String>, Vec<String>) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for kv in env {
        let k = kv.split_once('=').map_or(kv.as_str(), |(k, _)| k);
        if k.len() >= 9 && k.as_bytes()[..9].eq_ignore_ascii_case(b"WEBVIEW2_") {
            removed.push(k.to_string());
        } else {
            kept.push(kv.clone());
        }
    }
    (kept, removed)
}

fn forced(k: &str) -> &'static str {
    let k = k.to_uppercase();
    FORCED.iter().find(|(n, _)| *n == k).map_or("", |(_, v)| v)
}

/// The removed names whose current value isn't the one [`scrub_process_env`]
/// leaves them at.
fn changed_keys(removed: &[String], getenv: impl Fn(&str) -> String) -> Vec<String> {
    removed
        .iter()
        .filter(|k| forced(k) != getenv(k))
        .cloned()
        .collect()
}

fn getenv(k: &str) -> String {
    std::env::var_os(k)
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Removes every WEBVIEW2_* variable from this process and sets the forced
/// ones; returns the names that had another value (worth logging).
pub fn scrub_process_env() -> Vec<String> {
    let (_, removed) = scrub_webview2_env(&sysenv::process_env());
    let changed = changed_keys(&removed, getenv);
    for k in &removed {
        // SAFETY: called at startup, before the app starts other threads.
        unsafe { std::env::remove_var(k) };
    }
    for (k, v) in FORCED {
        // SAFETY: as above.
        unsafe { std::env::set_var(k, v) };
    }
    changed
}

/// An alert ID safe to use in a file name and a URL.
pub fn valid_alert_id(id: &str) -> bool {
    RX_ALERT_ID.is_match(id) && !id.contains("..")
}

// ---- WebView2 runtime ----

/// Accepts only plain `X:\a\b` paths: no relative, empty, 8.3, stream or
/// trailing-dot parts that Windows would read differently.
fn clean_win_path(p: &str) -> Result<(), &'static str> {
    if !RX_DRIVE.is_match(p) {
        return Err("not an absolute path on a drive");
    }
    for part in p[3..].split('\\') {
        if part.is_empty() || part == "." || part == ".." {
            return Err("empty or relative part");
        }
        if part.contains(['~', ':', '/', '*', '?', '"', '<', '>', '|']) {
            return Err("short name or odd character");
        }
        if part.ends_with(['.', ' ']) {
            return Err("part ending in a dot or space");
        }
    }
    Ok(())
}

/// Checks that dir is `<root>\Microsoft\EdgeWebView\Application\<version>`
/// under one of roots (the Program Files folders).
pub fn validate_runtime_dir(dir: &str, roots: &[String]) -> anyhow::Result<()> {
    if let Err(why) = clean_win_path(dir) {
        return Err(untrusted(dir, why));
    }
    for root in roots {
        let r = root.trim_end_matches('\\');
        if r.is_empty() || clean_win_path(r).is_err() {
            continue;
        }
        let prefix = format!(r"{r}\{RUNTIME_SUBDIR}\");
        if let Some(head) = dir.get(..prefix.len())
            && sysenv::equal_fold(head, &prefix)
        {
            if RX_VERSION.is_match(&dir[prefix.len()..]) {
                return Ok(());
            }
            return Err(untrusted(dir, "not a version folder"));
        }
    }
    Err(untrusted(dir, "not under Program Files"))
}

/// The machine's Program Files folders (64-bit and x86), from the registry.
fn program_files_roots() -> Vec<String> {
    let Ok(k) = Key::open(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion",
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    ) else {
        return Vec::new();
    };
    ["ProgramFilesDir", "ProgramFilesDir (x86)"]
        .into_iter()
        .filter_map(|n| k.get_string_value(n).ok())
        .map(|(v, _)| v)
        .filter(|v| !v.is_empty())
        .collect()
}

/// The machine-wide (Evergreen) WebView2 runtime folder, checked to be a
/// version folder under Program Files that only admins can change.
pub fn resolve_runtime() -> anyhow::Result<String> {
    let k = Key::open(
        HKEY_LOCAL_MACHINE,
        WEBVIEW2_CLIENT,
        KEY_QUERY_VALUE | KEY_WOW64_32KEY,
    )
    .map_err(|e| anyhow!("machine-wide WebView2 runtime not installed: {e}"))?;
    let (location, _) = k
        .get_string_value("location")
        .map_err(|e| anyhow!("WebView2 runtime: no location: {e}"))?;
    let pv = k.get_string_value("pv");
    let pv = match pv {
        Ok((v, _)) if !v.is_empty() && v != "0.0.0.0" => v,
        Ok(_) => bail!("WebView2 runtime: no version (<nil>)"),
        Err(e) => bail!("WebView2 runtime: no version ({e})"),
    };
    let dir = format!(r"{}\{pv}", location.trim_end_matches('\\'));
    let roots = program_files_roots();
    validate_runtime_dir(&dir, &roots)?;

    // Every folder from the root down to dir, then the two files loaded.
    let mut checks = Vec::new();
    for root in &roots {
        let r = format!(r"{}\", root.trim_end_matches('\\'));
        if let Some(head) = dir.get(..r.len())
            && sysenv::equal_fold(head, &r)
        {
            let mut cur = dir[..r.len() - 1].to_string();
            for part in dir[r.len()..].split('\\') {
                cur = format!(r"{cur}\{part}");
                checks.push(cur.clone());
            }
            break;
        }
    }
    // guess: Go may check the two files before the folders; only the first
    // failure's text depends on it.
    checks.push(format!(r"{dir}\msedgewebview2.exe"));
    checks.push(format!(r"{dir}\EBWebView\x64\EmbeddedBrowserWebView.dll"));
    for p in &checks {
        if let Err(e) = check_admin_only(p) {
            return Err(UntrustedRuntime(e.to_string()).into());
        }
    }
    Ok(dir)
}

// ---- access checks ----

/// One entry of an access list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ace {
    pub allow: bool,
    pub inherit_only: bool,
    pub mask: u32,
    pub sid: String,
}

fn trusted(sid: &str) -> bool {
    matches!(sid, SID_SYSTEM | SID_ADMINS | SID_TRUSTED_INSTALLER)
}

/// Who besides SYSTEM, Administrators and TrustedInstaller may change an
/// object with this owner and access list: `"<sid> (owner)"` and
/// `"<sid> (0x<mask>)"`.
pub fn untrusted_writers(owner: &str, aces: &[Ace]) -> Vec<String> {
    let mut out = Vec::new();
    if !trusted(owner) {
        out.push(format!("{owner} (owner)"));
    }
    for a in aces {
        if !a.allow || a.inherit_only || a.mask & WRITE_RIGHTS == 0 || trusted(&a.sid) {
            continue;
        }
        out.push(format!("{} (0x{:x})", a.sid, a.mask));
    }
    out
}

/// SAFETY: acl points to a valid ACL.
unsafe fn read_aces(acl: *const ACL) -> anyhow::Result<Vec<Ace>> {
    let mut out = Vec::new();
    // SAFETY: per the caller; GetAce bounds-checks the index.
    unsafe {
        for i in 0..u32::from((*acl).AceCount) {
            let mut p = std::ptr::null_mut();
            GetAce(acl, i, &mut p)?;
            let h = &*(p as *const ACE_HEADER);
            // ACCESS_ALLOWED(_CALLBACK) and ACCESS_DENIED(_CALLBACK) share a
            // layout: header, mask, SID.
            let allow = match h.AceType {
                0 | 9 => true,
                1 | 10 => false,
                t => bail!("unexpected access entry type {t}"),
            };
            let mask = *(p as *const u8).add(4).cast::<u32>();
            let sid = crate::winsec::sid_string(PSID((p as *mut u8).add(8).cast()))?;
            out.push(Ace {
                allow,
                inherit_only: h.AceFlags & 0x8 != 0,
                mask,
                sid,
            });
        }
    }
    Ok(out)
}

/// Checks that path is no link or junction and that only SYSTEM,
/// Administrators or TrustedInstaller own it or may change it.
pub fn check_admin_only(path: &str) -> anyhow::Result<()> {
    let wpath = HSTRING::from(path);
    // SAFETY: wpath is NUL-terminated.
    let attr = unsafe { GetFileAttributesW(&wpath) };
    if attr == INVALID_FILE_ATTRIBUTES {
        bail!("{path}: {}", windows::core::Error::from_thread());
    }
    if attr & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        bail!("{path}: is a link or junction");
    }
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: out pointers are valid; sd is LocalFree'd by the guard.
    let r = unsafe {
        GetNamedSecurityInfoW(
            &wpath,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
    };
    if r.is_err() {
        bail!("{path}: {}", windows::core::Error::from(r.to_hresult()));
    }
    let _sd = Sddl(sd);
    if owner.is_invalid() {
        bail!("{path}: no owner");
    }
    if dacl.is_null() {
        bail!("{path}: no access list (open to everyone)");
    }
    // SAFETY: dacl points into sd, alive until _sd drops.
    let aces = unsafe { read_aces(dacl) }.map_err(|e| anyhow!("{path}: {e}"))?;
    let owner = crate::winsec::sid_string(owner).map_err(|e| anyhow!("{path}: {e}"))?;
    let bad = untrusted_writers(&owner, &aces);
    if !bad.is_empty() {
        bail!("{path}: may be changed by {}", bad.join(", "));
    }
    Ok(())
}

// ---- app folders ----

/// Creates the data folder and its `app` subfolder admin-only (if missing)
/// and checks both; returns the app folder.
pub fn prepare_app_dir() -> anyhow::Result<String> {
    let data = crate::paths::data_dir();
    let app = crate::paths::join(&[&data, "app"]);
    for d in [&data, &app] {
        mkdir_admin_only(d)?;
        check_admin_only(d)?;
    }
    Ok(app)
}

/// Creates path with an access list of SYSTEM and Administrators only; an
/// existing folder is left as is.
fn mkdir_admin_only(path: &str) -> anyhow::Result<()> {
    let sd = Sddl::new(DIR_SDDL)?;
    let sa = sd.attributes();
    // SAFETY: sa and its descriptor outlive the call.
    match unsafe { CreateDirectoryW(&HSTRING::from(path), Some(&sa)) } {
        Ok(()) => Ok(()),
        Err(e)
            if e.code() == ERROR_ALREADY_EXISTS.to_hresult()
                || e.code() == ERROR_FILE_EXISTS.to_hresult() =>
        {
            Ok(())
        }
        Err(e) => bail!("{path}: {e}"),
    }
}

/// The process user: SID, profile and LocalAppData, from the token.
fn current_user() -> anyhow::Result<UserInfo> {
    let local_app_data = sysenv::local_app_data();
    if local_app_data.is_empty() {
        bail!("this account's profile folder isn't in Windows' list of profiles");
    }
    // guess: Go returns the GetTokenInformation error itself.
    let sid = sysenv::token_user_sid(sysenv::CURRENT_PROCESS_TOKEN)
        .ok_or_else(|| anyhow!("{}", windows::core::Error::from_thread()))?;
    Ok(UserInfo {
        sid,
        profile: sysenv::token_profile(sysenv::CURRENT_PROCESS_TOKEN),
        local_app_data,
        ..Default::default()
    })
}

/// The WebView2 user-data folder, `%LOCALAPPDATA%\ABA\web`, created.
pub fn web_view_dir() -> anyhow::Result<String> {
    let u = current_user()?;
    let dir = crate::paths::join(&[&u.local_app_data, "ABA", "web"]);
    // guess: Go uses baits.MakeDirFor(u, dir) (creates it as the user from
    // the service); the lib has no port of it, and the app runs as the user.
    std::fs::create_dir_all(&dir).map_err(|e| anyhow!("{dir}: {e}"))?;
    Ok(dir)
}

/// Removes `%LOCALAPPDATA%\ABA\web` (retrying for 10 s while WebView2 still
/// holds files) and then `%LOCALAPPDATA%\ABA` if empty.
pub fn remove_web_view_dir() -> anyhow::Result<()> {
    let u = current_user()?;
    let base = crate::paths::join(&[&u.local_app_data, "ABA"]);
    let web = crate::paths::join(&[&base, "web"]);
    // guess: baits.RemoveTreeFor / RemoveDirFor are not in the lib; these
    // are the plain-user equivalents. The result is the tree removal's.
    let mut r = Ok(());
    for _ in 0..20 {
        r = match std::fs::remove_dir_all(&web) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(anyhow!("{web}: {e}")),
            _ => Ok(()),
        };
        if r.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let _ = std::fs::remove_dir(&base);
    r
}

/// Starts this executable again elevated ("runas") with args.
pub fn relaunch_elevated(args: &[String]) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let params = args
        .iter()
        .map(|a| crate::session::escape_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let dir = exe.parent().unwrap_or(Path::new(""));
    // SAFETY: all strings are NUL-terminated HSTRINGs alive for the call.
    let h = unsafe {
        ShellExecuteW(
            Some(HWND::default()),
            &HSTRING::from("runas"),
            &HSTRING::from(exe.as_os_str()),
            &HSTRING::from(params),
            &HSTRING::from(dir.as_os_str()),
            SW_SHOWNORMAL,
        )
    };
    if h.0 as usize <= 32 {
        bail!("{}", windows::core::Error::from_thread());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_splits_webview2() {
        let env: Vec<String> = [
            "PATH=x",
            "webview2_user_data_folder=C:\\evil",
            "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE=1",
            "WEBVIEW2",
            "=C:=C:\\",
        ]
        .map(String::from)
        .to_vec();
        let (kept, removed) = scrub_webview2_env(&env);
        assert_eq!(kept, ["PATH=x", "WEBVIEW2", "=C:=C:\\"]);
        assert_eq!(
            removed,
            [
                "webview2_user_data_folder",
                "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE"
            ]
        );
    }

    #[test]
    fn changed_keys_compares_with_forced() {
        let removed = [
            "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
            "WEBVIEW2_USER_DATA_FOLDER",
            "webview2_additional_browser_arguments",
            "WEBVIEW2_OTHER",
        ]
        .map(String::from);
        let env = |k: &str| match k {
            "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE" => "0".into(),
            "WEBVIEW2_USER_DATA_FOLDER" => "C:\\x".into(),
            "webview2_additional_browser_arguments" => String::new(),
            _ => "y".into(),
        };
        assert_eq!(
            changed_keys(&removed, env),
            ["WEBVIEW2_USER_DATA_FOLDER", "WEBVIEW2_OTHER"]
        );
    }

    #[test]
    fn alert_ids() {
        for ok in ["a", "A1.b_c-d", &"x".repeat(64)] {
            assert!(valid_alert_id(ok), "{ok}");
        }
        for bad in ["", ".a", "-a", "a..b", "a/b", "a b", &"x".repeat(65)] {
            assert!(!valid_alert_id(bad), "{bad}");
        }
    }

    #[test]
    fn win_paths() {
        assert_eq!(clean_win_path(r"C:\Program Files\x"), Ok(()));
        assert_eq!(clean_win_path(r"C:\"), Err("empty or relative part"));
        assert_eq!(
            clean_win_path(r"\\srv\x"),
            Err("not an absolute path on a drive")
        );
        assert_eq!(
            clean_win_path("C:/x"),
            Err("not an absolute path on a drive")
        );
        assert_eq!(clean_win_path(r"C:\a\\b"), Err("empty or relative part"));
        assert_eq!(clean_win_path(r"C:\a\..\b"), Err("empty or relative part"));
        assert_eq!(
            clean_win_path(r"C:\PROGRA~1"),
            Err("short name or odd character")
        );
        assert_eq!(
            clean_win_path(r"C:\a:b"),
            Err("short name or odd character")
        );
        assert_eq!(
            clean_win_path(r"C:\a."),
            Err("part ending in a dot or space")
        );
        assert_eq!(
            clean_win_path(r"C:\a "),
            Err("part ending in a dot or space")
        );
    }

    #[test]
    fn runtime_dirs() {
        let roots = [r"C:\Program Files (x86)\".to_string(), String::new()];
        let ok = r"c:\program files (x86)\Microsoft\EdgeWebView\Application\131.0.2903.112";
        assert!(validate_runtime_dir(ok, &roots).is_ok());
        let e = validate_runtime_dir(
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0",
            &roots,
        )
        .unwrap_err();
        assert!(e.downcast_ref::<UntrustedRuntime>().is_some());
        assert!(e.to_string().ends_with("(not a version folder)"), "{e}");
        let e = validate_runtime_dir(r"D:\Microsoft\EdgeWebView\Application\1.2.3.4", &roots)
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            r"WebView2 runtime is not in a trusted place: D:\Microsoft\EdgeWebView\Application\1.2.3.4 (not under Program Files)"
        );
        let e = validate_runtime_dir("rel", &roots).unwrap_err();
        assert!(e.to_string().ends_with("(not an absolute path on a drive)"));
    }

    #[test]
    fn writers() {
        let ace = |allow, inherit_only, mask, sid: &str| Ace {
            allow,
            inherit_only,
            mask,
            sid: sid.into(),
        };
        let aces = [
            ace(true, false, 0x1f01ff, SID_ADMINS),
            ace(true, false, 0x1200a9, "S-1-5-32-545"),
            ace(true, false, 0x2, "S-1-5-11"),
            ace(false, false, 0x1f01ff, "S-1-1-0"),
            ace(true, true, 0x1f01ff, "S-1-3-0"),
            ace(true, false, 0x10000000, SID_TRUSTED_INSTALLER),
        ];
        assert_eq!(
            untrusted_writers("S-1-5-21-1-2-3-1001", &aces),
            ["S-1-5-21-1-2-3-1001 (owner)", "S-1-5-11 (0x2)"]
        );
        assert!(untrusted_writers(SID_SYSTEM, &aces[..2]).is_empty());
    }

    #[test]
    #[ignore = "VM only"]
    fn system32_is_admin_only() {
        let sr = sysenv::machine().system_root;
        check_admin_only(&format!(r"{sr}\System32\kernel32.dll")).unwrap();
        assert!(check_admin_only(&std::env::temp_dir().to_string_lossy()).is_err());
    }

    #[test]
    #[ignore = "VM only"]
    fn runtime_resolves() {
        println!("{}", resolve_runtime().unwrap());
    }

    #[test]
    #[ignore = "admin"]
    fn one_instance_per_session() {
        let n = format!("ABA-test-{}", std::process::id());
        let a = single_instance_named(&format!("{n}-boundary"), &n).unwrap();
        let e = single_instance_named(&format!("{n}-boundary"), &n).unwrap_err();
        assert!(e.downcast_ref::<ErrAlreadyRunning>().is_some());
        a.release();
        single_instance_named(&format!("{n}-boundary"), &n)
            .unwrap()
            .release();
    }
}
