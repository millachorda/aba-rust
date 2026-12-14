//! Go: closed package `internal/elevtrap` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! The UAC-bypass trap: the per-user registry keys that auto-elevating Windows
//! programs read (`ms-settings\Shell\Open\command`, `%windir%` in
//! `Environment`...), the scheduled tasks born while ABA watches, and a
//! "mock trusted folder" (`C:\Windows \System32`, trailing space) owned by
//! SYSTEM so nobody else can make it.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use anyhow::{Context, anyhow};
use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_OPEN_IF, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile, RtlNtStatusToDosErrorNoTeb,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_NO_MORE_ITEMS,
    ERROR_OBJECT_NOT_FOUND, ERROR_SUCCESS, FILETIME, HANDLE, HLOCAL, LocalFree,
    OBJ_CASE_INSENSITIVE, UNICODE_STRING, WIN32_ERROR,
};
use windows::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, EXPLICIT_ACCESS_W, GetNamedSecurityInfoW,
    GetSecurityInfo, SE_FILE_OBJECT, SE_REGISTRY_KEY, SET_AUDIT_SUCCESS, SetEntriesInAclW,
    SetNamedSecurityInfoW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, DeleteAce,
    GROUP_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, GetSecurityDescriptorSacl,
    InitializeSecurityDescriptor, IsWellKnownSid, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PROTECTED_SACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SACL_SECURITY_INFORMATION,
    SE_SACL_PROTECTED, SECURITY_DESCRIPTOR, SYSTEM_AUDIT_ACE, SetSecurityDescriptorSacl,
    UNPROTECTED_SACL_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    WinWorldSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileAttributeTagInfo, FileBasicInfo,
    GetFileInformationByHandleEx, READ_CONTROL, SetFileInformationByHandle, WRITE_DAC,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::System::Registry::{
    HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SAM_FLAGS,
    RegDeleteValueW, RegEnumKeyExW, RegQueryInfoKeyW, RegSetKeySecurity,
};
use windows::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows::core::{BOOL, GUID, HSTRING, PWSTR};

use crate::regkey::{Key, delete_key};
use crate::winsec::{
    AUDIT_FAILURE, AUDIT_SUCCESS, Acl, FILE_SYSTEM_AUDIT_GUID, SE_SECURITY_PRIVILEGE, empty_acl,
    enable_privilege,
};

// ---- Hijack points (Go: classify.HijackPoint / classify's table) ----
//
// guess: these live in the closed `classify` package of the shipped binary
// (`classify.HijackPoint`, a static slice read by `classify.hijackedBy` and
// here); src/classify.rs is the public version without them, so they are
// defined here until classify is extended.

/// A registry value an auto-elevating program reads (Go: `classify.HijackPoint`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HijackPoint {
    pub id: &'static str,
    /// Under `HKCU\Software\Classes` when `classes`, else under `HKCU`.
    pub key: &'static str,
    pub classes: bool,
    /// The value name; "" is the default value.
    pub value: &'static str,
    /// Who reads it.
    pub hosts: &'static [&'static str],
    /// `Folder\shell\open\command`: Windows itself writes a DelegateExecute there.
    pub folder: bool,
}

const fn point(
    id: &'static str,
    key: &'static str,
    classes: bool,
    value: &'static str,
    hosts: &'static [&'static str],
    folder: bool,
) -> HijackPoint {
    HijackPoint {
        id,
        key,
        classes,
        value,
        hosts,
        folder,
    }
}

/// guess: Go name `classify.HijackPoints` (a static slice; data symbols have no names).
pub static HIJACK_POINTS: [HijackPoint; 9] = [
    point(
        "ms-settings",
        r"ms-settings\Shell\Open\command",
        true,
        "",
        &["fodhelper.exe", "ComputerDefaults.exe"],
        false,
    ),
    point(
        "launcher.systemsettings",
        r"Launcher.SystemSettings\Shell\Open\command",
        true,
        "",
        &["slui.exe", "changepk.exe"],
        false,
    ),
    point(
        "exefile",
        r"exefile\shell\open\command",
        true,
        "",
        &["sdclt.exe", "slui.exe"],
        false,
    ),
    point(
        "exefile-runas",
        r"exefile\shell\runas\command",
        true,
        "",
        &["sdclt.exe"],
        false,
    ),
    point(
        "mscfile",
        r"mscfile\shell\open\command",
        true,
        "",
        &["eventvwr.exe", "CompMgmtLauncher.exe"],
        false,
    ),
    point(
        "folder",
        r"Folder\shell\open\command",
        true,
        "",
        &["sdclt.exe"],
        true,
    ),
    point(
        "wsreset",
        r"AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command",
        true,
        "",
        &["WSReset.exe"],
        false,
    ),
    point(
        "windir",
        "Environment",
        false,
        "windir",
        &["the SilentCleanup task"],
        false,
    ),
    point(
        "systemroot",
        "Environment",
        false,
        "systemroot",
        &["Windows' scheduled tasks"],
        false,
    ),
];

// ---- Registry hits ----

/// A write to a hijack point, from a registry audit event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    pub sid: String,
    pub point: HijackPoint,
    /// The key under the user's hive (`S-1-5-21-...\` stripped).
    pub key: String,
    pub value: String,
    pub data: String,
    pub deleted: bool,
}

/// The hijack point a registry write (`\REGISTRY\USER\<sid>[_Classes]\...`)
/// lands on, if any. Only real users' hives count.
pub fn from_registry(key: &str, value: &str, data: &str) -> Option<Hit> {
    const USER: &str = r"\registry\user\";
    let k = key.trim_end_matches('\\');
    if !k.to_lowercase().starts_with(USER) {
        return None;
    }
    let rest = &k[USER.len()..];
    let (sid, sub) = rest.split_once('\\').unwrap_or((rest, ""));
    let lsid = sid.to_lowercase();
    let lsub = sub.to_lowercase();
    // The path under the user's Classes root, or "" when it isn't under it.
    let (sid, csub) = if lsid.ends_with("_classes") {
        (&sid[..sid.len() - 8], lsub.as_str())
    } else if let Some(c) = lsub.strip_prefix(r"software\classes\") {
        (sid, c)
    } else {
        (sid, "")
    };
    if !real_user(sid) {
        return None;
    }
    let p = HIJACK_POINTS.iter().find(|p| {
        if p.classes {
            !csub.is_empty() && p.key.to_lowercase() == csub
        } else {
            csub.is_empty() && p.key.to_lowercase() == lsub && p.value.eq_ignore_ascii_case(value)
        }
    })?;
    Some(Hit {
        sid: sid.to_string(),
        point: *p,
        key: rest.to_string(),
        value: value.to_string(),
        data: data.to_string(),
        deleted: false,
    })
}

/// Whether `key` is the top key (`ms-settings`, `exefile`...) of a Classes hijack point.
pub fn hijack_top(key: &str) -> bool {
    HIJACK_POINTS.iter().any(|p| {
        let top = p.key.split_once('\\').map_or(p.key, |(t, _)| t);
        p.classes && top.eq_ignore_ascii_case(key)
    })
}

/// A local or Entra ID account, not a service or well-known SID.
fn real_user(sid: &str) -> bool {
    let u = sid.to_uppercase();
    u.starts_with("S-1-5-21-") || u.starts_with("S-1-12-1-")
}

/// Splits a hive name under `HKEY_USERS` (`S-1-5-21-..._Classes`): the SID,
/// whether it is the Classes hive, and whether it belongs to a real user.
pub fn user_hive(name: &str) -> (String, bool, bool) {
    let (sid, classes) = if name.to_lowercase().ends_with("_classes") {
        (&name[..name.len() - 8], true)
    } else {
        (name, false)
    };
    (sid.to_string(), classes, real_user(sid))
}

/// The program a command line starts: the quoted part, or up to ".exe ", or
/// up to the first space.
pub fn program(cmd: &str) -> String {
    let s = cmd.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix('"') {
        return rest.split_once('"').map_or(rest, |(p, _)| p).to_string();
    }
    if let Some(i) = s.to_lowercase().find(".exe") {
        let e = i + 4;
        if e == s.len() || s.as_bytes().get(e) == Some(&b' ') {
            return s[..e].to_string();
        }
    }
    s.split_once(' ').map_or(s, |(p, _)| p).to_string()
}

/// The DelegateExecute Windows itself writes under `Folder\shell\open\command`.
const FOLDER_DELEGATE: &str = "{11dbb47c-a525-400b-9e80-a54615a090c0}";

/// Whether a hit is harmless: a deletion, an empty Environment value, or
/// Windows' own Folder DelegateExecute.
pub fn ignored(h: &Hit) -> bool {
    if h.deleted {
        return true;
    }
    let d = h.data.trim();
    if h.point.folder {
        return d.is_empty() || d.eq_ignore_ascii_case(FOLDER_DELEGATE);
    }
    if h.point.classes {
        return false;
    }
    d.is_empty()
}

// ---- Armed: who set a hijack point, for a short while ----

#[derive(Debug, Clone)]
struct ArmedEntry {
    who: String,
    at: DateTime<Local>,
}

/// Remembers who wrote a hijack key, so the elevated launch that follows can
/// be blamed on them (Go: `elevtrap.Armed`).
#[derive(Debug, Default)]
pub struct Armed {
    m: Mutex<HashMap<String, ArmedEntry>>,
}

impl Armed {
    pub fn set(&self, key: &str, who: &str, at: DateTime<Local>) {
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        m.insert(
            key.to_string(),
            ArmedEntry {
                who: who.to_string(),
                at,
            },
        );
    }

    /// Who armed `key`, if that was at most 2 minutes before `now` (or at most
    /// one minute after it, for clock skew between event sources).
    pub fn get(&self, key: &str, now: DateTime<Local>) -> String {
        let m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(key) {
            Some(a)
                if now - a.at <= TimeDelta::minutes(2) && a.at - now <= TimeDelta::minutes(1) =>
            {
                a.who.clone()
            }
            _ => String::new(),
        }
    }
}

/// Whether `path` is the mock `Windows ` folder (trailing space) on `drive`, or under it.
pub fn in_mock(path: &str, drive: &str) -> bool {
    let root = format!(r"{}\Windows ", drive.trim_end_matches('\\')).to_lowercase();
    let p = path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase();
    p == root || p.starts_with(&format!(r"{root}\"))
}

// ---- Scheduled tasks ----

/// One `<Exec>` action of a task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Action {
    pub command: String,
    pub args: String,
}

/// Reads a task's XML (as `schtasks /query /xml` or the 4698 event gives it):
/// its Exec actions, whether it runs at logon, at boot, with highest
/// privileges, and whether it is hidden. Go returns these as
/// `(acts, logon, boot, highest, hidden, err)`.
pub fn parse_task(xml: &str) -> anyhow::Result<(Vec<Action>, bool, bool, bool, bool)> {
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    fn kids<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Vec<roxmltree::Node<'a, 'i>> {
        n.children()
            .filter(|c| c.is_element() && c.tag_name().name() == name)
            .collect()
    }
    // Go's xml: character data directly in the element; a repeated element overwrites.
    let text = |n: roxmltree::Node<'_, '_>| -> String {
        n.children()
            .filter(|c| c.is_text())
            .filter_map(|c| c.text())
            .collect()
    };
    let (mut logon, mut boot, mut highest, mut hidden_s) = (false, false, false, String::new());
    let mut run_levels = Vec::new();
    let mut execs = Vec::new();
    for t in kids(root, "Triggers") {
        logon |= !kids(t, "LogonTrigger").is_empty();
        boot |= !kids(t, "BootTrigger").is_empty();
    }
    for ps in kids(root, "Principals") {
        for p in kids(ps, "Principal") {
            run_levels.push(
                kids(p, "RunLevel")
                    .last()
                    .map(|r| text(*r))
                    .unwrap_or_default(),
            );
        }
    }
    for s in kids(root, "Settings") {
        if let Some(h) = kids(s, "Hidden").last() {
            hidden_s = text(*h);
        }
    }
    for a in kids(root, "Actions") {
        for e in kids(a, "Exec") {
            let c = kids(e, "Command")
                .last()
                .map(|n| text(*n))
                .unwrap_or_default();
            let g = kids(e, "Arguments")
                .last()
                .map(|n| text(*n))
                .unwrap_or_default();
            execs.push((c, g));
        }
    }
    let hidden = hidden_s.trim().eq_ignore_ascii_case("true");
    if run_levels
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case("HighestAvailable"))
    {
        highest = true;
    }
    let acts = execs
        .into_iter()
        .filter_map(|(c, g)| {
            let c = c.trim().trim_matches('"');
            (!c.is_empty()).then(|| Action {
                command: c.to_string(),
                args: g.trim().to_string(),
            })
        })
        .collect();
    Ok((acts, logon, boot, highest, hidden))
}

/// A scheduled task created while ABA watched, and why it was suspicious.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Born {
    #[serde(rename = "task", default)]
    pub task: String,
    #[serde(rename = "command", default)]
    pub command: String,
    #[serde(rename = "args", default, skip_serializing_if = "String::is_empty")]
    pub args: String,
    #[serde(rename = "why", default)]
    pub why: String,
    #[serde(rename = "at", with = "crate::gojson::gotime", default)]
    pub at: Option<DateTime<Local>>,
}

/// What elevtrap keeps on disk.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(
        rename = "tasks",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tasks: Vec<Born>,
    /// The audit policy flags found before ABA changed them, by subcategory GUID.
    #[serde(
        rename = "audit",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub audit: BTreeMap<String, u32>,
    /// The keys ABA put an audit rule on.
    #[serde(
        rename = "keys",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub keys: BTreeMap<String, bool>,
    /// The mock folder ABA made.
    #[serde(rename = "mock", default, skip_serializing_if = "String::is_empty")]
    pub mock: String,
}

/// Most tasks kept: the newest.
const MAX_TASKS: usize = 128;

/// The state file, read once and written on each change (Go: `elevtrap.Store`).
#[derive(Debug)]
pub struct Store {
    path: String,
    st: Mutex<State>,
}

impl Store {
    /// Opens the store at `path`; a missing or broken file is an empty state.
    pub fn open(path: &str) -> Store {
        let st = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Store {
            path: path.to_string(),
            st: Mutex::new(st),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A copy of the state.
    pub fn read(&self) -> State {
        self.lock().clone()
    }

    /// Changes the state with `f` and writes it (atomically, through a .tmp file).
    pub fn update(&self, f: impl FnOnce(&mut State)) -> anyhow::Result<()> {
        let mut st = self.lock();
        f(&mut st);
        if st.tasks.len() > MAX_TASKS {
            st.tasks.sort_by_key(|t| t.at);
            let n = st.tasks.len() - MAX_TASKS;
            st.tasks.drain(..n);
        }
        let data = crate::gojson::marshal_indent(&*st)?;
        let _ = std::fs::create_dir_all(crate::gofs::dir(&self.path));
        let tmp = format!("{}.tmp", self.path);
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(data.as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Records tasks, replacing earlier records of the same task (by the
    /// first one's name).
    pub fn add_task(&self, bs: &[Born]) -> anyhow::Result<()> {
        let Some(first) = bs.first() else {
            return Ok(());
        };
        self.update(|st| {
            st.tasks
                .retain(|t| !t.task.eq_ignore_ascii_case(&first.task));
            st.tasks.extend_from_slice(bs);
        })
    }

    /// Forgets a task; writes only if it was recorded.
    pub fn remove_task(&self, name: &str) -> anyhow::Result<()> {
        let found = self
            .lock()
            .tasks
            .iter()
            .any(|t| t.task.eq_ignore_ascii_case(name));
        if !found {
            return Ok(());
        }
        self.update(|st| st.tasks.retain(|t| !t.task.eq_ignore_ascii_case(name)))
    }

    /// The newest recorded task that starts `image` with `cmdline`.
    pub fn r#match(
        &self,
        image: &str,
        cmdline: &str,
        expand: Option<&dyn Fn(&str) -> String>,
    ) -> Option<Born> {
        let st = self.lock();
        st.tasks
            .iter()
            .rev()
            .find(|t| runs(&t.command, &t.args, image, cmdline, expand))
            .cloned()
    }
}

/// Whether a task action (`command`, `args`) is what started `image` with
/// `cmdline`. `expand` expands environment variables (none when `None`).
pub fn runs(
    command: &str,
    args: &str,
    image: &str,
    cmdline: &str,
    expand: Option<&dyn Fn(&str) -> String>,
) -> bool {
    let id = |s: &str| s.to_string();
    let expand: &dyn Fn(&str) -> String = expand.unwrap_or(&id);
    let c = expand(command).trim().trim_matches('"').to_lowercase();
    let img = image.to_lowercase();
    if c.is_empty() || img.is_empty() {
        return false;
    }
    if let Some(i) = c.rfind('%') {
        // An unexpanded variable: only what follows it can be compared.
        let suf = &c[i + 1..];
        if suf.is_empty() || !img.ends_with(suf) {
            return false;
        }
    } else if !c.contains(['\\', '/']) {
        let c = if c.ends_with(".exe") {
            c.clone()
        } else {
            format!("{c}.exe")
        };
        let base = img
            .rfind(['\\', '/'])
            .map_or(img.as_str(), |j| &img[j + 1..]);
        if !base.eq_ignore_ascii_case(&c) {
            return false;
        }
    } else if !same_path(&c, &img) {
        return false;
    }
    let a = squash(&expand(args).to_lowercase());
    if a.is_empty() {
        return true;
    }
    squash(&cmdline.to_lowercase()).contains(&a)
}

fn same_path(a: &str, b: &str) -> bool {
    let norm = |p: &str| {
        let p = p.replace('/', "\\");
        let mut p = p.strip_prefix(r"\\?\").unwrap_or(&p).to_string();
        while p.contains(r"\\") {
            p = p.replace(r"\\", "\\");
        }
        p
    };
    norm(a).eq_ignore_ascii_case(&norm(b))
}

/// Without quotes, and with runs of spaces made one.
fn squash(s: &str) -> String {
    s.replace('"', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- System side: registry, audit policy, key SACLs, the mock folder ----
//
// Everything below changes or reads machine state (HKEY_USERS, the audit
// policy, SACLs, a folder at the drive root) and needs admin; its tests are
// `#[ignore = "VM only"]`.

/// Go `errors.Join`: nil when empty, else the messages one per line.
fn join_errs(errs: Vec<anyhow::Error>) -> anyhow::Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = errs.iter().map(|e| format!("{e:#}")).collect();
    Err(anyhow!(lines.join("\n")))
}

/// Whether `e` wraps the Win32 error `c` (Go `errors.Is(err, syscall.Errno(c))`).
fn has_code(e: &anyhow::Error, c: WIN32_ERROR) -> bool {
    e.chain().any(|x| {
        x.downcast_ref::<windows::core::Error>()
            .is_some_and(|w| w.code() == c.to_hresult())
    })
}

fn win(r: WIN32_ERROR) -> windows::core::Result<()> {
    if r == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(r.into())
    }
}

fn is_code(e: &windows::core::Error, c: WIN32_ERROR) -> bool {
    e.code() == c.to_hresult()
}

/// A key that is gone (or being deleted) is not an error.
fn ignore_gone(r: windows::core::Result<()>) -> anyhow::Result<()> {
    match r {
        Err(e) if is_code(&e, ERROR_FILE_NOT_FOUND) || is_code(&e, ERROR_KEY_DELETED) => Ok(()),
        r => Ok(r?),
    }
}

fn hku(path: &str, sam: REG_SAM_FLAGS) -> windows::core::Result<Key> {
    Key::open(HKEY_USERS, path, sam)
}

/// The hives under `HKEY_USERS` that belong to real users, Classes hives included.
pub fn hives() -> anyhow::Result<Vec<String>> {
    let k = hku("", KEY_ENUMERATE_SUB_KEYS)?;
    let names = k.sub_key_names()?;
    Ok(names.into_iter().filter(|n| user_hive(n).2).collect())
}

/// `%SystemDrive%` ("C:"), else the Windows folder's drive, else "C:".
pub fn system_drive() -> String {
    if let Ok(d) = std::env::var("SystemDrive")
        && d.len() == 2
        && d.as_bytes()[1] == b':'
    {
        return d;
    }
    let mut buf = [0u16; 260];
    // SAFETY: buf is a valid output buffer.
    let n = unsafe { GetWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return "C:".to_string();
    }
    let w = String::from_utf16_lossy(&buf[..n]);
    match w.get(..2) {
        Some(d) => d.to_string(),
        None => "C:".to_string(),
    }
}

// ---- Taking a hijack out ----

/// Takes a hit out of the registry: the whole command key for a Classes
/// point (then its now-empty parents), only the value for `Folder` (Windows
/// owns that key) and for Environment. Returns whether anything was removed;
/// an error does not undo that (Go returns both).
pub fn remove(h: &Hit) -> (bool, anyhow::Result<()>) {
    let parts = h.point.key.split('\\').count();
    if h.point.classes && h.point.folder {
        let k = match hku(&h.key, KEY_QUERY_VALUE | KEY_SET_VALUE) {
            Ok(k) => k,
            Err(e) => return (false, ignore_gone(Err(e))),
        };
        let (removed, mut res) = delete_value(&k, &h.value);
        if res.is_ok()
            && let Ok((d, _)) = k.get_string_value("DelegateExecute")
            && d.trim().is_empty()
        {
            res = delete_value(&k, "DelegateExecute").1;
        }
        drop(k);
        if res.is_ok() {
            prune_empty(&h.key, parts - 1);
        }
        return (removed, res);
    }
    if h.point.classes {
        let (removed, res) = delete_tree(&h.key);
        if res.is_ok() {
            let parent = h.key.rsplit_once('\\').map_or(h.key.as_str(), |(p, _)| p);
            prune_empty(parent, parts - 1);
        }
        return (removed, res);
    }
    match hku(&h.key, KEY_QUERY_VALUE | KEY_SET_VALUE) {
        Ok(k) => delete_value(&k, &h.value),
        Err(e) => (false, ignore_gone(Err(e))),
    }
}

/// Deletes a string value if it is there.
fn delete_value(k: &Key, name: &str) -> (bool, anyhow::Result<()>) {
    if k.get_string_value(name).is_err() {
        return (false, Ok(()));
    }
    // SAFETY: plain Win32 call on an open key.
    let r = win(unsafe { RegDeleteValueW(k.0, &HSTRING::from(name)) });
    (true, ignore_gone(r))
}

/// Deletes `HKU\path` and everything under it.
fn delete_tree(path: &str) -> (bool, anyhow::Result<()>) {
    let k = match hku(path, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS) {
        Ok(k) => k,
        Err(e) => return (false, ignore_gone(Err(e))),
    };
    let subs = k.sub_key_names().unwrap_or_default();
    drop(k);
    for s in subs {
        let (_, r) = delete_tree(&format!("{path}\\{s}"));
        if r.is_err() {
            return (false, r);
        }
    }
    (true, ignore_gone(delete_key(HKEY_USERS, path)))
}

/// Deletes `path` and then its parents while they are empty, `n` levels in
/// all (at least one, like the Go do-while); never a hive root.
fn prune_empty(path: &str, mut n: usize) {
    let mut path = path.to_string();
    loop {
        let Some((parent, _)) = path.rsplit_once('\\') else {
            return;
        };
        let parent = parent.to_string();
        let Ok(k) = hku(&path, KEY_QUERY_VALUE) else {
            return;
        };
        let (mut subs, mut vals) = (0u32, 0u32);
        // SAFETY: plain Win32 call with valid out pointers.
        let r = unsafe {
            RegQueryInfoKeyW(
                k.0,
                None,
                None,
                None,
                Some(&mut subs),
                None,
                None,
                Some(&mut vals),
                None,
                None,
                None,
                None,
            )
        };
        drop(k);
        if r != ERROR_SUCCESS || subs > 0 || vals > 0 {
            return;
        }
        if delete_key(HKEY_USERS, &path).is_err() {
            return;
        }
        path = parent;
        n = n.saturating_sub(1);
        if n == 0 {
            return;
        }
    }
}

// ---- Audit policy ----

/// An audit policy subcategory the trap needs (Go: an unexported struct slice).
struct AuditSub {
    guid: GUID,
    name: &'static str,
    want: u32,
}

const fn audit_guid(d1: u32) -> GUID {
    GUID::from_values(
        d1,
        0x69ae,
        0x11d9,
        [0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30],
    )
}

static AUDITS: [AuditSub; 3] = [
    AuditSub {
        guid: audit_guid(0x0cce_921e),
        name: "Registry",
        want: AUDIT_SUCCESS,
    },
    AuditSub {
        guid: audit_guid(0x0cce_9227),
        name: "Other Object Access Events",
        want: AUDIT_SUCCESS,
    },
    AuditSub {
        guid: audit_guid(0x0cce_9223),
        name: "Handle Manipulation",
        want: AUDIT_FAILURE,
    },
];

/// x/sys `GUID.String()`: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`, upper case.
fn guid_string(g: &GUID) -> String {
    let d = g.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

// guess: these three are the closed winsec's generic SubcategoryAudit,
// SetSubcategoryAudit and EnsureSubcategoryAudit (src/winsec.rs only has the
// File System ones); kept private here until winsec is extended.

fn subcategory_audit(g: GUID) -> anyhow::Result<u32> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let mut out: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    // SAFETY: out receives one AUDIT_POLICY_INFORMATION, freed with AuditFree.
    unsafe {
        if AuditQuerySystemPolicy(&[g], &mut out) == 0 || out.is_null() {
            return Err(anyhow!(windows::core::Error::from_thread()))
                .context("AuditQuerySystemPolicy");
        }
        let info = (*out).AuditingInformation;
        AuditFree(out as *const _);
        Ok(info & (AUDIT_SUCCESS | AUDIT_FAILURE))
    }
}

fn set_audit_info(g: GUID, info: u32) -> anyhow::Result<()> {
    let p = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: g,
        AuditingInformation: info,
        AuditCategoryGuid: GUID::zeroed(),
    };
    // SAFETY: plain call with a one-element slice.
    if unsafe { AuditSetSystemPolicy(&[p]) } == 0 {
        return Err(anyhow!(windows::core::Error::from_thread())).context("AuditSetSystemPolicy");
    }
    Ok(())
}

/// Sets the subcategory's flags exactly: a bit can only be dropped by
/// clearing first (POLICY_AUDIT_EVENT_NONE).
fn set_subcategory_audit(g: GUID, flags: u32) -> anyhow::Result<()> {
    const NONE: u32 = 4;
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    let cur = subcategory_audit(g);
    let mut f = flags & (AUDIT_SUCCESS | AUDIT_FAILURE);
    if let Ok(cur) = cur
        && f != 0
        && cur & !f != 0
    {
        // guess: the result of this clearing call is not checked.
        let _ = set_audit_info(g, NONE);
    }
    if f == 0 {
        f = NONE;
    }
    set_audit_info(g, f)
}

/// Adds `want` to the subcategory; returns whether it changed anything.
fn ensure_subcategory_audit(g: GUID, want: u32) -> anyhow::Result<bool> {
    let cur = subcategory_audit(g)?;
    if cur & want == want {
        return Ok(false);
    }
    set_subcategory_audit(g, cur | want)?;
    Ok(true)
}

/// Turns on the auditing the traps need (registry writes, scheduled tasks,
/// handle failures, file system failures), remembering in the store what was
/// there before ABA first changed it.
pub fn ensure_audit(s: &Store) -> anyhow::Result<()> {
    let mut errs = Vec::new();
    for a in &AUDITS {
        let cur = match subcategory_audit(a.guid) {
            Ok(c) => c,
            Err(e) => {
                errs.push(e.context(a.name));
                continue;
            }
        };
        if cur & a.want != 0 {
            continue;
        }
        let gs = guid_string(&a.guid);
        if !s.read().audit.contains_key(&gs) {
            let _ = s.update(|st| {
                st.audit.insert(gs, cur);
            });
        }
        if let Err(e) = set_subcategory_audit(a.guid, cur | a.want) {
            errs.push(e.context(a.name));
        }
    }
    if let Err(e) = ensure_subcategory_audit(FILE_SYSTEM_AUDIT_GUID, AUDIT_FAILURE) {
        errs.push(e.context("File System failures"));
    }
    join_errs(errs)
}

/// Puts back the audit settings `ensure_audit` remembered. The store keeps them.
pub fn restore_audit(s: &Store) -> anyhow::Result<()> {
    let st = s.read();
    let mut errs = Vec::new();
    for a in &AUDITS {
        if let Some(&v) = st.audit.get(&guid_string(&a.guid))
            && let Err(e) = set_subcategory_audit(a.guid, v)
        {
            errs.push(e.context(a.name));
        }
    }
    join_errs(errs)
}

// ---- Key audit rules (SACLs under HKEY_USERS) ----

const KEY_AUDIT_MASK: u32 = KEY_SET_VALUE.0;
/// Win32 `ACCESS_SYSTEM_SECURITY` (its windows-rs home, System_SystemServices, is not enabled).
const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SUCCESSFUL_ACCESS_ACE_FLAG: u8 = 0x40;
const INHERITED: u8 = 0x10;
const CONTAINER_INHERIT: u8 = 0x2;

/// A security descriptor Windows allocated, freed with LocalFree.
struct LocalSd(PSECURITY_DESCRIPTOR);

impl Drop for LocalSd {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: allocated by Windows with LocalAlloc.
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

/// Opens `HKU\path` to read its SACL.
fn open_key_security(path: &str) -> anyhow::Result<Key> {
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    Ok(hku(
        path,
        REG_SAM_FLAGS(READ_CONTROL.0 | ACCESS_SYSTEM_SECURITY),
    )?)
}

/// The key's SACL (null when it has none) and the descriptor holding it.
fn key_sacl(k: &Key) -> windows::core::Result<(*mut ACL, LocalSd)> {
    let mut acl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid out pointers; sd is freed by LocalSd.
    let r = unsafe {
        GetSecurityInfo(
            HANDLE(k.0.0),
            SE_REGISTRY_KEY,
            SACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(&mut acl),
            Some(&mut sd),
        )
    };
    win(r)?;
    Ok((acl, LocalSd(sd)))
}

/// The SACL entries "audit successful `mask` by Everyone" whose flags pass `filter`.
fn ace_indexes(acl: *const ACL, mask: u32, filter: impl Fn(u8) -> bool) -> Vec<u32> {
    let mut out = Vec::new();
    if acl.is_null() {
        return out;
    }
    // SAFETY: acl is a valid ACL; GetAce hands back pointers into it.
    unsafe {
        for i in 0..u32::from((*acl).AceCount) {
            let mut p = std::ptr::null_mut();
            if GetAce(acl, i, &mut p).is_err() {
                continue;
            }
            let ace = &*(p as *const SYSTEM_AUDIT_ACE);
            let flags = ace.Header.AceFlags;
            if ace.Header.AceType != SYSTEM_AUDIT_ACE_TYPE
                || ace.Mask != mask
                || flags & SUCCESSFUL_ACCESS_ACE_FLAG == 0
                || !filter(flags)
            {
                continue;
            }
            let sid = PSID(&ace.SidStart as *const u32 as *mut _);
            if IsWellKnownSid(sid, WinWorldSid).as_bool() {
                out.push(i);
            }
        }
    }
    out
}

/// The key's own rules, for the key alone or (`sub`) for its subkeys.
fn key_aces(sub: bool) -> impl Fn(u8) -> bool {
    move |f| f & INHERITED == 0 && (f & CONTAINER_INHERIT != 0) == sub
}

fn inherited_aces(f: u8) -> bool {
    f & INHERITED != 0
}

/// A copy of `acl` without the entries at `idx`.
fn without_aces(acl: *const ACL, idx: &[u32]) -> anyhow::Result<Acl> {
    // SAFETY: acl is valid for AclSize bytes; the copy is 8-aligned.
    unsafe {
        let size = usize::from((*acl).AclSize);
        let mut b = vec![0u64; size.div_ceil(8)];
        std::ptr::copy_nonoverlapping(acl as *const u8, b.as_mut_ptr() as *mut u8, size);
        for &i in idx.iter().rev() {
            DeleteAce(b.as_mut_ptr() as *mut ACL, i)?;
        }
        Ok(Acl::Owned(b))
    }
}

/// Marks every entry as the key's own (clears INHERITED_ACE).
fn own_aces(acl: &mut Acl) {
    let Acl::Owned(b) = acl else { return };
    let p = b.as_mut_ptr() as *mut ACL;
    // SAFETY: p is a valid ACL we own.
    unsafe {
        for i in 0..u32::from((*p).AceCount) {
            let mut a = std::ptr::null_mut();
            if GetAce(p, i, &mut a).is_ok() {
                (*(a as *mut ACE_HEADER)).AceFlags &= !INHERITED;
            }
        }
    }
}

/// Adds "audit successful `mask` by Everyone" to `HKU\path`'s SACL, for
/// the key or (`sub`) its subkeys, unless it is already there.
fn set_key_audit(path: &str, mask: u32, sub: bool, inherit: u8) -> anyhow::Result<()> {
    let k = open_key_security(path)?;
    let (old, _sd) = key_sacl(&k)?;
    if !ace_indexes(old, mask, key_aces(sub)).is_empty() {
        return Ok(());
    }
    let mut world = [0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut n = world.len() as u32;
    // SAFETY: world holds n bytes; the new ACL is LocalAlloc'd and freed by Acl.
    unsafe {
        CreateWellKnownSid(
            WinWorldSid,
            None,
            Some(PSID(world.as_mut_ptr() as *mut _)),
            &mut n,
        )?;
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: SET_AUDIT_SUCCESS,
            grfInheritance: ACE_FLAGS(u32::from(inherit)),
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: PWSTR(world.as_mut_ptr() as *mut _),
                ..Default::default()
            },
        };
        let mut acl: *mut ACL = std::ptr::null_mut();
        let old = (!old.is_null()).then_some(old as *const ACL);
        win(SetEntriesInAclW(Some(&[ea]), old, &mut acl))?;
        let acl = Acl::Local(acl);
        let mut sd = SECURITY_DESCRIPTOR::default();
        let psd = PSECURITY_DESCRIPTOR(&mut sd as *mut _ as *mut _);
        InitializeSecurityDescriptor(psd, 1)?;
        SetSecurityDescriptorSacl(psd, true, Some(acl.as_ptr()), false)?;
        win(RegSetKeySecurity(k.0, SACL_SECURITY_INFORMATION, psd)).context("RegSetKeySecurity")
    }
}

/// Takes ABA's rule off `HKU\path` (a missing key is fine).
pub fn clear_key_audit(path: &str, mask: u32, sub: bool) -> anyhow::Result<()> {
    let k = match open_key_security(path) {
        Err(e) if has_code(&e, ERROR_FILE_NOT_FOUND) => return Ok(()),
        r => r?,
    };
    let (old, _sd) = key_sacl(&k)?;
    let idx = ace_indexes(old, mask, key_aces(sub));
    if idx.is_empty() {
        return Ok(());
    }
    let acl = without_aces(old, &idx)?;
    drop(k);
    let w = hku(
        path,
        REG_SAM_FLAGS(READ_CONTROL.0 | WRITE_DAC.0 | ACCESS_SYSTEM_SECURITY),
    )?;
    // SAFETY: acl is a valid ACL for the duration of the call.
    let r = unsafe {
        SetSecurityInfo(
            HANDLE(w.0.0),
            SE_REGISTRY_KEY,
            SACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(acl.as_ptr()),
        )
    };
    Ok(win(r)?)
}

fn set_named_key_sacl(
    path: &str,
    info: OBJECT_SECURITY_INFORMATION,
    acl: &Acl,
) -> windows::core::Result<()> {
    // SAFETY: acl is a valid ACL for the duration of the call.
    win(unsafe {
        SetNamedSecurityInfoW(
            &HSTRING::from(format!("USERS\\{path}")),
            SE_REGISTRY_KEY,
            info,
            None,
            None,
            None,
            Some(acl.as_ptr()),
        )
    })
}

/// Stops `HKU\path` inheriting ABA's subkey rule: drops the inherited
/// copies, keeps the other entries as its own and protects the SACL.
/// Returns whether it changed the key.
pub fn strip_inherited_key_audit(path: &str, mask: u32) -> (bool, anyhow::Result<()>) {
    let k = match open_key_security(path) {
        Ok(k) => k,
        Err(e) if has_code(&e, ERROR_FILE_NOT_FOUND) => return (false, Ok(())),
        Err(e) => return (false, Err(e)),
    };
    let (old, _sd) = match key_sacl(&k) {
        Ok(v) => v,
        Err(e) => return (false, Err(e.into())),
    };
    drop(k);
    let idx = ace_indexes(old, mask, inherited_aces);
    if idx.is_empty() {
        return (false, Ok(()));
    }
    let mut acl = match without_aces(old, &idx) {
        Ok(a) => a,
        Err(e) => return (false, Err(e)),
    };
    own_aces(&mut acl);
    let info = SACL_SECURITY_INFORMATION | PROTECTED_SACL_SECURITY_INFORMATION;
    match set_named_key_sacl(path, info, &acl) {
        Ok(()) => (true, Ok(())),
        Err(e) if is_code(&e, ERROR_FILE_NOT_FOUND) => (false, Ok(())),
        Err(e) => (false, Err(e.into())),
    }
}

/// Un-protects the empty SACLs `strip_inherited_key_audit` left on the
/// subkeys of `HKU\root`; returns how many it changed.
pub fn unprotect_key_audits(root: &str) -> (usize, anyhow::Result<()>) {
    let names = match hku(root, KEY_ENUMERATE_SUB_KEYS) {
        Ok(k) => k.sub_key_names(),
        Err(e) if is_code(&e, ERROR_FILE_NOT_FOUND) => return (0, Ok(())),
        Err(e) => return (0, Err(e.into())),
    };
    let names = match names {
        Ok(n) => n,
        Err(e) => return (0, Err(e)),
    };
    let (mut n, mut errs) = (0, Vec::new());
    for name in names {
        let p = format!("{root}\\{name}");
        match unprotect_key_audit(&p) {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(e) => errs.push(e.context(p)),
        }
    }
    (n, join_errs(errs))
}

fn unprotect_key_audit(path: &str) -> anyhow::Result<bool> {
    let k = match open_key_security(path) {
        Err(e) if has_code(&e, ERROR_FILE_NOT_FOUND) => return Ok(false),
        r => r?,
    };
    let (acl, sd) = key_sacl(&k)?;
    drop(k);
    let (mut control, mut rev) = (0u16, 0u32);
    // SAFETY: sd is a valid descriptor.
    unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut rev)? };
    if control & SE_SACL_PROTECTED.0 == 0 {
        return Ok(false);
    }
    // SAFETY: acl is null or a valid ACL inside sd.
    if !acl.is_null() && unsafe { (*acl).AceCount } > 0 {
        return Ok(false);
    }
    let info = SACL_SECURITY_INFORMATION | UNPROTECTED_SACL_SECURITY_INFORMATION;
    match set_named_key_sacl(path, info, &empty_acl()) {
        Ok(()) => Ok(true),
        Err(e) if is_code(&e, ERROR_FILE_NOT_FOUND) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The keys to put a rule on for one hive, and whether the rule is for
/// subkeys: in a Classes hive each existing level of each point's path
/// (malware makes the rest), else the Environment keys.
fn watch_keys(hive: &str) -> BTreeMap<String, bool> {
    let mut m = BTreeMap::new();
    if user_hive(hive).1 {
        for p in HIJACK_POINTS.iter().filter(|p| p.classes) {
            let mut path = hive.to_string();
            for part in p.key.split('\\') {
                path = format!("{path}\\{part}");
                if hku(&path, KEY_QUERY_VALUE).is_err() {
                    break;
                }
                m.insert(path.clone(), true);
            }
        }
    } else {
        for p in HIJACK_POINTS.iter().filter(|p| !p.classes) {
            m.insert(format!("{hive}\\{}", p.key), false);
        }
    }
    m
}

/// Puts the write-audit rules on every real user's hijack keys and
/// remembers them in the store. Returns how many people are fully watched.
pub fn arm(s: &Store) -> (usize, anyhow::Result<()>) {
    let hives = match hives() {
        Ok(h) => h,
        Err(e) => return (0, Err(e)),
    };
    let (mut seen, mut failed) = (BTreeMap::new(), BTreeMap::new());
    let mut armed = BTreeMap::new();
    let mut errs = Vec::new();
    for h in &hives {
        let sid = user_hive(h).0;
        seen.insert(sid.clone(), true);
        for (key, sub) in watch_keys(h) {
            let inherit = if sub { CONTAINER_INHERIT } else { 0 };
            match set_key_audit(&key, KEY_AUDIT_MASK, sub, inherit) {
                Ok(()) => {
                    armed.insert(key, sub);
                }
                Err(e) if has_code(&e, ERROR_FILE_NOT_FOUND) => {}
                Err(e) => {
                    errs.push(e.context(key));
                    failed.insert(sid.clone(), true);
                }
            }
        }
    }
    let st = s.read();
    if armed.keys().any(|k| !st.keys.contains_key(k)) {
        let _ = s.update(|st| st.keys.extend(armed));
    }
    let n = seen.keys().filter(|k| !failed.contains_key(*k)).count();
    (n, join_errs(errs))
}

/// Keeps ABA's subkey rule from spreading to new keys under `HKU\root`
/// (a Classes hive): every subkey written since `prev` that isn't a hijack
/// point's top key gets its inherited copies stripped. Returns the
/// last-write times to pass next time (guess: FILETIME as u64; Go's type is
/// not visible) and how many keys it changed.
pub fn contain(
    root: &str,
    prev: &HashMap<String, u64>,
) -> (HashMap<String, u64>, usize, anyhow::Result<()>) {
    let subs = match sub_keys_written(root) {
        Ok(s) => s,
        Err(e) => return (prev.clone(), 0, Err(e)),
    };
    let mut fresh = HashMap::new();
    let (mut n, mut errs) = (0, Vec::new());
    for (name, written) in subs {
        let lower = name.to_lowercase();
        fresh.insert(lower.clone(), written);
        if prev.get(&lower) == Some(&written) || hijack_top(&name) {
            continue;
        }
        let p = format!("{root}\\{name}");
        let (changed, r) = strip_inherited_key_audit(&p, KEY_AUDIT_MASK);
        if changed {
            n += 1;
        }
        if let Err(e) = r {
            errs.push(e.context(p));
        }
    }
    (fresh, n, join_errs(errs))
}

/// The subkeys of `HKU\root` with their last-write times.
fn sub_keys_written(root: &str) -> anyhow::Result<Vec<(String, u64)>> {
    let k = hku(root, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS)?;
    let mut out = Vec::new();
    let mut buf = [0u16; 256];
    for i in 0.. {
        let mut n = buf.len() as u32;
        let mut ft = FILETIME::default();
        // SAFETY: buf holds n characters; ft is a valid out pointer.
        let r = unsafe {
            RegEnumKeyExW(
                k.0,
                i,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut n,
                None,
                None,
                None,
                Some(&mut ft),
            )
        };
        match r {
            ERROR_SUCCESS => out.push((
                String::from_utf16_lossy(&buf[..n as usize]),
                (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime),
            )),
            ERROR_NO_MORE_ITEMS => break,
            e => return Err(windows::core::Error::from(e).into()),
        }
    }
    Ok(out)
}

/// Takes off every rule `arm` put on and, for the Classes hives in `hives`
/// (those marked true), the protected empty SACLs `contain` left.
pub fn disarm(s: &Store, hives: &HashMap<String, bool>) -> anyhow::Result<()> {
    let mut errs = Vec::new();
    for (k, sub) in s.read().keys {
        if let Err(e) = clear_key_audit(&k, KEY_AUDIT_MASK, sub) {
            errs.push(e.context(k));
        }
    }
    for (h, &v) in hives {
        if v && user_hive(h).1
            && let (_, Err(e)) = unprotect_key_audits(h)
        {
            errs.push(e);
        }
    }
    join_errs(errs)
}

// ---- The mock trusted folder (`C:\Windows \System32`) ----

/// The descriptor ABA puts on the mock folders: SYSTEM owns them, admins
/// and users can only read, and every write by anyone is audited.
const MOCK_SDDL: &str = "O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1300a9;;;BA)(A;OICI;0x1200a9;;;AU)S:PAI(AU;OICISAFA;0xd0116;;;WD)";
/// The same without owner and group, given when creating them.
const MOCK_MADE_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1300a9;;;BA)(A;OICI;0x1200a9;;;AU)S:PAI(AU;OICISAFA;0xd0116;;;WD)";

/// The folder is there but not ABA's (Go: an unexported sentinel error).
#[derive(Debug)]
pub struct NotOurs;

impl std::fmt::Display for NotOurs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "is there already and isn't ABA's (a junction or link, or someone else's folder): left alone",
        )
    }
}

impl std::error::Error for NotOurs {}

/// What `mock` found (guess: Go returns a bare int 0/1/2; the names are ours).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockState {
    /// Missing, or ABA's but unfinished (see the second value of `mock`).
    Absent = 0,
    /// ABA's, whole and owned by SYSTEM.
    Ours = 1,
    /// Something else made or changed it.
    Foreign = 2,
}

fn sd_from_sddl(sddl: &str) -> windows::core::Result<LocalSd> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: sd is LocalAlloc'd and freed by LocalSd.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            1,
            &mut sd,
            None,
        )?
    };
    Ok(LocalSd(sd))
}

fn sd_owner(sd: PSECURITY_DESCRIPTOR) -> Option<PSID> {
    let (mut o, mut d) = (PSID::default(), BOOL::default());
    // SAFETY: sd is a valid descriptor.
    unsafe { GetSecurityDescriptorOwner(sd, &mut o, &mut d).ok()? };
    (!o.0.is_null()).then_some(o)
}

/// The DACL's bytes; an error when it has none (x/sys `ERROR_OBJECT_NOT_FOUND`).
fn sd_dacl_bytes(sd: PSECURITY_DESCRIPTOR) -> windows::core::Result<Vec<u8>> {
    let mut present = BOOL::default();
    let mut d = BOOL::default();
    let mut acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: sd is a valid descriptor; acl points inside it.
    unsafe {
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut d)?;
        if !present.as_bool() {
            return Err(ERROR_OBJECT_NOT_FOUND.into());
        }
        if acl.is_null() {
            return Ok(Vec::new());
        }
        let n = usize::from((*acl).AclSize);
        Ok(std::slice::from_raw_parts(acl as *const u8, n).to_vec())
    }
}

/// SYSTEM or Administrators.
fn mock_owner(sid: PSID) -> bool {
    // SAFETY: sid is a valid SID.
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
    }
}

/// The state of the mock folder at `path` (`C:\Windows `), and, when it
/// is `Absent`, whether ABA's folder is there but unfinished (no
/// System32, or still owned by Administrators).
pub fn mock(path: &str) -> (MockState, bool) {
    use std::os::windows::fs::MetadataExt;
    let long = format!(r"\\?\{path}");
    let Ok(md) = std::fs::symlink_metadata(&long) else {
        return (MockState::Absent, false);
    };
    // Go: !IsDir() || Mode()&(ModeSymlink|ModeIrregular) != 0
    if !md.is_dir()
        || md.file_type().is_symlink()
        || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return (MockState::Foreign, false);
    }
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: psd is LocalAlloc'd and freed by LocalSd.
    let r = unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(long.as_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut psd,
        )
    };
    if r != ERROR_SUCCESS {
        return (MockState::Foreign, false);
    }
    let sd = LocalSd(psd);
    let Some(owner) = sd_owner(sd.0) else {
        return (MockState::Foreign, false);
    };
    if !mock_owner(owner) {
        return (MockState::Foreign, false);
    }
    let Ok(want) = sd_from_sddl(MOCK_SDDL) else {
        return (MockState::Foreign, false);
    };
    match (sd_dacl_bytes(sd.0), sd_dacl_bytes(want.0)) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return (MockState::Foreign, false),
    }
    if std::fs::symlink_metadata(format!(r"{long}\System32")).is_err() {
        return (MockState::Absent, true);
    }
    // SAFETY: owner points into sd, still alive.
    if unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool() {
        (MockState::Ours, false)
    } else {
        (MockState::Absent, true)
    }
}

/// A handle closed when dropped.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by NtCreateFile.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Opens or creates directory `name` (relative to `root` when it is set),
/// not following links, with descriptor `sd` when it creates it. An
/// existing one must be a real folder owned by SYSTEM or Administrators.
fn mock_dir(root: HANDLE, name: &str, sd: PSECURITY_DESCRIPTOR) -> anyhow::Result<Handle> {
    // SYNCHRONIZE|ACCESS_SYSTEM_SECURITY|WRITE_OWNER|WRITE_DAC|READ_CONTROL|
    // FILE_WRITE_ATTRIBUTES|FILE_READ_ATTRIBUTES|FILE_TRAVERSE
    const ACCESS: u32 = 0x011e_01a0;
    // FILE_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT|
    // FILE_OPEN_FOR_BACKUP_INTENT|FILE_OPEN_REPARSE_POINT
    const OPTIONS: u32 = 0x0020_4021;
    const FILE_CREATED: usize = 2;
    const STATUS_NOT_A_DIRECTORY: u32 = 0xc000_0103;
    let w: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(w.len() * 2).map_err(|_| anyhow!("name too long"))?;
    let us = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(w.as_ptr() as *mut _),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: sd.0 as *const SECURITY_DESCRIPTOR,
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut h = HANDLE::default();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is valid for the call; w and us outlive it.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            FILE_ACCESS_RIGHTS(ACCESS),
            &oa,
            &mut iosb,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_IF,
            NTCREATEFILE_CREATE_OPTIONS(OPTIONS),
            None,
            0,
        )
    };
    if st.0 < 0 || h.is_invalid() {
        if st.0 as u32 == STATUS_NOT_A_DIRECTORY {
            return Err(NotOurs.into());
        }
        // SAFETY: plain conversion call.
        let e = unsafe { RtlNtStatusToDosErrorNoTeb(st) };
        return Err(windows::core::Error::from(WIN32_ERROR(e)).into());
    }
    let h = Handle(h);
    if iosb.Information == FILE_CREATED {
        return Ok(h);
    }
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: info is a FILE_ATTRIBUTE_TAG_INFO-sized buffer.
    let got = unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FileAttributeTagInfo,
            &mut info as *mut _ as *mut _,
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if got.is_ok()
        && (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0)
    {
        return Err(NotOurs.into());
    }
    let mut psd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: psd is LocalAlloc'd and freed by LocalSd.
    let r = unsafe {
        GetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut psd),
        )
    };
    let owned = r == ERROR_SUCCESS && sd_owner(LocalSd(psd).0).is_some_and(mock_owner);
    if !owned {
        return Err(NotOurs.into());
    }
    got?;
    Ok(h)
}

/// Sets owner, group, DACL and SACL of `h` from `sd`, all protected.
fn set_sd(h: HANDLE, sd: PSECURITY_DESCRIPTOR) -> anyhow::Result<()> {
    let (mut owner, mut group) = (PSID::default(), PSID::default());
    let (mut dacl, mut sacl): (*mut ACL, *mut ACL) = (std::ptr::null_mut(), std::ptr::null_mut());
    let (mut present, mut d) = (BOOL::default(), BOOL::default());
    // SAFETY: sd is a valid descriptor; the pointers read point inside it.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut owner, &mut d)?;
        GetSecurityDescriptorGroup(sd, &mut group, &mut d)?;
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut d)?;
        if !present.as_bool() {
            return Err(windows::core::Error::from(ERROR_OBJECT_NOT_FOUND).into());
        }
        GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut d)?;
        if !present.as_bool() {
            return Err(windows::core::Error::from(ERROR_OBJECT_NOT_FOUND).into());
        }
        let info = OWNER_SECURITY_INFORMATION
            | GROUP_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | SACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION
            | PROTECTED_SACL_SECURITY_INFORMATION;
        win(SetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            info,
            Some(owner),
            Some(group),
            Some(dacl),
            Some(sacl),
        ))?;
    }
    Ok(())
}

/// Makes the mock trusted folder `path` (`C:\Windows `) and its
/// `System32`, owned by SYSTEM, hidden, read-only for everyone else and
/// audited, so malware can't make its own. An existing folder that isn't
/// ABA's is left alone (`NotOurs`).
pub fn make_mock(path: &str) -> anyhow::Result<()> {
    let sd = sd_from_sddl(MOCK_SDDL)?;
    enable_privilege(SE_SECURITY_PRIVILEGE)?;
    // Lets SYSTEM be set as owner; Go does not check it.
    let _ = enable_privilege("SeRestorePrivilege");
    let made = sd_from_sddl(MOCK_MADE_SDDL)?;
    let sys32 = format!(r"{path}\System32");
    let root = mock_dir(HANDLE::default(), &format!(r"\??\{path}"), made.0)
        .map_err(|e| e.context(path.to_string()))?;
    let sys = mock_dir(root.0, "System32", made.0).map_err(|e| e.context(sys32.clone()))?;
    set_sd(sys.0, sd.0).map_err(|e| e.context(sys32))?;
    let basic = FILE_BASIC_INFO {
        FileAttributes: (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_DIRECTORY)
            .0,
        ..Default::default()
    };
    // SAFETY: basic is a FILE_BASIC_INFO.
    unsafe {
        SetFileInformationByHandle(
            root.0,
            FileBasicInfo,
            &basic as *const _ as *const _,
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .map_err(|e| anyhow::Error::new(e).context(path.to_string()))?;
    set_sd(root.0, sd.0).map_err(|e| e.context(path.to_string()))
}

/// Removes the mock folder if it is ABA's (whole or unfinished).
pub fn remove_mock(path: &str) -> anyhow::Result<()> {
    let (st, half) = mock(path);
    if st != MockState::Ours && !half {
        return Ok(());
    }
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    };
    gone(std::fs::remove_dir(format!(r"\\?\{path}\System32")))?;
    gone(std::fs::remove_dir(format!(r"\\?\{path}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn registry_hits() {
        let sid = "S-1-5-21-1-2-3-1001";
        let h = from_registry(
            &format!(r"\REGISTRY\USER\{sid}_Classes\ms-settings\Shell\Open\command\"),
            "",
            "cmd.exe",
        )
        .unwrap();
        assert_eq!(h.sid, sid);
        assert_eq!(h.point.id, "ms-settings");
        assert_eq!(
            h.key,
            format!(r"{sid}_Classes\ms-settings\Shell\Open\command")
        );
        let h = from_registry(
            &format!(r"\REGISTRY\USER\{sid}\Software\Classes\mscfile\shell\open\command"),
            "x",
            "",
        )
        .unwrap();
        assert_eq!(h.point.id, "mscfile");
        let h = from_registry(
            &format!(r"\REGISTRY\USER\{sid}\Environment"),
            "WINDIR",
            "c:\\x",
        )
        .unwrap();
        assert_eq!(h.point.id, "windir");
        assert!(from_registry(&format!(r"\REGISTRY\USER\{sid}\Environment"), "path", "").is_none());
        assert!(from_registry(r"\REGISTRY\USER\S-1-5-18\Environment", "windir", "").is_none());
        assert!(from_registry(r"\REGISTRY\MACHINE\Environment", "windir", "").is_none());
        assert!(ignored(&Hit {
            point: HIJACK_POINTS[5],
            data: FOLDER_DELEGATE.to_uppercase(),
            ..Default::default()
        }));
        assert!(!ignored(&Hit {
            point: HIJACK_POINTS[0],
            ..Default::default()
        }));
        assert!(ignored(&Hit {
            point: HIJACK_POINTS[7],
            data: " ".into(),
            ..Default::default()
        }));
        assert!(hijack_top("MS-SETTINGS") && !hijack_top("Environment"));
        assert_eq!(
            user_hive("S-1-12-1-5_CLASSES"),
            ("S-1-12-1-5".into(), true, true)
        );
        assert_eq!(user_hive(".DEFAULT"), (".DEFAULT".into(), false, false));
    }

    #[test]
    fn programs() {
        assert_eq!(program(r#" "C:\a b\x.exe" -y"#), r"C:\a b\x.exe");
        assert_eq!(program(r#""C:\a b\x.exe"#), r"C:\a b\x.exe");
        assert_eq!(program(r"C:\a b\x.EXE /c"), r"C:\a b\x.EXE");
        assert_eq!(program(r"C:\x.exe"), r"C:\x.exe");
        assert_eq!(program("cmd /c"), "cmd");
        assert_eq!(program("  "), "");
    }

    #[test]
    fn armed_window() {
        let a = Armed::default();
        let t = Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        a.set("k", "evil.exe", t);
        assert_eq!(a.get("k", t + TimeDelta::seconds(120)), "evil.exe");
        assert_eq!(a.get("k", t + TimeDelta::seconds(121)), "");
        assert_eq!(a.get("k", t - TimeDelta::seconds(60)), "evil.exe");
        assert_eq!(a.get("k", t - TimeDelta::seconds(61)), "");
        assert_eq!(a.get("x", t), "");
    }

    #[test]
    fn mock_paths() {
        assert!(in_mock(r"\\?\C:\WINDOWS \System32\x.dll", r"C:\"));
        assert!(in_mock(r"c:\windows ", "C:"));
        assert!(!in_mock(r"C:\Windows\System32", "C:"));
        assert!(!in_mock(r"C:\Windows x", "C:"));
    }

    #[test]
    fn tasks_xml() {
        let x = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><RunLevel> HighestAvailable </RunLevel></Principal></Principals>
  <Settings><Hidden>TRUE</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>"C:\x\a.exe"</Command><Arguments> -q </Arguments></Exec>
    <Exec><Command> </Command></Exec>
  </Actions>
</Task>"#;
        let (acts, logon, boot, highest, hidden) = parse_task(x).unwrap();
        assert_eq!(
            acts,
            vec![Action {
                command: r"C:\x\a.exe".into(),
                args: "-q".into()
            }]
        );
        assert!(logon && !boot && highest && hidden);
        assert!(parse_task("<Task>").is_err());
    }

    #[test]
    fn runs_rules() {
        assert!(runs("cmd", "", r"C:\Windows\System32\CMD.EXE", "", None));
        assert!(runs(
            r#""C:/x//a.exe""#,
            r#"-a  "b""#,
            r"\\?\c:\x\a.exe",
            r#"a.exe -A b -c"#,
            None
        ));
        assert!(!runs(r"C:\x\a.exe", "-z", r"C:\x\a.exe", "a.exe -a", None));
        assert!(runs(r"%windir%\x.exe", "", r"C:\Windows\x.exe", "", None));
        assert!(!runs("%windir%", "", r"C:\Windows\x.exe", "", None));
        let up = |s: &str| s.replace("%x%", r"C:\y");
        assert!(runs(r"%x%\b.exe", "", r"C:\y\b.exe", "", Some(&up)));
        assert_eq!(squash(r#" a   "b"  c "#), "a b c");
        assert!(same_path(r"C:/a\\b", r"\\?\c:\A\B"));
    }

    #[test]
    fn store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!(r"{}\sub\elevtrap.json", dir.path().display());
        let s = Store::open(&path);
        assert_eq!(s.read(), State::default());
        let t0 = Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let born = |task: &str, cmd: &str, min: i64| Born {
            task: task.into(),
            command: cmd.into(),
            why: "w".into(),
            at: Some(t0 + TimeDelta::minutes(min)),
            ..Default::default()
        };
        s.add_task(&[born(r"\T", "a.exe", 0), born(r"\T", "b.exe", 1)])
            .unwrap();
        s.add_task(&[born(r"\t", "c.exe", 2)]).unwrap();
        s.add_task(&[]).unwrap();
        s.update(|st| {
            st.audit.insert("{x}".into(), 1);
            st.mock = r"C:\Windows ".into();
        })
        .unwrap();
        let st = Store::open(&path).read();
        assert_eq!(st.tasks.len(), 1);
        assert_eq!(st.tasks[0].command, "c.exe");
        assert_eq!(st.audit["{x}"], 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("{\n  \"tasks\": [\n"), "{text}");
        assert!(!text.contains("args") && !text.contains("keys"), "{text}");
        assert!(s.r#match(r"C:\c.exe", "c.exe", None).is_some());
        assert!(s.r#match(r"C:\d.exe", "d.exe", None).is_none());
        s.remove_task(r"\T").unwrap();
        assert!(Store::open(&path).read().tasks.is_empty());
        // Over 128 tasks: the newest 128 are kept.
        s.update(|st| {
            st.tasks = (0..130)
                .rev()
                .map(|i| born(&format!("t{i}"), "x", i))
                .collect();
        })
        .unwrap();
        let st = s.read();
        assert_eq!(st.tasks.len(), MAX_TASKS);
        assert_eq!(st.tasks[0].task, "t2");
        std::fs::write(&path, "{broken").unwrap();
        assert_eq!(Store::open(&path).read(), State::default());
    }

    #[test]
    fn audit_guids() {
        assert_eq!(
            guid_string(&AUDITS[0].guid),
            "{0CCE921E-69AE-11D9-BED3-505054503030}"
        );
        assert_eq!(
            guid_string(&FILE_SYSTEM_AUDIT_GUID),
            "{0CCE921D-69AE-11D9-BED3-505054503030}"
        );
    }

    #[test]
    fn ace_filters() {
        assert!(key_aces(true)(0x40 | CONTAINER_INHERIT));
        assert!(!key_aces(true)(0x40));
        assert!(key_aces(false)(0x40));
        assert!(!key_aces(false)(0x40 | INHERITED));
        assert!(inherited_aces(0x40 | INHERITED | CONTAINER_INHERIT));
        assert!(!inherited_aces(0x40));
    }

    #[test]
    fn errors_join() {
        assert!(join_errs(Vec::new()).is_ok());
        let e = join_errs(vec![anyhow!("a").context("x"), anyhow!("b")]).unwrap_err();
        assert_eq!(e.to_string(), "x: a\nb");
    }

    #[test]
    fn drive() {
        let d = system_drive();
        assert_eq!(d.len(), 2);
        assert_eq!(d.as_bytes()[1], b':');
    }

    #[test]
    #[ignore = "VM only"]
    fn arm_and_disarm() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path().join("el.json").to_str().unwrap());
        ensure_audit(&s).unwrap();
        let (n, r) = arm(&s);
        r.unwrap();
        assert!(n > 0);
        let hv: HashMap<String, bool> = hives().unwrap().into_iter().map(|h| (h, true)).collect();
        for h in hv.keys().filter(|h| user_hive(h).1) {
            contain(h, &HashMap::new()).2.unwrap();
        }
        disarm(&s, &hv).unwrap();
        restore_audit(&s).unwrap();
    }

    #[test]
    #[ignore = "VM only"]
    fn mock_folder() {
        let p = format!(r"{}\Windows ", system_drive());
        make_mock(&p).unwrap();
        assert_eq!(mock(&p), (MockState::Ours, false));
        remove_mock(&p).unwrap();
        assert_eq!(mock(&p), (MockState::Absent, false));
    }
}
