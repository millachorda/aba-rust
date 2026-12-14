//! Go: closed package `internal/people` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! The people who use this PC: who a bait is planted for, and their folders.
//! The service runs as SYSTEM, so folders come from the registry (ProfileList
//! and each user's "User Shell Folders"), not from the shell.

use std::collections::BTreeMap;
use std::sync::Mutex;

use anyhow::{Result, anyhow, bail};
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE, SidTypeUser};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::{HKEY_USERS, KEY_QUERY_VALUE, RegEnumValueW};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTSDomainName, WTSFreeMemory,
    WTSQuerySessionInformationW, WTSUserName,
};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData,
    FOLDERID_Profile, FOLDERID_RoamingAppData, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::config::{State, UserInfo};
use crate::regkey::Key;
use crate::{gofs, paths, sysenv, winsec};

/// Why `current` fell back to the account Setup runs as ("" if it didn't).
// guess: name; Go keeps it in a package variable.
static WARNING: Mutex<String> = Mutex::new(String::new());
/// Why `session_account` found nobody (copied into WARNING by `current`).
static SESSION_NOTE: Mutex<String> = Mutex::new(String::new());

fn set(m: &Mutex<String>, s: String) {
    *m.lock().unwrap_or_else(|e| e.into_inner()) = s;
}

fn get(m: &Mutex<String>) -> String {
    m.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Warning says why the last `current` protects the account Setup runs as
/// instead of the one signed in here; "" when it didn't have to.
pub fn warning() -> String {
    get(&WARNING)
}

/// ByName finds an account by name (`name`, `PC\name` or `DOMAIN\name`).
pub fn by_name(name: &str) -> Result<UserInfo> {
    by_name_inner(&clean_name(name))
}

/// Named reports whether people are told apart by name here.
// guess: the Windows build compiles it to `return false` (SIDs are used).
pub fn named() -> bool {
    false
}

/// Lookup resolves a user SID to the user and their folders.
pub fn lookup(sid: &str) -> Result<UserInfo> {
    lookup_sid(sid)
}

/// Exists says whether a SID is an account with a profile folder on this PC.
pub fn exists(sid: &str) -> bool {
    if sid.is_empty() {
        return false;
    }
    match lookup_sid(sid) {
        Ok(u) if !u.profile.is_empty() => std::fs::metadata(&u.profile).is_ok_and(|m| m.is_dir()),
        _ => false,
    }
}

/// Under says whether p is in one of u's folders.
pub fn under(p: &str, u: &UserInfo) -> bool {
    [
        &u.profile,
        &u.desktop,
        &u.documents,
        &u.downloads,
        &u.local_app_data,
        &u.roaming_app_data,
    ]
    .into_iter()
    .any(|d| !d.is_empty() && paths::under(p, d))
}

/// FillOwners sets the owner of each bait that has none, from where its first
/// file is: u (the protected user) or whoever's profile holds it. New owners
/// other than u go in st.bait_owners. Reports whether st changed.
pub fn fill_owners(st: &mut State, u: &UserInfo) -> bool {
    fill_owners_with(st, u, owner_of_path, lookup_sid)
}

fn fill_owners_with(
    st: &mut State,
    u: &UserInfo,
    owner_of: impl Fn(&str) -> String,
    look: impl Fn(&str) -> Result<UserInfo>,
) -> bool {
    let mut changed = false;
    for b in st.baits.values_mut() {
        if !b.owner.is_empty() || b.files.is_empty() {
            continue;
        }
        let p = &b.files[0].path;
        // Nobody's profile holds it: it is u's.
        let mut owner = u.sid.clone();
        if !under(p, u) {
            let o = owner_of(p);
            if !o.is_empty() {
                owner = o;
            }
        }
        if owner.is_empty() {
            continue;
        }
        b.owner = owner.clone();
        changed = true;
        if owner == u.sid || st.bait_owners.contains_key(&owner) {
            continue;
        }
        let mut info = look(&owner).unwrap_or_else(|_| UserInfo {
            sid: owner.clone(),
            ..Default::default()
        });
        // Bait naming is per install, whoever the bait is for.
        info.decoy_browser = u.decoy_browser.clone();
        info.variant = u.variant.clone();
        info.embedded = u.embedded.clone();
        info.names = u.names.clone();
        st.bait_owners.insert(owner, info);
    }
    changed
}

/// Planter is who the oldest live bait was planted for ("" if none says).
pub fn planter(st: &State) -> String {
    let mut best: Option<(&Option<chrono::DateTime<chrono::Local>>, &str)> = None;
    for b in st.baits.values() {
        if b.status == "retired" || b.owner.is_empty() || b.files.is_empty() {
            continue;
        }
        let take = match best {
            None => true,
            Some((t, o)) => *t > b.created_at || (*t == b.created_at && b.owner.as_str() < o),
        };
        if take {
            best = Some((&b.created_at, &b.owner));
        }
    }
    best.map(|(_, o)| o.to_string()).unwrap_or_default()
}

/// cleanName trims spaces and slashes around a typed account name.
fn clean_name(name: &str) -> String {
    name.trim().trim_matches(['\\', '/']).to_string()
}

/// Current is the person to protect: the one signed in here (Setup may run as
/// an administrator's account), else the account running this.
pub fn current() -> Result<UserInfo> {
    let (me, _) = winsec::current_user_sid()?;
    let session = session_account();
    if !session.is_empty() && !session.eq_ignore_ascii_case(&me) {
        match lookup_sid(&session) {
            Ok(u) => return Ok(u),
            Err(e) => set(
                &WARNING,
                format!(
                    "the account signed in here ({session}) couldn't be looked up ({e}): protecting the account Setup runs as"
                ),
            ),
        }
    } else {
        let note = get(&SESSION_NOTE);
        if !note.is_empty() {
            set(&WARNING, note);
        }
    }
    self_user()
}

fn by_name_inner(name: &str) -> Result<UserInfo> {
    match lookup_account_name(name) {
        Some((sid, t)) if t == SidTypeUser => lookup_sid(&sid),
        _ => bail!("{name}: no such account on this PC"),
    }
}

/// self is the account running this, with its folders from the shell.
fn self_user() -> Result<UserInfo> {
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

/// `windows.KnownFolderPath(id, KF_FLAG_DONT_VERIFY)`, "" if unknown.
fn known_folder(id: &GUID) -> String {
    // SAFETY: the returned CoTaskMem string is freed here.
    unsafe {
        match SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) {
            Ok(p) => {
                let s = p.to_string().unwrap_or_default();
                CoTaskMemFree(Some(p.0 as *const _));
                s
            }
            Err(_) => String::new(),
        }
    }
}

/// SessionAccount is the SID of whoever is signed in to this process's
/// session ("" in session 0, or if it can't be told).
pub fn session_account() -> String {
    set(&SESSION_NOTE, String::new());
    let mut session = 0u32;
    // SAFETY: session is a valid out pointer.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.is_err() || session == 0
    {
        return String::new();
    }
    let user = wts_string(session, WTSUserName);
    let domain = wts_string(session, WTSDomainName);
    if user.is_empty() {
        return String::new();
    }
    let name = if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    };
    match lookup_account_name(&name) {
        Some((sid, t)) if t == SidTypeUser => sid,
        found => {
            // Go formats the lookup error; a non-user account has none.
            let why = if found.is_some() {
                "<nil>".to_string()
            } else {
                windows::core::Error::from_thread().message()
            };
            set(
                &SESSION_NOTE,
                format!(
                    "the account signed in here ({name}) couldn't be looked up ({why}): protecting the account Setup runs as"
                ),
            );
            String::new()
        }
    }
}

/// One string from WTSQuerySessionInformation ("" on failure).
fn wts_string(session: u32, class: WTS_INFO_CLASS) -> String {
    let mut buf = PWSTR::null();
    let mut n = 0u32;
    // SAFETY: buf is allocated by WTS and freed with WTSFreeMemory.
    unsafe {
        if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session,
            class,
            &mut buf,
            &mut n,
        )
        .is_err()
            || buf.is_null()
        {
            return String::new();
        }
        let s = buf.to_string().unwrap_or_default();
        WTSFreeMemory(buf.0 as *mut _);
        s
    }
}

/// Go's `windows.LookupSID("", name)`: the SID string and its kind.
fn lookup_account_name(name: &str) -> Option<(String, SID_NAME_USE)> {
    let wname = HSTRING::from(name);
    let (mut n, mut d) = (0u32, 0u32);
    let mut used = SID_NAME_USE::default();
    // SAFETY: the first call sizes both buffers, the second fills them.
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            &wname,
            None,
            &mut n,
            None,
            &mut d,
            &mut used,
        );
        if n == 0 {
            return None;
        }
        let mut sid = vec![0u64; (n as usize).div_ceil(8)];
        let mut dom = vec![0u16; d.max(1) as usize];
        LookupAccountNameW(
            PCWSTR::null(),
            &wname,
            Some(PSID(sid.as_mut_ptr() as *mut _)),
            &mut n,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut d,
            &mut used,
        )
        .ok()?;
        let s = winsec::sid_string(PSID(sid.as_mut_ptr() as *mut _)).ok()?;
        Some((s, used))
    }
}

/// lookup: the user of a SID, folders from ProfileList and their
/// "User Shell Folders" (expanded with the machine's and their own variables).
fn lookup_sid(sid: &str) -> Result<UserInfo> {
    let mut psid = PSID::default();
    // SAFETY: psid is LocalAlloc'd by Windows and freed below.
    unsafe { ConvertStringSidToSidW(&HSTRING::from(sid), &mut psid) }.map_err(|e| anyhow!(e))?;
    let normal = winsec::sid_string(psid);
    let account = winsec::lookup_account(psid);
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe {
        LocalFree(Some(HLOCAL(psid.0)));
    }
    let profile = sysenv::profile_dir(sid);
    if profile.is_empty() {
        bail!("account {sid} has no profile on this PC");
    }
    let mut u = UserInfo {
        sid: normal.unwrap_or_else(|_| sid.to_string()),
        profile: profile.clone(),
        desktop: gofs::j(&[&profile, "Desktop"]),
        documents: gofs::j(&[&profile, "Documents"]),
        downloads: gofs::j(&[&profile, "Downloads"]),
        local_app_data: gofs::j(&[&profile, r"AppData\Local"]),
        roaming_app_data: gofs::j(&[&profile, r"AppData\Roaming"]),
        ..Default::default()
    };
    if let Some((account, domain)) = account
        && !account.is_empty()
    {
        u.name = if domain.is_empty() {
            account
        } else {
            format!("{domain}\\{account}")
        };
    }
    let Ok(k) = Key::open(
        HKEY_USERS,
        &format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
        KEY_QUERY_VALUE,
    ) else {
        return Ok(u);
    };
    let mut vars = sysenv::machine().defaults().vars();
    if let Ok(env) = Key::open(HKEY_USERS, &format!(r"{sid}\Environment"), KEY_QUERY_VALUE) {
        for name in value_names(&env) {
            if let Ok((v, _)) = env.get_string_value(&name)
                && !v.contains('%')
            {
                vars.insert(name, v);
            }
        }
    }
    user_vars(&mut vars, &profile);
    let folder = |name: &str, vars: &BTreeMap<String, String>, dst: &mut String| {
        if let Ok((v, _)) = k.get_string_value(name)
            && let Some(p) = shell_folder(&v, vars)
        {
            *dst = p;
        }
    };
    folder("Local AppData", &vars, &mut u.local_app_data);
    folder("AppData", &vars, &mut u.roaming_app_data);
    vars.insert("LOCALAPPDATA".into(), u.local_app_data.clone());
    vars.insert("APPDATA".into(), u.roaming_app_data.clone());
    folder("Desktop", &vars, &mut u.desktop);
    folder("Personal", &vars, &mut u.documents);
    folder(
        "{374DE290-123F-4565-9164-39C4925E467B}",
        &vars,
        &mut u.downloads,
    );
    Ok(u)
}

/// The profile variables a user's shell folders refer to.
fn user_vars(vars: &mut BTreeMap<String, String>, profile: &str) {
    // shortcut: drive-letter volumes only (ProfileList paths are local), upgrade for UNC profiles.
    let vol = if profile.as_bytes().get(1) == Some(&b':') {
        &profile[..2]
    } else {
        ""
    };
    vars.insert("USERPROFILE".into(), profile.to_string());
    vars.insert("HOMEPATH".into(), profile[vol.len()..].to_string());
    vars.insert("HOMEDRIVE".into(), vol.to_string());
    vars.insert("USERNAME".into(), gofs::base(profile));
}

/// A "User Shell Folders" value as a clean absolute local path, or None.
fn shell_folder(v: &str, vars: &BTreeMap<String, String>) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let p = sysenv::expand(v, vars)?;
    let b = p.as_bytes();
    let sep = |c: u8| c == b'\\' || c == b'/';
    let abs = (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && sep(b[2]))
        || (b.len() >= 3 && sep(b[0]) && sep(b[1]) && !sep(b[2]));
    if !abs || p.starts_with(r"\\") {
        return None;
    }
    Some(paths::clean_lexical(&p))
}

/// Go's `registry.Key.ReadValueNames(-1)`; empty on error.
fn value_names(k: &Key) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u16; 16384];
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
            _ => return Vec::new(),
        }
    }
    out
}

/// ownerOfPath is the SID whose profile folder holds p (the deepest one), or "".
fn owner_of_path(p: &str) -> String {
    owner_in(p, &sysenv::profiles())
}

fn owner_in(p: &str, profiles: &BTreeMap<String, String>) -> String {
    let (mut best, mut best_len) = (String::new(), 0usize);
    for (sid, dir) in profiles {
        if (paths::under(p, dir) || paths::under(p, &paths::long(dir))) && dir.len() > best_len {
            best = sid.clone();
            best_len = dir.len();
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BaitFile, BaitState};

    fn user(sid: &str, profile: &str) -> UserInfo {
        UserInfo {
            sid: sid.into(),
            profile: profile.into(),
            desktop: format!(r"{profile}\Desktop"),
            ..Default::default()
        }
    }

    fn bait(path: &str, owner: &str) -> BaitState {
        BaitState {
            status: "ok".into(),
            owner: owner.into(),
            files: vec![BaitFile {
                path: path.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn clean_name_trims() {
        assert_eq!(clean_name(r"  \PC\bob/ "), r"PC\bob");
        assert!(!named());
    }

    #[test]
    fn under_and_owner() {
        let u = user("S-1-5-21-1", r"C:\Users\ann");
        assert!(under(r"C:\Users\ann\x.txt", &u));
        assert!(!under(r"C:\Users\bob\x.txt", &u));
        let profiles = BTreeMap::from([
            ("S-1".to_string(), r"C:\Users".to_string()),
            ("S-2".to_string(), r"C:\Users\bob".to_string()),
        ]);
        assert_eq!(owner_in(r"C:\Users\bob\a", &profiles), "S-2");
        assert_eq!(owner_in(r"D:\x", &profiles), "");
    }

    #[test]
    fn fill_owners_sets_and_records() {
        let mut u = user("S-A", r"C:\Users\ann");
        u.variant = "v1".into();
        let mut st = State::default();
        st.baits.insert("a".into(), bait(r"C:\Users\ann\w.txt", ""));
        st.baits.insert("b".into(), bait(r"C:\Users\bob\w.txt", ""));
        st.baits.insert("c".into(), bait(r"C:\Users\cat\w.txt", ""));
        st.baits.insert("d".into(), bait(r"D:\w.txt", ""));
        st.baits
            .insert("e".into(), bait(r"C:\Users\bob\v.txt", "S-X"));
        let owner_of = |p: &str| {
            if p.contains("bob") {
                "S-B".to_string()
            } else if p.contains("cat") {
                "S-C".to_string()
            } else {
                String::new()
            }
        };
        let look = |sid: &str| {
            if sid == "S-B" {
                Ok(user("S-B", r"C:\Users\bob"))
            } else {
                Err(anyhow!("no"))
            }
        };
        assert!(fill_owners_with(&mut st, &u, owner_of, look));
        assert_eq!(st.baits["a"].owner, "S-A");
        assert_eq!(st.baits["b"].owner, "S-B");
        assert_eq!(st.baits["d"].owner, "S-A", "in nobody's profile: u's");
        assert_eq!(st.baits["e"].owner, "S-X");
        assert_eq!(st.bait_owners["S-B"].variant, "v1");
        assert_eq!(st.bait_owners["S-B"].profile, r"C:\Users\bob");
        assert_eq!(
            st.bait_owners["S-C"],
            UserInfo {
                sid: "S-C".into(),
                variant: "v1".into(),
                ..Default::default()
            }
        );
        assert!(!st.bait_owners.contains_key("S-A"));
        assert!(!fill_owners_with(&mut st, &u, owner_of, look));
    }

    #[test]
    fn planter_is_oldest() {
        let t = |s: &str| {
            Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .unwrap()
                    .with_timezone(&chrono::Local),
            )
        };
        let mut st = State::default();
        assert_eq!(planter(&st), "");
        let mut a = bait(r"C:\a", "S-2");
        a.created_at = t("2026-01-02T00:00:00Z");
        let mut b = bait(r"C:\b", "S-1");
        b.created_at = t("2026-01-02T00:00:00Z");
        let mut c = bait(r"C:\c", "S-0");
        c.created_at = t("2025-01-01T00:00:00Z");
        c.status = "retired".into();
        st.baits.insert("a".into(), a);
        st.baits.insert("b".into(), b);
        st.baits.insert("c".into(), c);
        assert_eq!(planter(&st), "S-1");
    }

    #[test]
    fn shell_folders_expand() {
        let mut vars = BTreeMap::new();
        user_vars(&mut vars, r"C:\Users\ann");
        assert_eq!(vars["HOMEPATH"], r"\Users\ann");
        assert_eq!(vars["USERNAME"], "ann");
        assert_eq!(
            shell_folder(r"%USERPROFILE%\OneDrive\Desktop\", &vars).as_deref(),
            Some(r"C:\Users\ann\OneDrive\Desktop")
        );
        assert_eq!(shell_folder(r"\\server\share\Docs", &vars), None);
        assert_eq!(shell_folder(r"%NOPE%\x", &vars), None);
        assert_eq!(shell_folder("relative", &vars), None);
    }

    #[test]
    #[ignore = "VM only"]
    fn current_resolves() {
        let u = current().unwrap();
        assert!(!u.profile.is_empty());
        assert!(exists(&u.sid));
    }
}
