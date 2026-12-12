//! Cuts network access: for one program, or for the whole PC except ABA's own
//! alerts ("isolation") (Go: `internal/netguard`).
//!
//! What it puts in place is persistent: it survives reboots and a stopped
//! service, so a stealer can't wait out the isolation. `aba release` removes it.
//!
//! On Windows the network is cut with the Windows Filtering Platform (the same
//! engine Windows Firewall and enterprise EDR "isolate device" use).
//!
//! The Go code goes through `github.com/tailscale/wf` (vendored in
//! `aba-go/third_party/wf`). This port calls the `Fwpm*` functions directly and
//! builds the same objects that library builds: a non-dynamic session, a
//! persistent provider and sublayer, and persistent filters whose weight is an
//! `FWP_UINT64`, with empty descriptions left as null pointers and the app ID
//! condition as a byte blob holding the NUL-terminated UTF-16 name.

use std::os::windows::process::CommandExt;
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use windows::Win32::Foundation::{CloseHandle, FWP_E_ALREADY_EXISTS, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0,
    FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0,
    FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderAdd0,
    FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
};
use windows::Win32::Security::Cryptography::{BCRYPT_SHA1_ALG_HANDLE, BCryptHash};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    OPEN_EXISTING,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HRESULT, HSTRING, PCWSTR, PWSTR};

use crate::paths;

/// Reports what ABA currently enforces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Status {
    pub isolated: bool,
    pub rules: usize,
}

const PROVIDER_ID: GUID = GUID::from_values(
    0x7a3c2f1e,
    0x5b1d,
    0x4c8e,
    [0x9f, 0x2a, 0x46, 0xb1, 0xd0, 0xc3, 0xe9, 0xa1],
);
const SUBLAYER_ID: GUID = GUID::from_values(
    0x7a3c2f1e,
    0x5b1d,
    0x4c8e,
    [0x9f, 0x2a, 0x46, 0xb1, 0xd0, 0xc3, 0xe9, 0xa2],
);

/// Connect layers, then accept layers, with the names `wf.LayerID.String()`
/// gives them: the names are hashed into the rule IDs, so they must not change.
const ALL_LAYERS: [(GUID, &str); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "ALE_AUTH_CONNECT_V4"),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "ALE_AUTH_CONNECT_V6"),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        "ALE_AUTH_RECV_ACCEPT_V4",
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        "ALE_AUTH_RECV_ACCEPT_V6",
    ),
];

// Weights inside our sublayer: the highest matching rule wins.
const W_BLOCK_ALL: u64 = 0;
const W_BLOCK_PROGRAM: u64 = 5;
const W_PERMIT_LOOP: u64 = 10;
const W_PERMIT_SELF: u64 = 20;

/// A name-based (version 5 style) GUID from SHA-1 of `"aba/" + parts joined by "/"`.
fn rule_id(parts: &[&str]) -> GUID {
    let input = format!("aba/{}", parts.join("/"));
    let mut h = [0u8; 20];
    // SAFETY: SHA-1 pseudo-handle (Windows 10+) and valid slices.
    let st = unsafe { BCryptHash(BCRYPT_SHA1_ALG_HANDLE, None, input.as_bytes(), &mut h) };
    assert!(st.is_ok(), "BCryptHash(SHA1): {st:?}");
    guid_from_sha1(&h)
}

fn guid_from_sha1(h: &[u8; 20]) -> GUID {
    GUID::from_values(
        u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
        u16::from_be_bytes([h[4], h[5]]),
        u16::from_be_bytes([h[6], h[7]]) & 0x0fff | 0x5000, // name-based GUID
        [
            h[8] & 0x3f | 0x80,
            h[9],
            h[10],
            h[11],
            h[12],
            h[13],
            h[14],
            h[15],
        ],
    )
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A wide string pointer, or null for "" (what wf's toUint16 does).
fn pwstr(w: &mut [u16]) -> PWSTR {
    if w.len() <= 1 {
        PWSTR::null()
    } else {
        PWSTR(w.as_mut_ptr())
    }
}

fn check(code: u32) -> windows::core::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(HRESULT(code as i32).into())
    }
}

fn already_exists(code: u32) -> bool {
    HRESULT(code as i32) == FWP_E_ALREADY_EXISTS
}

/// An open WFP engine handle, closed on drop.
struct Session(HANDLE);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// wf.New: a non-dynamic session (objects outlive it), default transaction timeout.
fn new_session(name: &str, description: &str) -> windows::core::Result<Session> {
    let (mut n, mut d) = (wide(name), wide(description));
    let s0 = FWPM_SESSION0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut n),
            description: pwstr(&mut d),
        },
        ..Default::default()
    };
    let mut h = HANDLE::default();
    // SAFETY: s0 and its strings live across the call.
    check(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&s0), &mut h) })?;
    Ok(Session(h))
}

fn open() -> Result<Session> {
    let s = new_session("A Better Antivirus", "A Better Antivirus network response")
        .context("open Windows Filtering Platform")?;
    ensure_base(&s)?;
    Ok(s)
}

/// Adds the provider and sublayer unless they are there. Go enumerates first;
/// adding and taking "already exists" as success leaves the same state.
fn ensure_base(s: &Session) -> Result<()> {
    let (mut name, mut desc) = (
        wide("A Better Antivirus"),
        wide("A Better Antivirus bait response"),
    );
    let mut provider_key = PROVIDER_ID;
    let p0 = FWPM_PROVIDER0 {
        providerKey: PROVIDER_ID,
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: pwstr(&mut desc),
        },
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        ..Default::default()
    };
    // SAFETY: p0 and its strings live across the call.
    let code = unsafe { FwpmProviderAdd0(s.0, &p0, None) };
    if !already_exists(code) {
        check(code).context("add WFP provider")?;
    }
    let sl0 = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_ID,
        displayData: p0.displayData,
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider_key,
        weight: 0xffff,
        ..Default::default()
    };
    // SAFETY: sl0, its strings and provider_key live across the call.
    let code = unsafe { FwpmSubLayerAdd0(s.0, &sl0, None) };
    if !already_exists(code) {
        check(code).context("add WFP sublayer")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
enum Cond {
    /// FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK.
    Loopback,
    /// FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, the app ID.
    AppId(String),
}

#[derive(Debug, Clone)]
struct Rule {
    id: GUID,
    name: String,
    layer: GUID,
    weight: u64,
    action: FWP_ACTION_TYPE,
    cond: Option<Cond>,
}

/// Builds the FWPM_FILTER0 wf's toFilter0 makes for r, in our provider and
/// sublayer and persistent (what Go's addRules sets), and hands it to f.
fn with_filter0<R>(r: &Rule, f: impl FnOnce(&FWPM_FILTER0) -> R) -> R {
    let mut name = wide(&r.name);
    let mut provider_key = PROVIDER_ID;
    let mut weight = r.weight;
    let mut app_id: Vec<u16> = match &r.cond {
        Some(Cond::AppId(a)) => wide(a),
        _ => Vec::new(),
    };
    let mut blob = FWP_BYTE_BLOB {
        size: (app_id.len() * 2) as u32,
        data: app_id.as_mut_ptr().cast(),
    };
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = match &r.cond {
        None => Vec::new(),
        Some(Cond::Loopback) => vec![FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        }],
        Some(Cond::AppId(_)) => vec![FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &mut blob,
                },
            },
        }],
    };
    let f0 = FWPM_FILTER0 {
        filterKey: r.id,
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: PWSTR::null(),
        },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        providerKey: &mut provider_key,
        layerKey: r.layer,
        subLayerKey: SUBLAYER_ID,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        },
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: r.action,
            ..Default::default()
        },
        ..Default::default()
    };
    f(&f0)
}

fn add_rules(s: &Session, rules: &[Rule]) -> Result<()> {
    for r in rules {
        // SAFETY: the filter and everything it points to live across the call.
        let code = with_filter0(r, |f0| unsafe { FwpmFilterAdd0(s.0, f0, None, None) });
        if !already_exists(code) {
            check(code).with_context(|| format!("add rule {:?}", r.name))?;
        }
    }
    Ok(())
}

fn delete_rules(s: &Session, ids: &[GUID]) {
    for id in ids {
        // SAFETY: plain call; not-found is fine.
        unsafe { FwpmFilterDeleteByKey0(s.0, id) };
    }
}

fn isolation_rule_ids() -> Vec<GUID> {
    ALL_LAYERS
        .iter()
        .flat_map(|(_, l)| {
            [
                rule_id(&["isolate", l, "block"]),
                rule_id(&["isolate", l, "loopback"]),
                rule_id(&["isolate", l, "self"]),
            ]
        })
        .collect()
}

fn isolation_rules(app_id: &str) -> Vec<Rule> {
    // Permits go in before the blocks so ABA itself is never cut off, even briefly.
    let mut permits = Vec::new();
    let mut blocks = Vec::new();
    for (layer, l) in ALL_LAYERS {
        permits.push(Rule {
            id: rule_id(&["isolate", l, "loopback"]),
            name: "ABA: isolate (allow loopback)".into(),
            layer,
            weight: W_PERMIT_LOOP,
            action: FWP_ACTION_PERMIT,
            cond: Some(Cond::Loopback),
        });
        permits.push(Rule {
            id: rule_id(&["isolate", l, "self"]),
            name: "ABA: isolate (allow ABA alerts)".into(),
            layer,
            weight: W_PERMIT_SELF,
            action: FWP_ACTION_PERMIT,
            cond: Some(Cond::AppId(app_id.into())),
        });
        blocks.push(Rule {
            id: rule_id(&["isolate", l, "block"]),
            name: "ABA: isolate (block all)".into(),
            layer,
            weight: W_BLOCK_ALL,
            action: FWP_ACTION_BLOCK,
            cond: None,
        });
    }
    permits.extend(blocks);
    permits
}

/// Blocks all inbound and outbound connections except loopback and
/// `self_exe` (ABA's service, so phone alerts still get out).
pub fn isolate(self_exe: &str) -> Result<()> {
    let s = open()?;
    let app_id = app_id_for(self_exe).with_context(|| format!("app id for {self_exe}"))?;
    add_rules(&s, &isolation_rules(&app_id))
}

/// Removes isolation.
pub fn unisolate() -> Result<()> {
    let s = open()?;
    delete_rules(&s, &isolation_rule_ids());
    Ok(())
}

fn program_rule_ids(path: &str) -> Vec<GUID> {
    let k = paths::key(path);
    ALL_LAYERS
        .iter()
        .map(|(_, l)| rule_id(&["block", &k, l]))
        .collect()
}

fn program_rules(path: &str, app_id: &str) -> Vec<Rule> {
    ALL_LAYERS
        .iter()
        .zip(program_rule_ids(path))
        .map(|(&(layer, _), id)| Rule {
            id,
            name: format!("ABA: block {path}"),
            layer,
            weight: W_BLOCK_PROGRAM,
            action: FWP_ACTION_BLOCK,
            cond: Some(Cond::AppId(app_id.into())),
        })
        .collect()
}

/// Blocks all network traffic of one executable.
pub fn block_program(path: &str) -> Result<()> {
    let s = open()?;
    let app_id = app_id_for(path).with_context(|| format!("app id for {path}"))?;
    add_rules(&s, &program_rules(path, &app_id))
}

/// Removes a program block.
pub fn unblock_program(path: &str) -> Result<()> {
    let s = open()?;
    delete_rules(&s, &program_rule_ids(path));
    Ok(())
}

/// Calls f with each filter's key, provider key and action, for every filter
/// on the system. Only those three fields are read, so third-party rules of
/// any shape are fine (Go recovers from a panic in wf's full parse instead).
fn for_each_filter(
    s: &Session,
    mut f: impl FnMut(GUID, Option<GUID>, FWP_ACTION_TYPE),
) -> windows::core::Result<()> {
    let mut en = HANDLE::default();
    // SAFETY: plain calls; the enum handle is destroyed and every page freed.
    unsafe {
        check(FwpmFilterCreateEnumHandle0(s.0, None, &mut en))?;
        let res = (|| loop {
            let mut array: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut num = 0u32;
            check(FwpmFilterEnum0(s.0, en, 100, &mut array, &mut num))?;
            if num == 0 {
                return Ok(());
            }
            for &p in std::slice::from_raw_parts(array, num as usize) {
                let fl = &*p;
                f(
                    fl.filterKey,
                    fl.providerKey.as_ref().copied(),
                    fl.action.r#type,
                );
            }
            FwpmFreeMemory0(&mut array as *mut _ as *mut *mut core::ffi::c_void);
        })();
        FwpmFilterDestroyEnumHandle0(s.0, en);
        res
    }
}

pub fn get_status() -> Result<Status> {
    let s = new_session("ABA status", "")?;
    let iso = isolation_rule_ids();
    let mut st = Status::default();
    for_each_filter(&s, |id, provider, action| {
        if provider != Some(PROVIDER_ID) {
            return;
        }
        st.rules += 1;
        if iso.contains(&id) && action == FWP_ACTION_BLOCK {
            st.isolated = true;
        }
    })
    .context("reading firewall rules")?;
    Ok(st)
}

/// Deletes every ABA rule, the sublayer and the provider (uninstall).
pub fn remove_all() -> Result<()> {
    let s = new_session("ABA uninstall", "")?;
    let mut ours = Vec::new();
    for_each_filter(&s, |id, provider, _| {
        if provider == Some(PROVIDER_ID) {
            ours.push(id);
        }
    })?;
    delete_rules(&s, &ours);
    // SAFETY: plain calls; errors ignored as in Go.
    unsafe {
        FwpmSubLayerDeleteByKey0(s.0, &SUBLAYER_ID);
        FwpmProviderDeleteByKey0(s.0, &PROVIDER_ID);
    }
    Ok(())
}

// ---- Fallback: disable adapters ----

/// Turns off every enabled network adapter and returns their names. The names
/// come back even with an error (Go returns both), so the caller can turn
/// back on whatever may have gone off.
pub fn disable_adapters() -> (Vec<String>, Result<()>) {
    let out = match powershell(
        "Get-NetAdapter | Where-Object Status -ne 'Disabled' | ForEach-Object { $_.Name }",
    ) {
        Ok(o) => o,
        Err(e) => return (Vec::new(), Err(e)),
    };
    let names: Vec<String> = out
        .trim()
        .split('\n')
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return (names, Ok(()));
    }
    let res = powershell(
        "Get-NetAdapter | Where-Object Status -ne 'Disabled' | Disable-NetAdapter -Confirm:$false",
    );
    (names, res.map(|_| ()))
}

/// Turns the named adapters back on.
pub fn enable_adapters(names: &[String]) -> Result<()> {
    let mut first_err = None;
    for n in names {
        let q = n.replace('\'', "''");
        if let Err(e) = powershell(&format!("Enable-NetAdapter -Name '{q}' -Confirm:$false"))
            && first_err.is_none()
        {
            first_err = Some(anyhow!("{n}: {e:#}"));
        }
    }
    first_err.map_or(Ok(()), Err)
}

fn powershell(script: &str) -> Result<String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    // CombinedOutput in Go: stdout then stderr (shortcut: not interleaved).
    let mut b = String::from_utf8_lossy(&out.stdout).into_owned();
    b.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return Err(anyhow!("{}: {}", out.status, b.trim()));
    }
    Ok(b)
}

/// Asks GetFinalPathNameByHandle for the kernel's name of the volume
/// (\device\harddiskvolume3) instead of a drive letter.
const VOLUME_NAME_NT: GETFINALPATHNAMEBYHANDLE_FLAGS = GETFINALPATHNAMEBYHANDLE_FLAGS(0x2);

/// Returns WFP's application ID for an executable: the program's full path as
/// the kernel names it (\device\harddiskvolume3\users\...), in lower case.
/// That is the name WFP gives a program when it connects, and what a rule's
/// app ID condition is compared with, byte for byte.
///
/// Windows has a helper that makes this name, but ABA makes it itself, from
/// the file's final path (GetFinalPathNameByHandle). The helper is the call
/// EDR-blinding tools such as EDRSilencer are built around, and antivirus
/// heuristics flag a program that uses it next to the rest of WFP as one of
/// them (Kaspersky did, on ABA 0.10.0). The result is the same name: the
/// netguard tests compare the two on every Windows test run. The final path
/// also follows 8.3 short names (C:\Users\RUNNER~1\...), links and junctions
/// to the file itself, which is what the running program's name is.
fn app_id_for(exe: &str) -> windows::core::Result<String> {
    // SAFETY: opened only to ask its name: no read, no write, and never in the
    // way of anyone else's use of it. The handle is closed before returning.
    unsafe {
        let h = CreateFileW(
            &HSTRING::from(paths::long(exe)),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )?;
        let mut buf = vec![0u16; 512];
        let res = loop {
            let n = GetFinalPathNameByHandleW(h, &mut buf, VOLUME_NAME_NT) as usize;
            if n == 0 {
                break Err(windows::core::Error::from_thread());
            }
            if n < buf.len() {
                break Ok(String::from_utf16_lossy(&buf[..n]).to_lowercase());
            }
            buf = vec![0u16; n + 1];
        };
        let _ = CloseHandle(h);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmGetAppIdFromFileName0;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;

    /// Windows' own helper for a program's WFP app ID, which ABA doesn't ship
    /// (see app_id_for). Only the tests call it, to check that ABA's name for a
    /// program is the one WFP itself uses. It computes a name; it opens no WFP
    /// session and reads or changes no filter.
    fn windows_app_id(file: &str) -> String {
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: blob is freed with FwpmFreeMemory0 after copying it out.
        unsafe {
            let r = FwpmGetAppIdFromFileName0(&HSTRING::from(file), &mut blob);
            assert_eq!(r, 0, "FwpmGetAppIdFromFileName0({file})");
            let b = &*blob;
            let s = std::slice::from_raw_parts(b.data as *const u16, b.size as usize / 2);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            let out = String::from_utf16_lossy(&s[..end]);
            FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void);
            out
        }
    }

    #[test]
    fn app_id_is_windows_own() {
        let self_exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let root = std::env::var("SystemRoot").unwrap();
        let mut files = vec![
            self_exe.clone(),
            paths::join(&[&root, r"System32\svchost.exe"]),
            paths::join(&[&root, "explorer.exe"]),
        ];
        // The same program by its 8.3 short name, where the drive keeps those.
        let mut buf = vec![0u16; 1024];
        // SAFETY: buffer valid for its length.
        let n = unsafe { GetShortPathNameW(&HSTRING::from(self_exe.as_str()), Some(&mut buf)) };
        if n > 0 && (n as usize) < buf.len() {
            files.push(String::from_utf16_lossy(&buf[..n as usize]));
        }
        for f in &files {
            let got = app_id_for(f).unwrap_or_else(|e| panic!("app_id_for({f}): {e}"));
            // What ABA asked Windows for before: its helper, given the long
            // name (handed a short name it keeps it, and WFP never matches).
            let want = windows_app_id(&paths::long(f));
            assert_eq!(got, want, "app_id_for({f}) vs Windows' own");
        }
    }

    #[test]
    fn app_id_missing_file() {
        let dir = std::env::temp_dir().join(format!("aba-netguard-{}", std::process::id()));
        let f = dir.join("gone.exe");
        assert!(app_id_for(&f.to_string_lossy()).is_err());
    }

    #[test]
    fn rule_id_is_name_based_sha1() {
        // printf 'aba/isolate/ALE_AUTH_CONNECT_V4/block' | sha1sum
        //   = d19e0ab7a11b0536049749bcc15b42d6732dc2e8
        assert_eq!(
            format!(
                "{:?}",
                rule_id(&["isolate", "ALE_AUTH_CONNECT_V4", "block"])
            ),
            "D19E0AB7-A11B-5536-8497-49BCC15B42D6"
        );
    }

    #[test]
    fn guids_and_layers() {
        assert_eq!(
            format!("{PROVIDER_ID:?}"),
            "7A3C2F1E-5B1D-4C8E-9F2A-46B1D0C3E9A1"
        );
        assert_eq!(
            format!("{SUBLAYER_ID:?}"),
            "7A3C2F1E-5B1D-4C8E-9F2A-46B1D0C3E9A2"
        );
        assert_eq!(isolation_rule_ids().len(), 12);
        assert_eq!(
            ALL_LAYERS[2].0,
            GUID::from_u128(0xe1cd9fe7_f4b5_4273_96c0_592e487b8650)
        );
    }

    #[test]
    fn isolation_permits_before_blocks() {
        let rules = isolation_rules(r"\device\harddiskvolume3\aba.exe");
        assert_eq!(rules.len(), 12);
        assert!(rules[..8].iter().all(|r| r.action == FWP_ACTION_PERMIT));
        assert!(
            rules[8..].iter().all(|r| r.action == FWP_ACTION_BLOCK
                && r.weight == W_BLOCK_ALL
                && r.cond.is_none())
        );
        let mut ids: Vec<_> = rules.iter().map(|r| r.id).collect();
        ids.sort_by_key(|g| g.to_u128());
        let mut want = isolation_rule_ids();
        want.sort_by_key(|g| g.to_u128());
        assert_eq!(ids, want);
    }

    #[test]
    fn filter0_layout() {
        let rule = &isolation_rules(r"\device\x\a.exe")[1]; // allow self, connect v4
        with_filter0(rule, |f| unsafe {
            assert_eq!(f.flags, FWPM_FILTER_FLAG_PERSISTENT);
            assert_eq!(*f.providerKey, PROVIDER_ID);
            assert_eq!(f.subLayerKey, SUBLAYER_ID);
            assert_eq!(f.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
            assert!(f.displayData.description.is_null());
            assert_eq!(
                f.displayData.name.to_string().unwrap(),
                "ABA: isolate (allow ABA alerts)"
            );
            assert_eq!(f.weight.r#type, FWP_UINT64);
            assert_eq!(*f.weight.Anonymous.uint64, W_PERMIT_SELF);
            assert_eq!(f.action.r#type, FWP_ACTION_PERMIT);
            assert_eq!(f.numFilterConditions, 1);
            let c = &*f.filterCondition;
            assert_eq!(c.fieldKey, FWPM_CONDITION_ALE_APP_ID);
            assert_eq!(c.matchType, FWP_MATCH_EQUAL);
            assert_eq!(c.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
            let b = &*c.conditionValue.Anonymous.byteBlob;
            // UTF-16 with its NUL, as wf's toBytesFromString.
            assert_eq!(b.size as usize, (r"\device\x\a.exe".len() + 1) * 2);
            let s = std::slice::from_raw_parts(b.data as *const u16, b.size as usize / 2);
            assert_eq!(s.last(), Some(&0));
        });
        let loop_rule = &isolation_rules("x")[0];
        with_filter0(loop_rule, |f| unsafe {
            let c = &*f.filterCondition;
            assert_eq!(c.fieldKey, FWPM_CONDITION_FLAGS);
            assert_eq!(c.matchType, FWP_MATCH_FLAGS_ALL_SET);
            assert_eq!(c.conditionValue.r#type, FWP_UINT32);
            assert_eq!(c.conditionValue.Anonymous.uint32, 1);
        });
        let block = &isolation_rules("x")[8];
        with_filter0(block, |f| {
            assert_eq!(f.numFilterConditions, 0);
            assert!(f.filterCondition.is_null());
        });
    }

    #[test]
    fn program_rules_per_layer() {
        let r = program_rules(r"C:\x\evil.exe", "id");
        assert_eq!(r.len(), 4);
        assert_eq!(
            r[0].id,
            rule_id(&[
                "block",
                &paths::key(r"C:\x\evil.exe"),
                "ALE_AUTH_CONNECT_V4"
            ])
        );
        assert!(
            r.iter()
                .all(|x| x.weight == W_BLOCK_PROGRAM && x.action == FWP_ACTION_BLOCK)
        );
        assert_eq!(r[0].name, r"ABA: block C:\x\evil.exe");
    }

    #[test]
    #[ignore = "VM only"]
    fn isolate_status_unisolate() {
        let self_exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        isolate(&self_exe).unwrap();
        assert!(get_status().unwrap().isolated);
        unisolate().unwrap();
        assert!(!get_status().unwrap().isolated);
        remove_all().unwrap();
    }
}
