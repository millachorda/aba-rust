//! The redirect on Windows: Name Resolution Policy Table (NRPT) rules. Each
//! rule names DNS namespaces and the DNS server Windows must ask about them,
//! instead of the network's. The trap's rules send the pool names (and only
//! those) to its responder on ADDR. That's the mechanism VPNs and
//! DirectAccess use for their own names; unlike the hosts file, it's not
//! something Defender treats as a sign of malware, and it can't touch any
//! other name.
//!
//! Where: the local rule store, under the DNS Client service's parameters
//! (what Add-DnsClientNrptRule writes). Not the Group Policy store: when that
//! has any rule, Windows ignores the local store altogether, so a rule ABA
//! put there would switch off the split-DNS rules of a VPN or of Tailscale.
//! Only when Group Policy rules are already there (a company PC) does ABA
//! add its rules there too, or they'd be ignored.

use std::collections::HashSet;

use anyhow::{Context, anyhow, bail};
use windows::Win32::System::GroupPolicy::{RP_FORCE, RefreshPolicyEx};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, REG_DWORD,
    REG_MULTI_SZ, REG_SZ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
};
use windows::core::{s, w};

use super::{ADDR, namespaces, pools, valid_pool};
pub(crate) use crate::regkey::{Key, encode_multi_sz};
#[cfg(test)]
pub(crate) use crate::regkey::{decode_multi_sz, delete_key};
use crate::regkey::{not_exist, utf16z, win_err};

pub(crate) const NRPT_LOCAL: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// The trap's rules are named {ABA0A0A0-4D49-4E45-5254-5241500000NN}
/// ("MINERTRAP" in hex): anything else under those keys isn't ABA's.
const RULE_PREFIX: &str = "{ABA0A0A0-4D49-4E45-5254-524150";

/// Namespaces per rule: Windows takes many, but VPN software that writes
/// NRPT rules keeps each one short, and so does ABA.
pub(crate) const PER_RULE: usize = 50;

const RULE_COMMENT: &str = "A Better Antivirus: miner trap. Sends the names of crypto-mining pools to ABA's fake pool on this PC. Removed by `aba miners off` and `aba uninstall`.";

pub(crate) fn rule_name(i: usize) -> String {
    format!("{RULE_PREFIX}0000{:02X}}}", i + 1)
}

pub(crate) fn is_ours(key: &str) -> bool {
    key.to_uppercase().starts_with(RULE_PREFIX)
}

/// The namespaces, split into rules.
pub(crate) fn rules() -> Vec<Vec<String>> {
    namespaces()
        .chunks(PER_RULE)
        .map(<[String]>::to_vec)
        .collect()
}

/// Reports whether the trap works on this system.
pub fn supported() -> bool {
    true
}

/// Puts the redirect in place (or repairs it): it's idempotent, and tells
/// Windows only when something changed. Returns whether it changed anything.
pub fn apply() -> anyhow::Result<bool> {
    if pools().is_empty() {
        // Never "the redirect for no pools": that would take it away.
        bail!("no list of mining pools is loaded");
    }
    let rs = rules();
    let mut changed = apply_at(HKEY_LOCAL_MACHINE, NRPT_LOCAL, &rs, ADDR)?;
    let mut gp = false;
    if policy_rules_active(HKEY_LOCAL_MACHINE, NRPT_POLICY) {
        let c = apply_at(HKEY_LOCAL_MACHINE, NRPT_POLICY, &rs, ADDR)?;
        changed = changed || c;
        gp = c;
    } else if remove_at(HKEY_LOCAL_MACHINE, NRPT_POLICY).0 > 0 {
        changed = true; // the policy rules that made ABA's needed there are gone
    }
    if changed {
        refresh(gp);
    }
    Ok(changed)
}

/// Takes the redirect out: the pool names resolve normally again. Returns how
/// many rules it removed, and what went wrong (both, as in Go).
pub fn remove() -> (usize, anyhow::Result<()>) {
    let (n1, e1) = remove_at(HKEY_LOCAL_MACHINE, NRPT_LOCAL);
    let (n2, e2) = remove_at(HKEY_LOCAL_MACHINE, NRPT_POLICY);
    if n1 + n2 > 0 {
        refresh(n2 > 0);
    }
    (n1 + n2, join(e1.into_iter().chain(e2).collect()))
}

/// Counts the trap's rules in place (for `aba doctor`).
pub fn installed() -> anyhow::Result<usize> {
    let n = count_at(HKEY_LOCAL_MACHINE, NRPT_LOCAL)?;
    let m = count_at(HKEY_LOCAL_MACHINE, NRPT_POLICY).unwrap_or(0);
    Ok(n + m)
}

/// The pool names the rules in place send to the trap, read back from them.
/// While the list file is missing (an update from a version that had the
/// list built in, before the service has fetched the file), these are what
/// the trap answers for: the rules an earlier ABA wrote, in a part of the
/// registry only administrators can change.
pub fn installed_pools() -> Vec<String> {
    installed_at(HKEY_LOCAL_MACHINE, NRPT_LOCAL)
}

pub(crate) fn installed_at(root: HKEY, base: &str) -> Vec<String> {
    let Ok(k) = Key::open(root, base, KEY_ENUMERATE_SUB_KEYS) else {
        return Vec::new();
    };
    let mut subs = k.sub_key_names().unwrap_or_default();
    subs.sort(); // rule 01, 02...: the list's order
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in subs.iter().filter(|s| is_ours(s)) {
        let Ok(r) = Key::open(k.0, s, KEY_QUERY_VALUE) else {
            continue;
        };
        for n in r.get_strings("Name").unwrap_or_default() {
            let n = n.strip_prefix('.').unwrap_or(&n).to_lowercase();
            if valid_pool(&n) && seen.insert(n.clone()) {
                out.push(n);
            }
        }
    }
    out
}

/// How many rules [`apply`] puts in place.
pub fn expected() -> usize {
    rules().len()
}

pub(crate) fn apply_at(
    root: HKEY,
    base: &str,
    rs: &[Vec<String>],
    server: &str,
) -> anyhow::Result<bool> {
    let k = Key::create(root, base).with_context(|| format!("NRPT rules ({base})"))?;
    let mut changed = false;
    for (i, names) in rs.iter().enumerate() {
        let c = write_rule(&k, &rule_name(i), names, server)?;
        changed = changed || c;
    }
    // Rules from a longer list of old.
    let subs = k.sub_key_names()?;
    let keep: HashSet<String> = (0..rs.len()).map(|i| rule_name(i).to_uppercase()).collect();
    for s in subs {
        if is_ours(&s) && !keep.contains(&s.to_uppercase()) {
            k.delete_sub_key(&s)?;
            changed = true;
        }
    }
    Ok(changed)
}

/// Makes rule `name` hold exactly what it should, and says whether it had to
/// change anything.
fn write_rule(parent: &Key, name: &str, names: &[String], server: &str) -> anyhow::Result<bool> {
    let k = Key::create(parent.0, name)?;
    let mut changed = false;
    let mut str_value = |v: &str, want: &str| -> anyhow::Result<()> {
        if k.get_string(v).as_deref() == Some(want) {
            return Ok(());
        }
        changed = true;
        k.set(v, REG_SZ, &utf16z(want))
    };
    let errs = vec![
        str_value("GenericDNSServers", server),
        str_value("IPSECCARestriction", ""),
        str_value("Comment", RULE_COMMENT),
        str_value("DisplayName", "A Better Antivirus miner trap"),
    ];
    let mut dword = |v: &str, want: u32| -> anyhow::Result<()> {
        if k.get_int(v) == Some(u64::from(want)) {
            return Ok(());
        }
        changed = true;
        k.set(v, REG_DWORD, &want.to_le_bytes())
    };
    let mut errs: Vec<anyhow::Error> = errs
        .into_iter()
        .chain([
            dword("ConfigOptions", 0x8), // use GenericDNSServers for these names
            dword("Version", 2),
        ])
        .filter_map(Result::err)
        .collect();
    if k.get_strings("Name").as_deref() != Some(names) {
        changed = true;
        if let Err(e) = encode_multi_sz(names).and_then(|b| k.set("Name", REG_MULTI_SZ, &b)) {
            errs.insert(0, e);
        }
    }
    join(errs)?;
    Ok(changed)
}

pub(crate) fn remove_at(root: HKEY, base: &str) -> (usize, Option<anyhow::Error>) {
    let k = match Key::open(root, base, KEY_ALL_ACCESS) {
        Ok(k) => k,
        Err(e) if not_exist(&e) => return (0, None),
        Err(e) => return (0, Some(win_err(e, base))),
    };
    let subs = match k.sub_key_names() {
        Ok(s) => s,
        Err(e) => return (0, Some(e)),
    };
    let mut n = 0;
    let mut errs = Vec::new();
    for s in subs.iter().filter(|s| is_ours(s)) {
        match k.delete_sub_key(s) {
            Ok(()) => n += 1,
            Err(e) => errs.push(e),
        }
    }
    (n, join(errs).err())
}

pub(crate) fn count_at(root: HKEY, base: &str) -> anyhow::Result<usize> {
    let k = match Key::open(root, base, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE) {
        Ok(k) => k,
        Err(e) if not_exist(&e) => return Ok(0),
        Err(e) => return Err(win_err(e, base)),
    };
    Ok(k.sub_key_names()?.iter().filter(|s| is_ours(s)).count())
}

/// Group Policy has NRPT rules of its own here.
pub(crate) fn policy_rules_active(root: HKEY, base: &str) -> bool {
    let Ok(k) = Key::open(root, base, KEY_ENUMERATE_SUB_KEYS) else {
        return false;
    };
    k.sub_key_names()
        .unwrap_or_default()
        .iter()
        .any(|s| !is_ours(s))
}

/// Has the DNS Client service read its rules again, and forget the answers
/// it has cached: the change applies at once, not when they expire.
fn refresh(policy: bool) {
    // SAFETY: plain Win32 calls; every handle opened here is closed here.
    unsafe {
        if let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) {
            if let Ok(h) = OpenServiceW(scm, w!("Dnscache"), SERVICE_PAUSE_CONTINUE) {
                let mut st = SERVICE_STATUS::default();
                let _ = ControlService(h, SERVICE_CONTROL_PARAMCHANGE, &mut st);
                let _ = CloseServiceHandle(h);
            }
            let _ = CloseServiceHandle(scm);
        }
        if policy {
            let _ = RefreshPolicyEx(true, RP_FORCE); // the machine's policy
        }
        // Not in the SDK headers: looked up at run time, as Go does.
        if let Ok(dll) = LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
            && let Some(p) = GetProcAddress(dll, s!("DnsFlushResolverCache"))
        {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(p);
            flush();
        }
    }
}

fn join(errs: Vec<anyhow::Error>) -> anyhow::Result<()> {
    if errs.is_empty() {
        return Ok(());
    }
    Err(anyhow!(
        errs.iter()
            .map(|e| format!("{e:#}"))
            .collect::<Vec<_>>()
            .join("\n")
    ))
}
