//! How Windows is pointed at NetShield, and back: one NRPT rule for "." (every
//! name) whose DNS servers are NetShield's address and then the PC's own
//! servers, written volatile so that a restart of Windows removes it even if
//! ABA can't. Plus reading the PC's DNS servers off its network adapters.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
    REG_MULTI_SZ, REG_OPTION_VOLATILE, RegCreateKeyExW,
};
use windows::core::HSTRING;

use super::{DomainServers, SELF_ADDR, Upstreams, names::valid_name};
use crate::regkey::{Key, encode_multi_sz, not_exist};

const GP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
const POLICY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// NetShield's rule: "NETSHIELD" in hex, rule 1.
pub const RULE_NAME: &str = "{ABA0A0A0-4E45-5453-4849-454C44000001}";
const RULE_PREFIX: &str = "{ABA0A0A0-";
const COMMENT: &str = "A Better Antivirus: NetShield. Sends DNS lookups to ABA's filter on this PC, then to this PC's own DNS servers. Removed by `aba netshield off` and `aba uninstall`, and by every restart of Windows.";
const DISPLAY_NAME: &str = "A Better Antivirus NetShield";

const MSG_GP: &str = "this PC's DNS rules come from Group Policy (a company or school manages it), so NetShield leaves its DNS alone";
const MSG_VPN: &str = "another program (a VPN, as a rule) already sends every DNS lookup to its own server, so NetShield stands back while it does";
const MSG_KILL: &str = "a VPN's kill switch lets DNS reach only the VPN's own server (WireGuard's \"Block untunneled traffic\", OpenVPN's block-outside-dns), so NetShield stands back while the VPN is connected";
const MSG_BLOCKED: &str = "questions to its own address on this PC don't get through: a VPN's kill switch (WireGuard's \"Block untunneled traffic\", OpenVPN's block-outside-dns) or a firewall blocks them, so NetShield stands back while it does";

/// Whether Windows' DNS client was told to reread its rules at least once
/// since the service started.
static REFRESHED: AtomicBool = AtomicBool::new(false);

/// The rule's DNS servers: NetShield, then at most 4 of the PC's own.
pub fn rule_servers(servers: &[IpAddr]) -> String {
    let mut list = vec![SELF_ADDR.to_string()];
    for a in servers {
        if list.len() > 4 {
            break;
        }
        let a = a.to_canonical();
        if let IpAddr::V6(v6) = a
            && v6.is_unicast_link_local()
        {
            continue; // guess: Go skips an address with a zone; a link-local one is what carries one
        }
        let s = a.to_string();
        if s == SELF_ADDR || list.contains(&s) {
            continue;
        }
        list.push(s);
    }
    list.join(";")
}

fn create_volatile(parent: &Key, name: &str) -> windows::core::Result<Key> {
    let mut k = HKEY::default();
    // SAFETY: k is a valid out pointer.
    let r = unsafe {
        RegCreateKeyExW(
            parent.0,
            &HSTRING::from(name),
            None,
            None,
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,
            None,
            &mut k,
            None,
        )
    };
    if r != ERROR_SUCCESS {
        return Err(r.into());
    }
    Ok(Key(k))
}

/// engage writes NetShield's rule (each value only if it differs) and tells
/// Windows; changed reports whether anything was written.
pub fn engage(servers: &[IpAddr]) -> anyhow::Result<bool> {
    let joined = rule_servers(servers);
    let parent = Key::create(HKEY_LOCAL_MACHINE, POLICY)
        .map_err(|e| anyhow!("NetShield's DNS rule: {e:#}"))?;
    let k =
        create_volatile(&parent, RULE_NAME).map_err(|e| anyhow!("NetShield's DNS rule: {e}"))?;
    let mut changed = false;
    let mut errs: Vec<String> = Vec::new();
    if k.get_strings("Name").as_deref() != Some(&[".".to_string()][..]) {
        changed = true;
        let r = encode_multi_sz(&[".".to_string()]).and_then(|b| k.set("Name", REG_MULTI_SZ, &b));
        if let Err(e) = r {
            errs.push(format!("{e:#}"));
        }
    }
    let strings = [
        ("GenericDNSServers", joined.as_str()),
        ("ConfigOptions", ""),
        ("Version", ""),
        ("IPSECCARestriction", ""),
        ("Comment", COMMENT),
        ("DisplayName", DISPLAY_NAME),
    ];
    for (name, want) in strings {
        let r = match name {
            "ConfigOptions" | "Version" => {
                let want = if name == "Version" { 2 } else { 8 };
                if k.get_int(name) == Some(want) {
                    continue;
                }
                k.set_dword(name, want as u32)
            }
            _ => {
                if k.get_string(name).as_deref() == Some(want) {
                    continue;
                }
                k.set_string(name, want)
            }
        };
        changed = true;
        if let Err(e) = r {
            errs.push(e.to_string());
        }
    }
    if changed || !REFRESHED.load(Ordering::SeqCst) {
        crate::dnsclient::refresh(false);
        REFRESHED.store(true, Ordering::SeqCst);
    }
    if !errs.is_empty() {
        bail!("{}", errs.join("\n"));
    }
    Ok(changed)
}

/// disengage removes NetShield's rule; removed is false if there was none.
pub fn disengage() -> anyhow::Result<bool> {
    let k = match Key::open(HKEY_LOCAL_MACHINE, POLICY, KEY_ALL_ACCESS) {
        Ok(k) => k,
        Err(e) if not_exist(&e) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    match crate::regkey::delete_key(k.0, RULE_NAME) {
        Ok(()) => {}
        Err(e) if not_exist(&e) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    crate::dnsclient::refresh(false);
    Ok(true)
}

/// engaged reports whether NetShield's rule is there, and its DNS servers.
pub fn engaged() -> (bool, String) {
    match Key::open(
        HKEY_LOCAL_MACHINE,
        &format!(r"{POLICY}\{RULE_NAME}"),
        KEY_QUERY_VALUE,
    ) {
        Ok(k) => (true, k.get_string("GenericDNSServers").unwrap_or_default()),
        Err(_) => (false, String::new()),
    }
}

/// conflict says why NetShield must stand back ("" if it needn't): Group
/// Policy owns the DNS rules, another program's rule already takes every
/// name, or lookups to NetShield's own address don't get through.
pub fn conflict() -> String {
    if let Ok(k) = Key::open(HKEY_LOCAL_MACHINE, GP_POLICY, KEY_ENUMERATE_SUB_KEYS) {
        let names = k.sub_key_names().unwrap_or_default();
        if names
            .iter()
            .any(|n| !n.to_uppercase().starts_with(RULE_PREFIX))
        {
            return MSG_GP.into();
        }
    }
    let Ok(k) = Key::open(HKEY_LOCAL_MACHINE, POLICY, KEY_ENUMERATE_SUB_KEYS) else {
        return self_blocked_cached();
    };
    for n in k.sub_key_names().unwrap_or_default() {
        if n.to_uppercase().starts_with(RULE_PREFIX) {
            continue;
        }
        let Ok(sk) = Key::open(k.0, &n, KEY_QUERY_VALUE) else {
            continue;
        };
        if sk
            .get_strings("Name")
            .unwrap_or_default()
            .iter()
            .any(|s| s == ".")
        {
            return MSG_VPN.into();
        }
    }
    self_blocked_cached()
}

/// self_blocked asks NetShield's address twice; why it can't be reached, or "".
fn self_blocked(ask: impl Fn(SocketAddr, Duration) -> std::io::Result<()>) -> String {
    let at = SocketAddr::new(IpAddr::V4(super::SELF_IP), 53);
    let mut err = None;
    for _ in 0..2 {
        match ask(at, Duration::from_millis(400)) {
            Ok(()) => return String::new(),
            Err(e) => err = Some(e),
        }
    }
    if err.and_then(|e| e.raw_os_error()) == Some(10013) {
        MSG_KILL.into() // WSAEACCES
    } else {
        MSG_BLOCKED.into()
    }
}

fn self_blocked_cached() -> String {
    static CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);
    if let Some((at, r)) = &*CACHE.lock().unwrap_or_else(PoisonError::into_inner)
        && at.elapsed() < Duration::from_secs(2)
    {
        return r.clone();
    }
    let r = self_blocked(super::resolver::reach);
    *CACHE.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), r.clone()));
    r
}

windows::core::link!("iphlpapi.dll" "system" fn GetAdaptersAddresses(family: u32, flags: u32, reserved: *const c_void, addrs: *mut u8, size: *mut u32) -> u32);
windows::core::link!("iphlpapi.dll" "system" fn GetBestInterfaceEx(dest: *const u8, index: *mut u32) -> u32);

/// One network adapter that has DNS servers (Go: `winAdapter`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WinAdapter {
    pub index: u32,
    pub metric: u32,
    pub gateway: bool,
    pub servers: Vec<SocketAddr>,
    pub suffixes: Vec<String>,
}

// Offsets in IP_ADAPTER_ADDRESSES_LH and friends (x64); the port has no
// IpHelper bindings, so the structure is read as Go reads it, by layout.
const OFF_IFINDEX: usize = 4;
const OFF_NEXT: usize = 8;
const OFF_DNS_SERVER: usize = 48;
const OFF_DNS_SUFFIX: usize = 56;
const OFF_IFTYPE: usize = 100;
const OFF_OPER: usize = 104;
const OFF_V6IFINDEX: usize = 108;
const OFF_GATEWAY: usize = 208;
const OFF_V4METRIC: usize = 216;
const OFF_V6METRIC: usize = 220;
const OFF_FIRST_SUFFIX: usize = 440;

/// discover reads the PC's DNS servers off its network adapters that are up.
pub fn discover() -> anyhow::Result<Upstreams> {
    let mut size: u32 = 0x4000;
    let mut buf: Vec<u64>;
    let mut i = 0;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: buf holds size bytes, 8-aligned.
        let r = unsafe {
            GetAdaptersAddresses(
                0,
                0x86,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if r == 0 {
            break;
        }
        if r == 111 && i != 3 {
            i += 1;
            continue;
        }
        bail!(
            "reading the network adapters: {}",
            std::io::Error::from_raw_os_error(r as i32)
        );
    }
    // SAFETY: GetAdaptersAddresses filled buf with a linked list of
    // IP_ADAPTER_ADDRESSES_LH; every pointer followed points into it.
    let ads = unsafe { read_adapters(buf.as_ptr().cast()) };
    let mut best = 0u32;
    let mut sin = [0u8; 16];
    sin[0] = 2; // AF_INET
    sin[4..8].copy_from_slice(&[8, 8, 8, 8]);
    // SAFETY: sin is a sockaddr_in.
    if unsafe { GetBestInterfaceEx(sin.as_ptr(), &mut best) } != 0 {
        best = 0;
    }
    Ok(windows_upstreams(&ads, best))
}

unsafe fn rd<T: Copy>(p: *const u8, off: usize) -> T {
    // SAFETY: the caller's pointer is valid for the read.
    unsafe { std::ptr::read_unaligned(p.add(off).cast::<T>()) }
}

unsafe fn wide(p: *const u16, max: usize) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    // SAFETY: a NUL-terminated wide string, at most max long.
    while n < max && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: as above.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

unsafe fn read_adapters(mut aa: *const u8) -> Vec<WinAdapter> {
    let mut ads = Vec::new();
    // SAFETY: see discover.
    unsafe {
        while !aa.is_null() {
            let next: *const u8 = rd(aa, OFF_NEXT);
            let oper: u32 = rd(aa, OFF_OPER);
            let iftype: u32 = rd(aa, OFF_IFTYPE);
            if oper != 1 || iftype == 24 {
                aa = next;
                continue;
            }
            let v4m: u32 = rd(aa, OFF_V4METRIC);
            let v6m: u32 = rd(aa, OFF_V6METRIC);
            let gw: *const u8 = rd(aa, OFF_GATEWAY);
            let mut w = WinAdapter {
                index: rd(aa, OFF_IFINDEX),
                metric: v4m,
                gateway: !gw.is_null(),
                ..Default::default()
            };
            if v4m == 0 || (v6m != 0 && v6m < v4m) {
                w.metric = v6m;
            }
            let v6if: u32 = rd(aa, OFF_V6IFINDEX);
            let mut d: *const u8 = rd(aa, OFF_DNS_SERVER);
            while !d.is_null() {
                let sa: *const u8 = rd(d, 16);
                let n: i32 = rd(d, 24);
                d = rd(d, 8);
                if sa.is_null() {
                    continue;
                }
                let fam: u16 = rd(sa, 0);
                let ip = if n >= 16 && fam == 2 {
                    IpAddr::V4(Ipv4Addr::from(rd::<[u8; 4]>(sa, 4)))
                } else if n >= 28 && fam == 23 {
                    IpAddr::V6(Ipv6Addr::from(rd::<[u8; 16]>(sa, 8))).to_canonical()
                } else {
                    continue;
                };
                if let Some(s) = adapter_server(ip, v6if) {
                    w.servers.push(s);
                }
            }
            if !w.servers.is_empty() {
                let s = wide(rd(aa, OFF_DNS_SUFFIX), 1024);
                let s = s.trim_matches(['.', ' ']).to_lowercase();
                if valid_name(&s) || (!s.is_empty() && !s.contains('.')) {
                    w.suffixes.push(s);
                }
                let mut x: *const u8 = rd(aa, OFF_FIRST_SUFFIX);
                while !x.is_null() {
                    let t = wide(x.add(8).cast(), 256);
                    let t = t.trim_matches(['.', ' ']).to_lowercase();
                    x = rd(x, 0);
                    if t.is_empty() || w.suffixes.contains(&t) {
                        continue;
                    }
                    w.suffixes.push(t);
                }
                ads.push(w);
            }
            aa = next;
        }
    }
    ads
}

/// One DNS server of an adapter, port 53; None for the site-local defaults
/// (fec0:0:0:ffff::1-3). A link-local one gets the interface as its zone.
pub fn adapter_server(ip: IpAddr, v6_if_index: u32) -> Option<SocketAddr> {
    match ip {
        IpAddr::V6(v6) => {
            if v6.to_string().starts_with("fec0:0:0:ffff:") {
                return None;
            }
            let scope = if v6.is_unicast_link_local() {
                v6_if_index
            } else {
                0
            };
            Some(SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope)))
        }
        v4 => Some(SocketAddr::new(v4, 53)),
    }
}

fn link_local(s: &SocketAddr) -> bool {
    match s.ip() {
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
        IpAddr::V4(v4) => v4.is_link_local(),
    }
}

/// windows_upstreams orders the adapters by metric (a gateway first on a
/// tie): the default servers are the best one's (the adapter the internet goes
/// through) or everyone's in that order; each adapter's DNS suffixes go to its
/// own servers.
pub fn windows_upstreams(adapters: &[WinAdapter], best: u32) -> Upstreams {
    let mut as_ = adapters.to_vec();
    as_.sort_by(|a, b| a.metric.cmp(&b.metric).then(b.gateway.cmp(&a.gateway)));
    let mut u = Upstreams::default();
    for (i, a) in as_.iter().enumerate() {
        if i > 0 && best != 0 && as_[0].index == best {
            break;
        }
        let mut ss = a.servers.clone();
        ss.sort_by_key(link_local);
        for s in ss {
            if !u.default.contains(&s) {
                u.default.push(s);
            }
        }
    }
    for a in &as_ {
        for suf in &a.suffixes {
            u.by_domain.push(DomainServers {
                suffix: suf.clone(),
                servers: a.servers.clone(),
            });
        }
    }
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ad(index: u32, metric: u32, gw: bool, s: &[&str], suf: &[&str]) -> WinAdapter {
        WinAdapter {
            index,
            metric,
            gateway: gw,
            servers: s
                .iter()
                .map(|x| SocketAddr::new(x.parse().unwrap(), 53))
                .collect(),
            suffixes: suf.iter().map(|x| x.to_string()).collect(),
        }
    }

    #[test]
    fn best_adapter_wins() {
        let a = [
            ad(7, 25, false, &["10.0.0.1"], &["corp.example"]),
            ad(3, 25, true, &["192.168.1.1"], &[]),
        ];
        let u = windows_upstreams(&a, 3);
        assert_eq!(u.default, vec!["192.168.1.1:53".parse().unwrap()]);
        assert_eq!(u.by_domain.len(), 1);
        assert_eq!(u.by_domain[0].suffix, "corp.example");
        let u = windows_upstreams(&a, 0);
        assert_eq!(u.default.len(), 2);
    }

    #[test]
    fn rule_servers_skip_self_and_dupes() {
        let s: Vec<IpAddr> = [
            "1.1.1.1",
            "127.97.98.97",
            "1.1.1.1",
            "fe80::1",
            "9.9.9.9",
            "8.8.8.8",
            "8.8.4.4",
            "4.4.4.4",
        ]
        .iter()
        .map(|x| x.parse().unwrap())
        .collect();
        assert_eq!(
            rule_servers(&s),
            "127.97.98.97;1.1.1.1;9.9.9.9;8.8.8.8;8.8.4.4"
        );
    }

    #[test]
    fn site_local_defaults_are_dropped() {
        assert_eq!(adapter_server("fec0:0:0:ffff::1".parse().unwrap(), 4), None);
        let s = adapter_server("fe80::1".parse().unwrap(), 4).unwrap();
        assert!(matches!(s, SocketAddr::V6(v) if v.scope_id() == 4));
    }
}
