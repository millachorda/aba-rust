//! NetShield (Go: internal/netshield): a DNS filter on this PC. Windows is
//! told to send every lookup to 127.97.98.97 (one NRPT rule, see
//! engage_windows); names on the switched-on block lists get 0.0.0.0, the
//! rest go on to the PC's own DNS servers.
//!
//! Files, all under %ProgramData%\FileAccessMonitor\netshield:
//! - lists\<source id>.bin: a list's hashes (see list::encode_list)
//! - lists.json: what was downloaded when (list::Index), indented JSON
//! - stats.json: today's counts and the recent blocks (stats::StatsView)
//! - forget-recent: there while the service is still to forget the recent blocks

pub mod catalog;
pub mod engage_windows;
pub mod list;
pub mod names;
pub mod resolver;
pub mod server;
pub mod stats;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Local};

pub use catalog::{Category, Source, categories, category_by_id, category_of_source, sources};
pub use engage_windows::{conflict, discover, disengage, engage, engaged};
pub use list::{
    Index, REFUSED, Set, SourceState, due, have_list, lists_stamp, load_index, load_set,
    remove_lists, route_tlds, save_index, set_route_tlds, update,
};
pub use names::valid_name;
pub use resolver::{Resolver, protect, protected};
pub use server::Server;
pub use stats::{Block, Stats, StatsView, blocked_today};

/// NetShield's address (the miner trap's too).
pub const SELF_IP: Ipv4Addr = Ipv4Addr::new(127, 97, 98, 97);
pub const SELF_ADDR: &str = "127.97.98.97";
/// The name NetShield answers with its own address, to see lookups reach it.
pub const CHECK_NAME: &str = "netshield-check.aba.example";

/// The DNS servers of the names under one DNS suffix (a company network's).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DomainServers {
    pub suffix: String,
    pub servers: Vec<SocketAddr>,
}

/// Where lookups go on from NetShield.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Upstreams {
    pub default: Vec<SocketAddr>,
    pub by_domain: Vec<DomainServers>,
}

static DIR: Mutex<Option<String>> = Mutex::new(None);

/// NetShield's folder: %ProgramData%\FileAccessMonitor\netshield.
pub fn netshield_dir() -> String {
    if let Some(d) = DIR.lock().unwrap_or_else(PoisonError::into_inner).clone() {
        return d;
    }
    crate::paths::join(&[&crate::paths::data_dir(), "netshield"])
}

/// set_dir moves NetShield's folder (tests); None puts it back.
pub fn set_dir(d: Option<String>) {
    *DIR.lock().unwrap_or_else(PoisonError::into_inner) = d;
}

pub fn lists_dir() -> String {
    crate::paths::join(&[&netshield_dir(), "lists"])
}
pub fn list_file(id: &str) -> String {
    crate::paths::join(&[&lists_dir(), &format!("{id}.bin")])
}
pub fn index_file() -> String {
    crate::paths::join(&[&netshield_dir(), "lists.json"])
}
pub fn forget_file() -> String {
    crate::paths::join(&[&netshield_dir(), "forget-recent"])
}
pub fn stats_file() -> String {
    crate::paths::join(&[&netshield_dir(), "stats.json"])
}

/// load_stats reads stats.json (None if there's none or it's unreadable).
pub fn load_stats() -> Option<StatsView> {
    let b = std::fs::read(stats_file()).ok()?;
    serde_json::from_slice(&b).ok()
}

/// save_stats writes stats.json (compact, as Go's json.Marshal).
pub fn save_stats(v: &StatsView) -> anyhow::Result<()> {
    std::fs::create_dir_all(netshield_dir())?;
    let part = format!("{}.part", stats_file());
    std::fs::write(&part, stats::marshal_view(v)?)?;
    std::fs::rename(&part, stats_file())?;
    Ok(())
}

/// forget asks the service to forget the recent blocks (it removes the file
/// once done).
pub fn forget() -> anyhow::Result<()> {
    std::fs::create_dir_all(netshield_dir())?;
    std::fs::write(forget_file(), b"")?;
    Ok(())
}

fn short(s: &str) -> String {
    if s.len() <= 40 {
        return s.to_string();
    }
    let mut i = 40;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    format!("{}…", &s[..i])
}

/// A category name nobody knows (Go: `unknownCategory`).
#[derive(Debug)]
pub struct UnknownCategory(pub String);

impl std::fmt::Display for UnknownCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = categories().iter().map(|c| c.id).collect();
        write!(
            f,
            "no NetShield list called \"{}\" (there are: {})",
            short(&self.0),
            ids.join(", ")
        )
    }
}

impl std::error::Error for UnknownCategory {}

/// parse_categories reads what the user typed: off, on (the recommended
/// lists), all, or ids separated by commas. The result is in catalog order.
pub fn parse_categories(s: &str) -> Result<Vec<String>, UnknownCategory> {
    let s = s.trim().to_lowercase();
    let all = categories().iter();
    match s.as_str() {
        "" | "0" | "off" | "none" | "false" => return Ok(Vec::new()),
        "1" | "on" | "true" | "default" | "recommended" => {
            return Ok(all
                .filter(|c| c.recommended)
                .map(|c| c.id.to_string())
                .collect());
        }
        "all" => return Ok(all.map(|c| c.id.to_string()).collect()),
        _ => {}
    }
    let mut want = Vec::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if category_by_id(p).is_none() {
            return Err(UnknownCategory(p.to_string()));
        }
        want.push(p.to_string());
    }
    Ok(all
        .filter(|c| want.iter().any(|w| w == c.id))
        .map(|c| c.id.to_string())
        .collect())
}

/// parse_site reads a site's name off what the user typed (a URL, "*.x",
/// "host:port"...).
pub fn parse_site(s: &str) -> anyhow::Result<String> {
    let mut s = s.trim().to_lowercase();
    if let Some(i) = s.find("://") {
        s = s[i + 3..].to_string();
    }
    if let Some(j) = s.find(['/', '?', '#']) {
        s.truncate(j);
    }
    if let Some(k) = s.rfind(':')
        && !s[k..].contains('.')
    {
        s.truncate(k);
    }
    let s = s.strip_prefix("*.").unwrap_or(&s);
    let s = s.strip_suffix('.').unwrap_or(s);
    if valid_name(s) {
        return Ok(s.to_string());
    }
    anyhow::bail!("\"{}\" isn't a site's name (like example.com)", short(s))
}

/// paused reports whether the config pauses NetShield at now.
pub fn paused(ns: &crate::config::NetShield, now: DateTime<Local>) -> bool {
    ns.paused_until.is_some_and(|t| t > now)
}

/// allow adds site to the allowed ones; false if it was there.
pub fn allow(ns: &mut crate::config::NetShield, site: &str) -> anyhow::Result<bool> {
    let s = parse_site(site)?;
    if ns.allow.contains(&s) {
        return Ok(false);
    }
    ns.allow.push(s);
    Ok(true)
}

/// unallow removes site from the allowed ones; false if it wasn't there.
pub fn unallow(ns: &mut crate::config::NetShield, site: &str) -> anyhow::Result<bool> {
    let s = parse_site(site)?;
    let n = ns.allow.len();
    ns.allow.retain(|a| *a != s);
    Ok(ns.allow.len() != n)
}

/// The resolver's own address as an IpAddr.
pub fn self_ip() -> IpAddr {
    IpAddr::V4(SELF_IP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_parse() {
        assert_eq!(parse_categories(" Off ").unwrap(), Vec::<String>::new());
        assert_eq!(parse_categories("on").unwrap(), vec!["malware", "ads"]);
        assert_eq!(parse_categories("all").unwrap().len(), 8);
        assert_eq!(
            parse_categories("ads, malware,ads").unwrap(),
            vec!["malware", "ads"]
        );
        let e = parse_categories("ads,nope").unwrap_err().to_string();
        assert!(e.starts_with("no NetShield list called \"nope\" (there are: malware, ads,"));
    }

    #[test]
    fn sites_parse() {
        assert_eq!(
            parse_site("HTTPS://www.Example.com:443/path?x").unwrap(),
            "www.example.com"
        );
        assert_eq!(parse_site("*.example.org.").unwrap(), "example.org");
        assert_eq!(
            parse_site("not a site").unwrap_err().to_string(),
            "\"not a site\" isn't a site's name (like example.com)"
        );
    }

    #[test]
    fn allow_and_pause() {
        let mut ns = crate::config::NetShield::default();
        assert!(allow(&mut ns, "https://example.com/").unwrap());
        assert!(!allow(&mut ns, "example.com").unwrap());
        assert!(unallow(&mut ns, "example.com").unwrap());
        assert!(!unallow(&mut ns, "example.com").unwrap());
        let now = Local::now();
        assert!(!paused(&ns, now));
        ns.paused_until = Some(now + chrono::Duration::minutes(5));
        assert!(paused(&ns, now));
        assert!(!paused(&ns, now + chrono::Duration::minutes(6)));
    }

    #[test]
    fn files_in_a_test_dir() {
        let d = std::env::temp_dir().join(format!("aba-ns-test-{}", std::process::id()));
        set_dir(Some(d.to_string_lossy().into_owned()));
        list::save_list("hagezi-tif", &[3, 1 << 40]).unwrap();
        assert!(have_list("hagezi-tif"));
        let (set, missing) = load_set(&["malware".to_string()]);
        assert_eq!(set.len(), 2);
        assert_eq!(missing, vec!["hagezi-fake"]);
        assert!(lists_stamp(&["malware".to_string()]).starts_with("hagezi-tif 64 "));
        assert_eq!(netshield_dir(), d.to_string_lossy()); // remove_lists deletes this folder
        let mut v = Stats::new().snapshot();
        v.answered = 7;
        save_stats(&v).unwrap();
        assert_eq!(load_stats().unwrap().answered, 7);
        remove_lists().unwrap();
        assert!(!have_list("hagezi-tif"));
        set_dir(None);
    }
}
