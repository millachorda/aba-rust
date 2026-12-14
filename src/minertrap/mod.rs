//! The miner trap: a tripwire for hidden crypto miners (Go: `internal/minertrap`).
//!
//! A hidden miner has to reach a mining pool to be paid, and nearly all of
//! them reach one of a few dozen public pools, by name. With the trap on,
//! those names (and only those) lead to a fake pool on this PC:
//!
//!   - On Windows, a Name Resolution Policy Table rule (`nrpt_windows.rs`) sends
//!     lookups of the pool names to a small DNS responder (`dns.rs`) that ABA's
//!     service runs on [`ADDR`], a loopback address nothing else uses. It answers
//!     with `ADDR` itself, and only for the names in [`pools`]. The names are data,
//!     not code: the list ABA installs next to itself ([`POOLS_FILE_NAME`]).
//!   - The fake pool (`server.rs`) listens on `ADDR`, on the ports pools use, with
//!     and without TLS. A program that connects and logs in to mine (the
//!     Stratum protocol, `stratum.rs`) has given itself away: the service finds
//!     which program owns the other end of the connection and the engine
//!     freezes it like a stealer caught at a bait.
//!
//! Nothing is ever sent off the PC: the fake pool is the only one reached.
//! Everything here is the same on every system except the name redirect.

mod dns;
mod nrpt_windows;
mod server;
mod stratum;

#[cfg(test)]
mod minertrap_test;
#[cfg(test)]
mod nrpt_windows_test;

pub use dns::{Query, answer};
pub use nrpt_windows::{apply, expected, installed, installed_pools, remove, supported};
pub use server::{Catch, Fallback, Status, Trap, dns_at, set_fallback};
pub use stratum::{Login, MAX_LINE, is_stratum, parse_message};

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::RwLock;

use anyhow::{Context, anyhow, bail};

use crate::paths;

/// The loopback address the trap's DNS responder and fake pool listen on.
/// Not 127.0.0.1, where other software runs DNS proxies of its own; the last
/// three numbers spell "aba".
pub const ADDR: &str = "127.97.98.97";

/// [`ADDR`], parsed.
pub const ADDR_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 97, 98, 97));

/// The list of pools whose names lead to the trap: each name, and every name
/// under it. It's plain data, one name per line, installed next to aba.exe
/// ([`pools_file`]) and published with every release, in the signed checksum
/// list. The copy in this folder, miner-pools.txt, is the one place to change it.
///
/// It isn't compiled into the program on purpose, and must never be, nor
/// embedded in it: the pools' names inside an exe are what antivirus engines
/// look for in a crypto miner, and they took ABA for one (v0.10.0).
pub const POOLS_FILE_NAME: &str = "miner-pools.txt";

/// The installed list: in ABA's program folder, which only administrators can change.
pub fn pools_file() -> String {
    paths::join(&[&paths::install_dir(), POOLS_FILE_NAME])
}

/// The most names a list may hold: a few dozen are in use.
pub const MAX_POOLS: usize = 1000;

static CURRENT: RwLock<Vec<String>> = RwLock::new(Vec::new());

/// The list in use: what [`set_pools`] (or [`load_pools`]) last put there.
pub fn pools() -> Vec<String> {
    CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Puts `list` in use, as it is ([`parse_pools`] checks one).
pub fn set_pools(list: &[String]) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = list.to_vec();
}

/// Reads the installed list and puts it in use. A missing or damaged file is
/// an error, and leaves the list in use as it was. The `std::io::Error` stays
/// in the chain (Go: `errors.Is(err, fs.ErrNotExist)`).
pub fn load_pools() -> anyhow::Result<Vec<String>> {
    let file = pools_file();
    let b = match std::fs::read(&file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(e).context(format!("the list of mining pools ({file}) is missing"));
        }
        Err(e) => {
            return Err(e).context(format!("the list of mining pools ({file}) can't be read"));
        }
    };
    let list =
        parse_pools(&b).with_context(|| format!("the list of mining pools ({file}) is damaged"))?;
    set_pools(&list);
    Ok(list)
}

/// Reads a list of pools: one name per line, "#" to the end of a line is a
/// comment. Every name must be a full DNS name of two labels or more (so no
/// list can ever redirect a whole top-level domain, or every name), listed once.
pub fn parse_pools(b: &[u8]) -> anyhow::Result<Vec<String>> {
    let text = String::from_utf8_lossy(b);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (i, line) in text.split('\n').enumerate() {
        let line = line.split('#').next().unwrap_or("");
        let name = line.trim().to_lowercase();
        if name.is_empty() {
            continue;
        }
        if !valid_pool(&name) {
            bail!("line {}: {:?} isn't a mining pool's name", i + 1, name);
        }
        if !seen.insert(name.clone()) {
            bail!("line {}: {} is listed twice", i + 1, name);
        }
        out.push(name);
    }
    if out.is_empty() {
        return Err(anyhow!("it lists no pools"));
    }
    if out.len() > MAX_POOLS {
        bail!(
            "it lists {} pools; at most {} make sense",
            out.len(),
            MAX_POOLS
        );
    }
    Ok(out)
}

/// A DNS name of two labels or more, letters, digits and hyphens.
pub(crate) fn valid_pool(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    if name.len() > 253 || labels.len() < 2 {
        return false;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        if !l
            .bytes()
            .all(|r| r.is_ascii_lowercase() || r.is_ascii_digit() || r == b'-')
        {
            return false;
        }
    }
    // The last label is a top-level domain: never only digits (no addresses).
    !labels[labels.len() - 1].bytes().all(|c| c.is_ascii_digit())
}

/// The ports the fake pool listens on: the ones pools give in their
/// connection guides, with and without TLS (the same port takes either).
pub const PORTS: &[u16] = &[
    80, 443, 1111, 2222, 3333, 3334, 4444, 5555, 6666, 7777, 8080, 8443, 8888, 9000, 9999, 10001,
    10128, 10343, 12222, 13333, 14433, 14444, 15555, 17777, 19999, 20128, 20535, 33333, 45560,
    45700,
];

/// The pool name `aba miners test` looks up and logs in to: a real pool's
/// (pool.<the list's first name>), so the test proves the redirect works for
/// real names. The test connects only once the name has led to [`ADDR`],
/// never anywhere else.
pub fn test_pool() -> String {
    match pools().first() {
        Some(p) => format!("pool.{p}"),
        None => String::new(),
    }
}

/// The port the test logs in on.
pub const TEST_PORT: u16 = 3333;

/// Go: `Match` (`match` is a Rust keyword). Reports whether `name` (a DNS name, any case, with or without the final
/// dot) is one of the pools or a name under one, and which.
pub fn match_pool(name: &str) -> Option<String> {
    let n = name.trim();
    let n = n.strip_suffix('.').unwrap_or(n).to_lowercase();
    if n.is_empty() {
        return None;
    }
    pools().into_iter().find(|p| {
        n == *p
            || n.strip_suffix(p.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// The names the redirect covers, in the form Windows' Name Resolution
/// Policy Table takes: each pool's name itself, and ".name" for every name under it.
pub fn namespaces() -> Vec<String> {
    pools()
        .into_iter()
        .flat_map(|p| [p.clone(), format!(".{p}")])
        .collect()
}
