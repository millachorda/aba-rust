//! The record of bait addresses handed out (Go: `record.go`).

use std::borrow::Cow;
use std::fmt;
use std::io::{BufRead, BufReader, Write};

use chrono::{DateTime, Local, Utc};

use super::{Coin, Keys};
use crate::paths;

/// The list of every bait address handed out, with what its key is made from,
/// in ABA's data folder (dir): one line each, "time coin index address". It
/// holds no keys (those take the seed, which is with ABA's encrypted secrets),
/// only what's needed to find one again.
pub fn record_file(dir: &str) -> String {
    paths::join(&[dir, "clipboard-baits.txt"])
}

/// Go's `hex.DecodeString`.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Keys for a hex seed that record their addresses in the record file in
/// dir. None if the seed isn't usable.
pub fn keys_from_seed(
    seed_hex: &str,
    dir: &str,
    logf: impl Fn(fmt::Arguments<'_>) + Send + Sync + 'static,
) -> Option<Keys> {
    let seed = hex_decode(seed_hex).filter(|s| s.len() >= 16)?;
    let path = record_file(dir);
    Some(Keys {
        seed,
        record: Some(Box::new(move |c: &Coin, i: u64, addr: &str| {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path);
            match f {
                Ok(mut f) => {
                    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ"); // Go's time.RFC3339 in UTC
                    let _ = writeln!(f, "{now} {c} {i} {addr}");
                }
                Err(e) => logf(format_args!("clipboard bait: recording {addr}: {e}")),
            }
        })),
    })
}

/// Finds address in the record file in dir: its coin, index, and when it was
/// handed out (None if that can't be read). None if it isn't there (Go's
/// `found` false).
pub fn lookup(dir: &str, address: &str) -> Option<(Coin, u64, Option<DateTime<Local>>)> {
    let f = std::fs::File::open(record_file(dir)).ok()?;
    let address = address.trim();
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { break };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 4 || !fields[3].eq_ignore_ascii_case(address) {
            continue;
        }
        let Ok(i) = fields[2].parse::<u64>() else {
            continue;
        };
        let at = DateTime::parse_from_rfc3339(fields[0])
            .ok()
            .map(|t| t.with_timezone(&Local));
        return Some((Coin(Cow::Owned(fields[1].to_string())), i, at));
    }
    None
}
