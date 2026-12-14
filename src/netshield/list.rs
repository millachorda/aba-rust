//! The block lists: reading one as downloaded, keeping it on disk
//! (lists\<id>.bin), merging the switched-on ones into one [`Set`], and
//! keeping them up to date (lists.json).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};

use super::catalog::{Category, Source, categories, local_tlds, protected_map};
use super::names::{line_name, public_suffix, valid_name};
use super::{index_file, list_file, netshield_dir};

pub use crate::appapi::types::{NsIndex as Index, NsSourceState as SourceState};

/// Error text that marks a list refused (Go: `ErrRefused`): don't try the
/// next mirror, it would be the same list.
pub const REFUSED: &str = "the list is refused";

/// The .bin file's first 8 bytes.
const MAGIC: &[u8; 8] = b"ABANS1\n\x00";

/// A list as read (Go: `netshield.List`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct List {
    /// FNV-1a 64 of each name, sorted, no repeats.
    pub hashes: Vec<u64>,
    /// lines that aren't names
    pub invalid: i64,
    /// names that are a public suffix (skipped)
    pub suffixes: i64,
    pub version: String,
    /// names per TLD
    pub tlds: BTreeMap<String, i64>,
}

/// FNV-1a 64, the hash every list keeps of a name.
pub fn hash(name: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &c in name.as_bytes() {
        h ^= u64::from(c);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// parse_list reads a downloaded list: at most max names, refused if it
/// would block a protected name or if more than 1 line in 50 isn't a name.
pub fn parse_list(r: impl Read, max: i64) -> anyhow::Result<List> {
    let mut l = List::default();
    let mut lines: i64 = 0;
    let mut rd = BufReader::with_capacity(4096, r);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        // Go's Scanner: a line over 64 KiB is an error.
        let n = rd.by_ref().take(0x10001).read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        if raw.len() > 0x10000 && raw.last() != Some(&b'\n') {
            bail!("{REFUSED}: bufio.Scanner: token too long");
        }
        let line = raw.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line[0] == b'#' || line[0] == b'!' {
            if l.version.is_empty() {
                for p in ["# Version:", "# Last modified:"] {
                    if line.starts_with(p.as_bytes()) {
                        l.version = String::from_utf8_lossy(&line[p.len()..]).trim().to_string();
                    }
                }
            }
            continue;
        }
        lines += 1;
        let (name, ok) = line_name(line);
        if !ok {
            l.invalid += 1;
            continue;
        }
        if name.is_empty() {
            continue;
        }
        if public_suffix(&name) == name {
            l.suffixes += 1;
            continue;
        }
        if let Some(label) = protected_map().get(name.as_str()) {
            bail!("{REFUSED}: it would block {name} ({label})");
        }
        l.hashes.push(hash(&name));
        let tld = name.rsplit('.').next().unwrap_or("");
        *l.tlds.entry(tld.to_string()).or_insert(0) += 1;
        if l.hashes.len() as i64 > max {
            bail!("{REFUSED}: more than {max} names");
        }
    }
    if lines > 0 && lines < l.invalid * 50 {
        bail!("{REFUSED}: {} of its {lines} lines aren't names", l.invalid);
    }
    l.hashes.sort_unstable();
    l.hashes.dedup();
    Ok(l)
}

/// write_file writes path through a temporary file, renamed into place
/// (retried for 2 s: a reader may hold the old file).
pub fn write_file(path: &str, data: &[u8]) -> anyhow::Result<()> {
    let dir = std::path::Path::new(path).parent().context("no folder")?;
    fs::create_dir_all(dir)?;
    let base = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!("{base}.{}.part", std::process::id()));
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    let mut i = 0;
    loop {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) if i == 40 => {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            Err(_) => {
                i += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// The .bin file of hashes: magic, count (LE u64), hashes (LE u64), and the
/// SHA-256 of all that.
pub fn encode_list(hashes: &[u64]) -> Vec<u8> {
    let mut b = Vec::with_capacity(hashes.len() * 8 + 48);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&(hashes.len() as u64).to_le_bytes());
    for h in hashes {
        b.extend_from_slice(&h.to_le_bytes());
    }
    let sum = Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// decode_list checks and reads a .bin file: hashes in order, checksum right.
pub fn decode_list(id: &str, b: &[u8]) -> anyhow::Result<Vec<u64>> {
    let damaged = || anyhow!("{id}: the list file is damaged");
    if b.len() < 48 || &b[..8] != MAGIC || !(b.len() - 48).is_multiple_of(8) {
        return Err(damaged());
    }
    let n = u64::from_le_bytes(b[8..16].try_into().unwrap());
    if n != ((b.len() - 48) / 8) as u64 {
        return Err(damaged());
    }
    let body = &b[..b.len() - 32];
    if Sha256::digest(body).as_slice() != &b[b.len() - 32..] {
        return Err(damaged());
    }
    let hs: Vec<u64> = body[16..]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect();
    if hs.windows(2).any(|w| w[0] > w[1]) {
        return Err(damaged());
    }
    Ok(hs)
}

pub fn save_list(id: &str, hashes: &[u64]) -> anyhow::Result<()> {
    write_file(&list_file(id), &encode_list(hashes))
}

// shortcut: Go streams the file in 64 KiB chunks; this reads it whole (the
// biggest list is ~32 MB). Stream it if memory matters.
fn read_list(id: &str) -> anyhow::Result<Vec<u64>> {
    let b = fs::read(list_file(id))?;
    decode_list(id, &b)
}

/// have_list reports whether id's list is on disk and whole.
pub fn have_list(id: &str) -> bool {
    read_list(id).is_ok()
}

/// remove_lists removes NetShield's whole folder (lists, index, stats).
pub fn remove_lists() -> anyhow::Result<()> {
    match fs::remove_dir_all(netshield_dir()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// What the resolver blocks: every switched-on list's hashes merged, each
/// with the bits (1 << category index) of the categories that list it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Set {
    hashes: Vec<u64>,
    cats: Vec<u8>,
}

impl Set {
    pub fn len(&self) -> usize {
        self.hashes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// lookup finds name or its nearest listed parent (never a bare TLD):
    /// the category bits and the listed name.
    pub fn lookup<'a>(&self, name: &'a str) -> (u8, &'a str) {
        if self.hashes.is_empty() {
            return (0, "");
        }
        let mut n = name;
        while let Some(dot) = n.find('.') {
            if let Ok(i) = self.hashes.binary_search(&hash(n))
                && self.cats[i] != 0
            {
                return (self.cats[i], n);
            }
            n = &n[dot + 1..];
        }
        (0, "")
    }

    /// Bytes it takes in memory.
    pub fn bytes(&self) -> usize {
        self.hashes.capacity() * 8 + self.cats.capacity()
    }
}

/// merge joins sorted hash lists, each with its category bit.
pub fn merge(lists: &[(Vec<u64>, u8)]) -> Set {
    let mut all: Vec<(u64, u8)> = lists
        .iter()
        .flat_map(|(hs, bit)| hs.iter().map(move |&h| (h, *bit)))
        .collect();
    all.sort_unstable_by_key(|e| e.0);
    let mut s = Set::default();
    for (h, bit) in all {
        if s.hashes.last() == Some(&h) {
            *s.cats.last_mut().unwrap() |= bit;
        } else {
            s.hashes.push(h);
            s.cats.push(bit);
        }
    }
    s.hashes.shrink_to_fit();
    s.cats.shrink_to_fit();
    s
}

fn index_of(cat: &str) -> Option<usize> {
    categories().iter().position(|c| c.id == cat)
}

/// load_set merges the lists of the given categories; missing are the
/// sources it has no (whole) list of.
pub fn load_set(cats: &[String]) -> (Set, Vec<String>) {
    let mut lists = Vec::new();
    let mut missing = Vec::new();
    for c in cats {
        let (Some(cat), Some(i)) = (super::category_by_id(c), index_of(c)) else {
            continue;
        };
        let bit = if i < 8 { 1u8 << i } else { 0 };
        for s in &cat.sources {
            match read_list(&s.id) {
                Ok(hs) => lists.push((hs, bit)),
                Err(_) => missing.push(s.id.clone()),
            }
        }
    }
    (merge(&lists), missing)
}

/// The sources of the given categories, each once.
pub fn sources_of(cats: &[String]) -> Vec<&'static Source> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in cats {
        let cat: Option<&Category> = super::category_by_id(c);
        for s in cat.map(|c| c.sources.as_slice()).unwrap_or_default() {
            if seen.insert(s.id.clone()) {
                out.push(s);
            }
        }
    }
    out
}

/// lists_stamp changes whenever one of the categories' list files does.
pub fn lists_stamp(cats: &[String]) -> String {
    let mut b = String::new();
    for s in sources_of(cats) {
        let Ok(m) = fs::metadata(list_file(&s.id)) else {
            continue;
        };
        let mt = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i64);
        b.push_str(&format!("{} {} {};", s.id, m.len(), mt));
    }
    b
}

/// load_index reads lists.json (an empty index if there's none).
pub fn load_index() -> Index {
    fs::read(index_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<Index>(&b).ok())
        .unwrap_or_default()
}

/// save_index writes lists.json, indented with two spaces.
pub fn save_index(idx: &Index) -> anyhow::Result<()> {
    write_file(
        &index_file(),
        crate::gojson::marshal_indent(idx)?.as_bytes(),
    )
}

/// sane refuses a download whose size is off for that list, or that grew
/// threefold or shrank by half within a week of the last good copy.
pub fn sane(n: i64, now: DateTime<Local>, src: &Source, prev: &SourceState) -> anyhow::Result<()> {
    if n < src.min_entries {
        bail!(
            "{REFUSED}: only {n} names (a real copy has at least {})",
            src.min_entries
        );
    }
    if n > src.max_entries {
        bail!(
            "{REFUSED}: {n} names (a real copy has at most {})",
            src.max_entries
        );
    }
    let since = |t: Option<DateTime<Local>>| t.map_or(chrono::Duration::MAX, |t| now - t);
    if prev.count > 0 && since(prev.fetched) < chrono::Duration::days(7) {
        let day = prev
            .fetched
            .map(|t| t.format("%b %-d").to_string())
            .unwrap_or_default();
        if prev.count > 2 * n {
            bail!(
                "{REFUSED}: it shrank from {} to {n} names since {day}",
                prev.count
            );
        }
        if n > 3 * prev.count {
            bail!(
                "{REFUSED}: it grew from {} to {n} names since {day}",
                prev.count
            );
        }
    }
    Ok(())
}

/// due reports whether a list should be downloaded again: a missing one
/// every 10 minutes, a good one once a day (sooner after a failed try).
pub fn due(st: &SourceState, now: DateTime<Local>) -> bool {
    let since = |t: Option<DateTime<Local>>| t.map_or(chrono::Duration::MAX, |t| now - t);
    if st.count == 0 {
        return st.last_try.is_none() || since(st.last_try) > chrono::Duration::minutes(10);
    }
    if st.tl_ds.is_empty() && since(st.last_try) > chrono::Duration::hours(1) {
        return true;
    }
    if since(st.fetched) < chrono::Duration::hours(24) {
        return false;
    }
    if st.last_try.is_none() || since(st.last_try) > chrono::Duration::hours(1) {
        return true;
    }
    st.last_try <= st.fetched
}

/// A list as downloaded (Go: `netshield.Fetched`).
pub struct Fetched {
    pub list: List,
    /// the host it came from
    pub from: String,
    /// of the bytes downloaded, hex
    pub sha256: String,
}

/// The cap on a download.
const MAX_BYTES: u64 = 64 << 20;

fn agent() -> anyhow::Result<ureq::Agent> {
    let tls = native_tls::TlsConnector::new()?;
    // guess: ureq doesn't follow https->http redirects, as Go's CheckRedirect
    // ("refusing a redirect away from HTTPS"); at most 3, as Go's.
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .try_proxy_from_env(true)
        .timeout(Duration::from_secs(180))
        .redirects(3)
        .build())
}

fn fetch_from(raw: &str, src: &Source, prev: &SourceState) -> anyhow::Result<Fetched> {
    let host = raw
        .strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("refusing to download from {raw:?}"))?
        .to_string();
    let resp = match agent()?.get(raw).set("User-Agent", "aba-netshield").call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, r)) => {
            bail!("{host}: {code} {}", r.status_text())
        }
        Err(e) => bail!("{host}: {e}"),
    };
    // Go's CheckRedirect refuses to leave HTTPS.
    if !resp.get_url().starts_with("https://") {
        bail!("{host}: refusing a redirect away from HTTPS");
    }
    struct Tee<R> {
        r: R,
        h: Sha256,
        n: u64,
    }
    impl<R: Read> Read for Tee<R> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = self.r.read(b)?;
            self.h.update(&b[..n]);
            self.n += n as u64;
            Ok(n)
        }
    }
    let mut t = Tee {
        r: resp.into_reader().take(MAX_BYTES + 1),
        h: Sha256::new(),
        n: 0,
    };
    let list = parse_list(&mut t, src.max_entries)?;
    if t.n > MAX_BYTES {
        bail!("{REFUSED}: bigger than 64 MB");
    }
    sane(list.hashes.len() as i64, Local::now(), src, prev)?;
    let sha256 = t.h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(Fetched {
        list,
        from: host,
        sha256,
    })
}

/// fetch downloads src from its first mirror that works; a refused list
/// isn't tried elsewhere.
pub fn fetch(cancel: &AtomicBool, src: &Source, prev: &SourceState) -> anyhow::Result<Fetched> {
    let mut errs = Vec::new();
    for u in &src.urls {
        match fetch_from(u, src, prev) {
            Ok(f) => return Ok(f),
            Err(e) => {
                let refused = e.to_string().starts_with(REFUSED);
                errs.push(format!("{e:#}"));
                if refused || cancel.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
    Err(anyhow!("{}", errs.join("\n")))
}

/// oneLine: an error for lists.json.
pub fn one_line(s: &str) -> String {
    let s = s.replace('\n', "; ");
    if s.len() > 300 {
        let mut i = 300;
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        return format!("{}…", &s[..i]);
    }
    s
}

/// The n TLDs with the most names, by count then name.
fn rank_tlds(m: &BTreeMap<String, i64>) -> Vec<String> {
    let mut keys: Vec<&String> = m.keys().collect();
    keys.sort_by(|a, b| m[*b].cmp(&m[*a]).then(a.cmp(b)));
    keys.into_iter().cloned().collect()
}

fn top_tlds(m: &BTreeMap<String, i64>, n: usize) -> BTreeMap<String, i64> {
    rank_tlds(m)
        .into_iter()
        .take(n)
        .map(|k| (k.clone(), m[&k]))
        .collect()
}

/// update downloads the lists of the given categories that are due (all of
/// them if force), keeps the ones that pass, and writes lists.json. updated
/// counts the lists that changed on disk.
pub fn update(
    cancel: &AtomicBool,
    cats: &[String],
    force: bool,
    logf: Option<&dyn Fn(String)>,
) -> (usize, anyhow::Result<()>) {
    let mut idx = load_index();
    let now = Local::now();
    let mut updated = 0;
    let mut errs: Vec<String> = Vec::new();
    for src in sources_of(cats) {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let mut st = idx.sources.get(&src.id).cloned().unwrap_or_default();
        let have = have_list(&src.id);
        if !force && !due(&st, now) && have {
            continue;
        }
        if !have
            && !force
            && st
                .last_try
                .is_some_and(|t| now - t < chrono::Duration::minutes(10))
        {
            continue;
        }
        st.last_try = Some(Local::now());
        let f = match fetch(cancel, src, &st) {
            Ok(f) => f,
            Err(e) => {
                st.last_error = one_line(&format!("{e:#}"));
                if let Some(l) = logf {
                    l(format!(
                        "netshield: {}: kept the copy in use ({} names): {}",
                        src.name, st.count, st.last_error
                    ));
                }
                errs.push(format!("{}: {e:#}", src.name));
                idx.sources.insert(src.id.clone(), st);
                continue;
            }
        };
        if f.sha256 != st.sha256 || st.count == 0 || !have_list(&src.id) {
            if let Err(e) = save_list(&src.id, &f.list.hashes) {
                st.last_error = format!("{e:#}");
                errs.push(format!("{e:#}"));
                idx.sources.insert(src.id.clone(), st);
                continue;
            }
            updated += 1;
        }
        st.count = f.list.hashes.len() as i64;
        st.version = f.list.version.clone();
        st.fetched = st.last_try;
        st.from = f.from.clone();
        st.sha256 = f.sha256.clone();
        st.last_error.clear();
        st.tl_ds = top_tlds(&f.list.tlds, 300);
        st.tld_others = f
            .list
            .tlds
            .iter()
            .filter(|(k, _)| !st.tl_ds.contains_key(*k))
            .map(|(_, n)| n)
            .sum();
        if let Some(l) = logf {
            l(format!(
                "netshield: {}: {} names from {} ({})",
                src.name, st.count, f.from, st.version
            ));
        }
        idx.sources.insert(src.id.clone(), st);
    }
    if let Err(e) = save_index(&idx) {
        errs.push(format!("{e:#}"));
    }
    let r = if errs.is_empty() {
        Ok(())
    } else {
        Err(anyhow!("{}", errs.join("\n")))
    };
    (updated, r)
}

/// route_tlds: the (at most max) TLDs the categories' lists use most, the
/// names they cover and the names in all.
pub fn route_tlds(cats: &[String], max: usize) -> (Vec<String>, i64, i64) {
    let idx = load_index();
    let mut counts = BTreeMap::new();
    let mut total = 0;
    for src in sources_of(cats) {
        let Some(st) = idx.sources.get(&src.id) else {
            continue;
        };
        total += st.tld_others;
        for (tld, n) in &st.tl_ds {
            total += n;
            if !valid_name(&format!("x.{tld}")) || local_tlds().contains(tld.as_str()) {
                continue;
            }
            *counts.entry(tld.clone()).or_insert(0) += n;
        }
    }
    let mut r = rank_tlds(&counts);
    r.truncate(max);
    let covered = r.iter().map(|t| counts[t]).sum();
    (r, covered, total)
}

static ROUTE_TLDS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// set_route_tlds keeps (at most 240, sorted) TLDs for later.
// guess: Go stores them in a package variable that nothing in the package
// reads back (Engage always routes "."); kept for parity.
pub fn set_route_tlds(tlds: &[String]) {
    let mut c: Vec<String> = tlds.iter().take(240).cloned().collect();
    c.sort();
    *ROUTE_TLDS.lock().unwrap_or_else(PoisonError::into_inner) = c;
}

pub fn route_tlds_set() -> Vec<String> {
    ROUTE_TLDS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_format() {
        let src = b"# Version: 2026.1213\n! comment\n\nads.example.com\n*.track.example.org\n||pixel.example.net^\n0.0.0.0 bad.example.com\n127.0.0.1 localhost\nads.example.com\n";
        let l = parse_list(&src[..], 100).unwrap();
        assert_eq!(l.version, "2026.1213");
        assert_eq!(l.hashes.len(), 4);
        assert_eq!(l.invalid, 0);
        assert!(l.hashes.contains(&hash("track.example.org")));
        assert_eq!(l.tlds["com"], 3);
    }

    #[test]
    fn refuses_bad_lists() {
        let e = parse_list(&b"ok.example.com\nmicrosoft.com\n"[..], 100).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the list is refused: it would block microsoft.com (Microsoft)"
        );
        let e = parse_list(&b"a.example.com\nb.example.com\nc.example.com\n"[..], 2).unwrap_err();
        assert_eq!(e.to_string(), "the list is refused: more than 2 names");
        let e = parse_list(&b"a.example.com\nnot a name\n"[..], 9).unwrap_err();
        assert!(e.to_string().contains("1 of its 2 lines aren't names"));
        let l = parse_list(&b"a.example.com\ngithub.io\n"[..], 9).unwrap();
        assert_eq!((l.hashes.len(), l.suffixes), (1, 1));
    }

    #[test]
    fn bin_round_trip_and_damage() {
        let hs = vec![1, 5, 9];
        let b = encode_list(&hs);
        assert_eq!(b.len(), 8 * 3 + 48);
        assert_eq!(&b[..8], b"ABANS1\n\x00");
        assert_eq!(decode_list("x", &b).unwrap(), hs);
        let mut bad = b.clone();
        bad[20] ^= 1;
        assert_eq!(
            decode_list("x", &bad).unwrap_err().to_string(),
            "x: the list file is damaged"
        );
    }

    #[test]
    fn lookup_finds_parents_and_categories() {
        let s = merge(&[
            (vec![hash("example.com")], 1),
            (vec![hash("ads.example.com"), hash("example.com")], 2),
        ]);
        assert_eq!(s.len(), 2);
        assert_eq!(s.lookup("x.ads.example.com"), (2, "ads.example.com"));
        assert_eq!(s.lookup("www.example.com"), (3, "example.com"));
        assert_eq!(s.lookup("example.org"), (0, ""));
        assert_eq!(s.lookup("com"), (0, ""));
    }

    #[test]
    fn sane_and_due() {
        let src = super::super::category_by_id("malware").unwrap().sources[1].clone();
        let now = Local::now();
        assert!(sane(999, now, &src, &SourceState::default()).is_err());
        let prev = SourceState {
            count: 10_000,
            fetched: Some(now - chrono::Duration::days(1)),
            ..Default::default()
        };
        assert!(
            sane(4_000, now, &src, &prev)
                .unwrap_err()
                .to_string()
                .contains("shrank from 10000 to 4000")
        );
        assert!(sane(31_000, now, &src, &prev).is_err());
        assert!(sane(12_000, now, &src, &prev).is_ok());
        assert!(due(&SourceState::default(), now));
        let mut st = SourceState {
            count: 5,
            fetched: Some(now),
            last_try: Some(now),
            ..Default::default()
        };
        st.tl_ds.insert("com".into(), 5);
        assert!(!due(&st, now));
        st.fetched = Some(now - chrono::Duration::hours(25));
        st.last_try = st.fetched;
        assert!(due(&st, now));
    }

    #[test]
    fn index_json_shape() {
        let mut idx = Index::default();
        idx.sources.insert(
            "hagezi-tif".into(),
            SourceState {
                count: 3,
                ..Default::default()
            },
        );
        let j = crate::gojson::marshal_indent(&idx).unwrap();
        assert!(j.contains(
            "\"hagezi-tif\": {\n      \"count\": 3,\n      \"fetched\": \"0001-01-01T00:00:00Z\""
        ));
    }
}
