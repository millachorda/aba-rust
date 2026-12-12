//! Where a stealer sends what it took, from what's in its own memory.
//!
//! Only generic shapes are looked for, the ones nearly every stealer uses to
//! get its haul out: a Telegram bot (its token), a Discord webhook, and plain
//! web addresses. No per-family config parsing: that's a signature, one
//! family at a time, and stealers change faster than signatures do.
//!
//! A frozen stealer's memory holds what it collected, too: your cookies, the
//! sites in your history. So a plain web address found only in its memory may
//! well be yours, not the attacker's. Addresses that are also in its program
//! file on disk (which can't hold your data) and addresses of bare IP numbers
//! are the attacker's; the rest are listed as found, and kept out of anything
//! meant to be shared (see `shareable`).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use crate::alerts::Address;

// Kinds of address.
pub const KIND_TELEGRAM: &str = "telegram-bot";
pub const KIND_DISCORD: &str = "discord-webhook";
pub const KIND_URL: &str = "url";
pub const KIND_CONN: &str = "connection";

/// maxPerKind caps how many of each kind are kept.
const MAX_PER_KIND: usize = 100;

/// Scanner finds addresses in chunks of memory (or a file), fed in order.
#[derive(Debug, Default)]
pub struct Scanner {
    /// value -> kind
    found: BTreeMap<String, &'static str>,
    count: HashMap<&'static str, usize>,
    /// the end of the previous chunk, so a match across chunks isn't missed
    tail: Vec<u8>,
}

/// overlap is how much of a chunk is carried into the next: longer than any
/// address kept.
const OVERLAP: usize = 512;

/// maxURL is the longest web address kept.
const MAX_URL: usize = 300;

#[cfg(test)]
pub(crate) fn utf16le(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|c| [c, 0]).collect()
}

type Finder = fn(&[u8], usize, bool) -> (&'static str, String, usize);

impl Scanner {
    /// NewScanner makes an empty scanner.
    pub fn new() -> Scanner {
        Scanner::default()
    }

    /// Feed scans one more chunk. The chunks of one region of memory are fed in
    /// order; between regions, call `break`.
    pub fn feed(&mut self, chunk: &[u8]) {
        let mut buf = std::mem::take(&mut self.tail);
        let start = buf.len(); // only matches that end in the new part are new
        buf.extend_from_slice(chunk);
        self.scan(&buf, start);
        let keep = buf.len().saturating_sub(OVERLAP);
        buf.drain(..keep);
        self.tail = buf;
    }

    /// Break says the next chunk doesn't follow on from the last.
    pub fn r#break(&mut self) {
        self.tail.clear();
    }

    fn scan(&mut self, b: &[u8], new_from: usize) {
        let anchors: [(&[u8], bool, Finder); 4] = [
            (b"http", false, url_at),
            (b":AA", false, token_at),
            (b"h\0t\0t\0p\0", true, url_at),
            (b":\0A\0A\0", true, token_at),
        ];
        for (anchor, wide, f) in anchors {
            // None of the anchors can overlap itself: every match is found.
            for at in memchr::memmem::find_iter(b, anchor) {
                let (kind, v, end) = f(b, at, wide);
                if v.is_empty() || end <= new_from {
                    continue;
                }
                self.add(kind, v);
            }
        }
    }

    fn add(&mut self, kind: &'static str, v: String) {
        if self.found.contains_key(&v) {
            return;
        }
        let n = self.count.entry(kind).or_default();
        if *n >= MAX_PER_KIND {
            return;
        }
        *n += 1;
        self.found.insert(v, kind);
    }

    /// Found lists what was found (value -> kind).
    pub fn found(&self) -> BTreeMap<String, String> {
        self.found
            .iter()
            .map(|(v, k)| (v.clone(), k.to_string()))
            .collect()
    }
}

/// narrow reads the text at b[at:], one byte per character (wide: UTF-16LE,
/// skipping the zero bytes), while ok says the character belongs, for at most
/// max characters. It returns the text and where it ends in b.
fn narrow(b: &[u8], at: usize, wide: bool, max: usize, ok: impl Fn(u8) -> bool) -> (String, usize) {
    let step = if wide { 2 } else { 1 };
    let mut out = Vec::new();
    let mut i = at;
    while i + step <= b.len() && out.len() < max {
        let c = b[i];
        if (wide && b[i + 1] != 0) || !ok(c) {
            break;
        }
        out.push(c);
        i += step;
    }
    // Every ok accepts ASCII only.
    (String::from_utf8_lossy(&out).into_owned(), i)
}

fn url_char(c: u8) -> bool {
    c > 0x20 && c < 0x7f && !b"\"'<>\\`{}|^".contains(&c)
}

fn token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// urlAt reads a web address starting at b[at:] ("http…").
fn url_at(b: &[u8], at: usize, wide: bool) -> (&'static str, String, usize) {
    let (raw, end) = narrow(b, at, wide, MAX_URL + 1, url_char);
    let none = ("", String::new(), end);
    if raw.len() > MAX_URL {
        return none;
    }
    let raw = raw.trim_end_matches(['.', ',', ';', ':', ')', ']']);
    if !raw.starts_with("http://") && !raw.starts_with("https://") {
        return none;
    }
    let Some(u) = parse_url(raw) else {
        return none;
    };
    let hostname = u.hostname();
    if u.host.is_empty() || !plausible_host(&hostname) {
        return none;
    }
    let host = hostname.to_lowercase();
    if matches!(
        host.as_str(),
        "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com"
    ) && let Some(rest) = u.path.strip_prefix("/api/webhooks/")
    {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 2 && all_digits(parts[0]) && parts[1].len() >= 20 {
            let v = format!("https://{host}/api/webhooks/{}/{}", parts[0], parts[1]);
            return (KIND_DISCORD, v, end);
        }
        return none;
    }
    if host == "api.telegram.org"
        && let Some(rest) = u.path.strip_prefix("/bot")
    {
        let tok = rest.split('/').next().unwrap_or_default();
        if bot_token(tok) {
            return (KIND_TELEGRAM, tok.to_string(), end);
        }
        return none;
    }
    if boilerplate(&host) {
        return none;
    }
    (KIND_URL, raw.to_string(), end)
}

/// tokenAt reads a Telegram bot token around b[at:] (":AA…"): the bot's number
/// before it, its secret after.
fn token_at(b: &[u8], at: usize, wide: bool) -> (&'static str, String, usize) {
    let step = if wide { 2 } else { 1 };
    let mut i = at;
    let mut n = 0;
    while i >= step && n < 11 {
        let c = b[i - step];
        if (wide && b[i - step + 1] != 0) || !c.is_ascii_digit() {
            break;
        }
        i -= step;
        n += 1;
    }
    let (digits, _) = narrow(b, i, wide, 11, |c| c.is_ascii_digit());
    let (secret, end) = narrow(b, at + step, wide, 40, token_char);
    let tok = format!("{digits}:{secret}");
    if !bot_token(&tok) {
        return ("", String::new(), end);
    }
    (KIND_TELEGRAM, tok, end)
}

/// botToken: a Telegram bot token is the bot's number (8 to 10 digits), a
/// colon and 35 characters starting with "AA".
fn bot_token(t: &str) -> bool {
    let Some((id, secret)) = t.split_once(':') else {
        return false;
    };
    (8..=10).contains(&id.len())
        && all_digits(id)
        && secret.len() == 35
        && secret.starts_with("AA")
        && secret.bytes().all(token_char)
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// plausibleHost: a real host name or IP address, not a fragment of text.
fn plausible_host(h: &str) -> bool {
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    if !h.contains('.') || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || all_digits(tld) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

/// boilerplate hosts appear in nearly every program (XML namespaces,
/// certificate checks, standards bodies): never where a stealer sends.
fn boilerplate(host: &str) -> bool {
    [
        "www.w3.org",
        "w3.org",
        "schemas.microsoft.com",
        "schemas.xmlsoap.org",
        "schemas.openxmlformats.org",
        "www.apple.com",
        "ns.adobe.com",
        "purl.org",
        "xml.org",
        "www.xml.org",
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "www.digicert.com",
        "cacerts.digicert.com",
        "ocsp.apple.com",
        "crl.apple.com",
        "www.microsoft.com",
        "go.microsoft.com",
        "crl.microsoft.com",
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "ocsp.comodoca.com",
        "crl.comodoca.com",
        "ocsp.globalsign.com",
        "crl.globalsign.com",
        "secure.globalsign.com",
        "ocsp.usertrust.com",
        "crl.usertrust.com",
        "json-schema.org",
        "golang.org",
        "go.dev",
        // the names of picture metadata (a screenshot it took carries them)
        "ns.microsoft.com",
        "cipa.jp",
        "iptc.org",
        "www.iptc.org",
        "ns.useplus.org",
        "www.npes.org",
    ]
    .contains(&host)
}

/// Addresses turns what was found in memory and in the program file into the
/// list the alert keeps.
pub fn addresses(
    in_memory: &BTreeMap<String, String>,
    in_file: &BTreeMap<String, String>,
) -> Vec<Address> {
    let mut r#where: BTreeMap<&str, &str> = BTreeMap::new();
    let mut kinds: BTreeMap<&str, &str> = BTreeMap::new();
    for (v, k) in in_memory {
        r#where.insert(v, "memory");
        kinds.insert(v, k);
    }
    for (v, k) in in_file {
        let w = if r#where.get(v.as_str()) == Some(&"memory") {
            "memory+file"
        } else {
            "file"
        };
        r#where.insert(v, w);
        kinds.insert(v, k);
    }
    let mut out: Vec<Address> = r#where
        .iter()
        .filter(|(v, w)| !(**w == "memory" && kinds[*v] == KIND_URL && glued(v, &kinds)))
        .map(|(v, w)| Address {
            kind: kinds[v].to_string(),
            value: v.to_string(),
            r#where: w.to_string(),
        })
        .collect();
    let rank = |k: &str| match k {
        KIND_TELEGRAM => 0,
        KIND_DISCORD => 1,
        KIND_URL => 2,
        KIND_CONN => 3,
        _ => 0, // Go's map gives 0 for a kind it doesn't list
    };
    out.sort_by(|a, b| {
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            // the attacker's for certain first
            .then((a.r#where == "memory").cmp(&(b.r#where == "memory")))
            .then(a.value.cmp(&b.value))
    });
    out
}

/// glued: v is another address found with more text run on after it, not an
/// address of its own. In memory, the fields of a record lie end to end (a
/// saved login's site, then its user name, with nothing between), and the
/// scan reads on into the next field: "https://site/login" then
/// "https://site/loginemailname@mail.compassword…". Only a continuation that
/// a web address can't have after that point counts as glued: a path, query
/// or fragment going on ("/", "?", "#", "&", "=") doesn't.
fn glued(v: &str, kinds: &BTreeMap<&str, &str>) -> bool {
    kinds.iter().any(|(u, k)| {
        *k == KIND_URL
            && u.len() < v.len()
            && v.starts_with(u)
            && !b"/?#&=;%".contains(&v.as_bytes()[u.len()])
            && !u.ends_with('/')
    })
}

/// Shareable says whether an address is certainly the attacker's, not
/// something of yours the stealer was holding: a bot token or webhook, an
/// address that's in its program file, a bare IP address, or a connection it
/// had open.
pub fn shareable(kind: &str, value: &str, r#where: &str) -> bool {
    match kind {
        KIND_TELEGRAM | KIND_DISCORD | KIND_CONN => true,
        KIND_URL => {
            r#where == "file"
                || r#where == "memory+file"
                || parse_url(value).is_some_and(|u| u.hostname().parse::<IpAddr>().is_ok())
        }
        _ => false,
    }
}

/// The parts of Go's `url.Parse` the scanner uses. Hand-written because the
/// `url` crate follows the WHATWG standard (it rewrites IPv4 shorthand, dot
/// segments, IDNA), so it accepts and rejects other addresses than Go does.
pub(crate) struct GoUrl {
    /// `u.Host`, unescaped
    pub(crate) host: String,
    /// `u.Path`, unescaped
    pub(crate) path: String,
}

impl GoUrl {
    /// `u.Hostname()`: the host without its port or brackets.
    pub(crate) fn hostname(&self) -> String {
        let mut h = self.host.as_str();
        if let Some(i) = h.rfind(':')
            && valid_optional_port(&h[i..])
        {
            h = &h[..i];
        }
        if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
            h = &h[1..h.len() - 1];
        }
        h.to_string()
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Path,
    Host,
    UserPassword,
    Fragment,
}

/// `url.Parse`; None where Go returns an error.
pub(crate) fn parse_url(raw: &str) -> Option<GoUrl> {
    let (u, frag) = match raw.split_once('#') {
        Some((u, f)) => (u, Some(f)),
        None => (raw, None),
    };
    if let Some(f) = frag {
        unescape(f, Mode::Fragment)?;
    }
    if u.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return None;
    }
    // getScheme
    let mut scheme = "";
    let mut rest = u;
    for (i, c) in u.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i == 0 => return None, // missing protocol scheme
            b':' => {
                scheme = &u[..i];
                rest = &u[i + 1..];
                break;
            }
            _ => break, // no scheme: all of it is the path
        }
    }
    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        rest = &rest[..rest.len() - 1];
    } else if let Some((r, _)) = rest.split_once('?') {
        rest = r;
    }
    if !rest.starts_with('/') {
        if !scheme.is_empty() {
            return Some(GoUrl {
                host: String::new(),
                path: String::new(),
            }); // opaque
        }
        if rest.split('/').next().unwrap_or_default().contains(':') {
            return None; // first path segment in URL cannot contain colon
        }
    }
    let mut host = String::new();
    if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let r = &rest[2..];
        let (authority, p) = match r.find('/') {
            Some(i) => (&r[..i], &r[i..]),
            None => (r, ""),
        };
        host = parse_authority(authority)?;
        rest = p;
    }
    let path = unescape(rest, Mode::Path)?;
    Some(GoUrl { host, path })
}

fn parse_authority(a: &str) -> Option<String> {
    let host = match a.rfind('@') {
        None => a,
        Some(i) => {
            let user = &a[..i];
            let ok = user
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&c));
            if !ok {
                return None;
            }
            unescape(user, Mode::UserPassword)?;
            &a[i + 1..]
        }
    };
    parse_host(host)
}

fn parse_host(h: &str) -> Option<String> {
    if h.starts_with('[') {
        let i = h.rfind(']')?;
        if !valid_optional_port(&h[i + 1..]) {
            return None;
        }
    } else if let Some(i) = h.rfind(':')
        && !valid_optional_port(&h[i..])
    {
        return None;
    }
    unescape(h, Mode::Host)
}

fn valid_optional_port(p: &str) -> bool {
    match p.strip_prefix(':') {
        _ if p.is_empty() => true,
        Some(digits) => digits.bytes().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `url.unescape`.
fn unescape(s: &str, mode: Mode) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            let (h, l) = (hex(*b.get(i + 1)?)?, hex(*b.get(i + 2)?)?);
            if mode == Mode::Host && h < 8 && &s[i..i + 3] != "%25" {
                return None;
            }
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        if mode == Mode::Host && c < 0x80 && host_escape(c) {
            return None;
        }
        out.push(c);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Go's `shouldEscape(c, encodeHost)`.
fn host_escape(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:[]<>\"".contains(&c))
}
