//! The DNS side: reading a question, answering it (blocked names get
//! 0.0.0.0 / ::), and passing the rest to the PC's own DNS servers.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use super::catalog::{PROTECTED_HOSTS, categories};
use super::list::Set;
use super::stats::Stats;
use super::{CHECK_NAME, DomainServers, Upstreams};

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn put16(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&v.to_be_bytes());
}

/// A DNS query's one question (Go: `Question`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Question {
    pub id: u16,
    pub rd: bool,
    pub edns: bool,
    /// lower case, no trailing dot; "" for the root
    pub name: String,
    pub qtype: u16,
    pub class: u16,
    /// where the question ends in the message
    pub end: usize,
}

/// parse_question reads a standard query with exactly one question.
pub fn parse_question(b: &[u8]) -> Option<Question> {
    if b.len() < 12 {
        return None;
    }
    let flags = be16(&b[2..]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 || be16(&b[4..]) != 1 {
        return None;
    }
    let mut q = Question {
        id: be16(b),
        rd: flags & 0x0100 != 0,
        edns: be16(&b[10..]) > 0,
        ..Default::default()
    };
    let mut off = 12;
    let mut name: Vec<u8> = Vec::new();
    loop {
        let l = *b.get(off)? as usize;
        off += 1;
        if l == 0 {
            break;
        }
        if l > 63 || b.len() < off + l || name.len() + l + 1 > 254 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend(b[off..off + l].iter().map(u8::to_ascii_lowercase));
        off += l;
    }
    let z = off - 1;
    if b.len() < z + 5 {
        return None;
    }
    q.name = String::from_utf8_lossy(&name).into_owned();
    q.qtype = be16(&b[z + 1..]);
    q.class = be16(&b[z + 3..]);
    q.end = z + 5;
    Some(q)
}

/// reply answers msg: with ip (A or AAAA) if given, else NOERROR/NXDOMAIN
/// with an SOA for "aba." (so the answer is cached ttl seconds), else just
/// the rcode.
pub fn reply(msg: &[u8], q: &Question, rcode: u16, ip: Option<&[u8]>, ttl: u32) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[..2].copy_from_slice(&msg[..2]);
    put16(&mut out[2..], rcode | if q.rd { 0x8180 } else { 0x8080 });
    put16(&mut out[4..], 1);
    out.extend_from_slice(&msg[12..q.end]);
    let ttl_b = ttl.to_be_bytes();
    if let Some(ip) = ip {
        put16(&mut out[6..], 1);
        let typ = if ip.len() == 16 { 28u8 } else { 1 };
        out.extend_from_slice(&[0xC0, 0x0C, 0, typ, 0, 1]);
        out.extend_from_slice(&ttl_b);
        out.extend_from_slice(&(ip.len() as u16).to_be_bytes());
        out.extend_from_slice(ip);
        return out;
    }
    if rcode == 0 || rcode == 3 {
        put16(&mut out[8..], 1);
        let mut rdata = vec![3, b'a', b'b', b'a', 0, 3, b'a', b'b', b'a', 0];
        for v in [1u32, 3600, 600, 86400, ttl] {
            rdata.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0xC0, 0x0C, 0, 6, 0, 1]);
        out.extend_from_slice(&ttl_b);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

/// The question an answer is for.
pub fn parse_reply_question(b: &[u8]) -> Option<Question> {
    if b.len() < 12 || b[2] & 0x80 == 0 {
        return None;
    }
    let mut c = b.to_vec();
    c[2] &= 0x07;
    parse_question(&c)
}

fn same_question(resp: &[u8], q: &Question) -> bool {
    parse_reply_question(resp)
        .is_some_and(|p| p.name == q.name && p.qtype == q.qtype && p.class == q.class)
}

/// refuse_with answers msg with rcode (NOTIMP for another opcode); None if
/// msg isn't a query.
pub fn refuse_with(msg: &[u8], rcode: u16) -> Option<Vec<u8>> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 {
        return None;
    }
    let rcode = if msg[2] & 0x78 != 0 { 4 } else { rcode };
    if let Some(q) = parse_question(msg) {
        return Some(reply(msg, &q, rcode, None, 0));
    }
    let mut out = msg[..12].to_vec();
    out[2] = msg[2] & 0x79 | 0x80;
    out[3] = rcode as u8;
    out[4..].fill(0);
    Some(out)
}

/// truncate cuts an answer down to its question, with TC set (for UDP).
pub fn truncate(resp: &[u8]) -> Vec<u8> {
    match parse_reply_question(resp) {
        Some(q) => {
            let mut out = resp[..q.end].to_vec();
            out[2] |= 0x02;
            out[6..12].fill(0);
            out
        }
        None => {
            let mut out = resp[..12.min(resp.len())].to_vec();
            out.resize(12, 0);
            out[2] |= 0x02;
            out[4..].fill(0);
            out
        }
    }
}

/// host_of: the host name in a URL, "host:port" or bare name; "" if none.
fn host_of(s: &str) -> String {
    let s = s.trim().to_lowercase();
    let mut h = s.as_str();
    if let Some(i) = s.find("://") {
        let rest = &s[i + 3..];
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        let auth = auth.rsplit('@').next().unwrap_or("");
        h = match auth.rfind(':') {
            Some(c) if !auth.starts_with('[') => &auth[..c],
            _ => auth,
        };
    } else if let Some((host, port)) = s.rsplit_once(':')
        && !host.contains(':')
        && port.bytes().all(|c| c.is_ascii_digit())
    {
        h = host;
    }
    let h = h.strip_suffix('.').unwrap_or(h);
    if super::names::valid_name(h) {
        h.to_string()
    } else {
        String::new()
    }
}

static PROTECT_EXTRA: RwLock<Vec<String>> = RwLock::new(Vec::new());

/// protect adds hosts ABA itself needs (the phone alert servers) to the
/// names never blocked; it replaces the last call's.
pub fn protect(hosts: &[String]) {
    let mut list: Vec<String> = Vec::new();
    for s in hosts {
        let h = host_of(s);
        if !h.is_empty() && !list.contains(&h) {
            list.push(h);
        }
    }
    *PROTECT_EXTRA
        .write()
        .unwrap_or_else(PoisonError::into_inner) = list;
}

fn under(name: &str, p: &str) -> bool {
    name == p
        || (name.len() > p.len()
            && name.ends_with(p)
            && name.as_bytes()[name.len() - p.len() - 1] == b'.')
}

/// protected reports whether name is, or is under, a name never blocked.
pub fn protected(name: &str) -> Option<String> {
    if let Some(p) = PROTECTED_HOSTS.iter().find(|p| under(name, p)) {
        return Some(p.to_string());
    }
    let g = PROTECT_EXTRA.read().unwrap_or_else(PoisonError::into_inner);
    g.iter().find(|p| under(name, p)).cloned()
}

/// What the resolver does with a name (Go: `Decision`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Decision {
    pub block: bool,
    pub category: String,
    /// the list entry, allowed site or protected name that decided it
    pub listed: String,
    /// "off", "paused", "allowed", "protected", or "" (looked up)
    pub why: &'static str,
}

/// The filter (Go: `Resolver`).
pub struct Resolver {
    set: RwLock<Option<Arc<Set>>>,
    allow: RwLock<Arc<Vec<String>>>,
    upstreams: RwLock<Arc<Upstreams>>,
    /// Unix seconds; 0 for not paused
    paused: AtomicI64,
    on: AtomicBool,
    pub stats: Stats,
    pub self_ip: IpAddr,
    slow: Mutex<HashMap<SocketAddr, Instant>>,
    /// how long to wait for a server before asking the next one as well
    pub next_after: Duration,
    pub give_up_after: Duration,
}

impl Resolver {
    pub fn new(self_ip: IpAddr) -> Resolver {
        Resolver {
            set: RwLock::new(None),
            allow: RwLock::new(Arc::new(Vec::new())),
            upstreams: RwLock::new(Arc::new(Upstreams::default())),
            paused: AtomicI64::new(0),
            on: AtomicBool::new(false),
            stats: Stats::new(),
            self_ip,
            slow: Mutex::new(HashMap::new()),
            next_after: Duration::from_millis(400),
            give_up_after: Duration::from_secs(4),
        }
    }

    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
    }
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }
    /// Unix seconds, 0 for none.
    pub fn set_paused(&self, until: i64) {
        self.paused.store(until, Ordering::SeqCst);
    }
    pub fn set_set(&self, s: Option<Arc<Set>>) {
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = s;
    }
    pub fn set(&self) -> Option<Arc<Set>> {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    pub fn set_allow(&self, names: &[String]) {
        *self.allow.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(names.to_vec());
    }
    pub fn upstreams(&self) -> Arc<Upstreams> {
        self.upstreams
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// set_upstreams keeps the servers to forward to, without NetShield's own
    /// address, unspecified ones or repeats.
    pub fn set_upstreams(&self, u: &Upstreams) {
        let clean = |list: &[SocketAddr]| {
            let mut out: Vec<SocketAddr> = Vec::new();
            for ap in list {
                let a = ap.ip().to_canonical();
                if a == self.self_ip || a.is_unspecified() {
                    continue;
                }
                let n = match (a, ap) {
                    (IpAddr::V6(_), SocketAddr::V6(v6)) => SocketAddr::V6(*v6),
                    _ => SocketAddr::new(a, ap.port()),
                };
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            out
        };
        let mut n = Upstreams {
            default: clean(&u.default),
            by_domain: Vec::new(),
        };
        for d in &u.by_domain {
            let s = clean(&d.servers);
            if !s.is_empty() {
                n.by_domain.push(DomainServers {
                    suffix: d.suffix.clone(),
                    servers: s,
                });
            }
        }
        let mut g = self
            .upstreams
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if **g != n {
            lk(&self.slow).clear();
        }
        *g = Arc::new(n);
    }

    pub fn decide(&self, name: &str) -> Decision {
        if !self.is_on() {
            return Decision {
                why: "off",
                ..Default::default()
            };
        }
        let p = self.paused.load(Ordering::SeqCst);
        if p != 0 && p > chrono::Utc::now().timestamp() {
            return Decision {
                why: "paused",
                ..Default::default()
            };
        }
        let allow = self
            .allow
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(a) = allow.iter().find(|a| under(name, a)) {
            return Decision {
                listed: a.clone(),
                why: "allowed",
                ..Default::default()
            };
        }
        if let Some(p) = protected(name) {
            return Decision {
                listed: p,
                why: "protected",
                ..Default::default()
            };
        }
        let Some(set) = self.set() else {
            return Decision::default();
        };
        let (cats, listed) = set.lookup(name);
        if cats == 0 {
            return Decision::default();
        }
        let cat = (0..categories().len().min(8))
            .find(|i| cats & (1 << i) != 0)
            .map(|i| categories()[i].id.to_string())
            .unwrap_or_default();
        Decision {
            block: true,
            category: cat,
            listed: listed.to_string(),
            why: "",
        }
    }

    /// handle answers one query; None means no answer at all.
    pub fn handle(&self, msg: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let Some(q) = parse_question(msg) else {
            return refuse_with(msg, 1);
        };
        if q.class != 1 {
            return self.forward(msg, &q, tcp, true);
        }
        if q.name == CHECK_NAME {
            let ip: Option<Vec<u8>> = if q.qtype == 1 || q.qtype == 255 {
                match self.self_ip {
                    IpAddr::V4(v4) => Some(v4.octets().to_vec()),
                    IpAddr::V6(v6) => Some(v6.octets().to_vec()),
                }
            } else {
                None
            };
            return Some(reply(msg, &q, 0, ip.as_deref(), 5));
        }
        if q.name == "use-application-dns.net" && self.is_on() {
            return Some(reply(msg, &q, 3, None, 60)); // turns off Firefox's own DoH
        }
        let d = self.decide(&q.name);
        if !d.block {
            return self.forward(msg, &q, tcp, true);
        }
        self.stats.block(&q.name, &d.listed, &d.category);
        let ip: Option<&[u8]> = match q.qtype {
            1 => Some(&[0; 4]),
            28 => Some(&[0; 16]),
            _ => None,
        };
        Some(reply(msg, &q, 0, ip, 60))
    }

    fn order(&self, list: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let mut slow = lk(&self.slow);
        if slow.is_empty() {
            return list;
        }
        let now = Instant::now();
        let (mut fast, mut late) = (Vec::new(), Vec::new());
        for a in list {
            if slow.get(&a).is_some_and(|u| now < *u) {
                late.push(a);
            } else {
                slow.remove(&a);
                fast.push(a);
            }
        }
        fast.extend(late);
        fast
    }

    fn mark_slow(&self, list: &[SocketAddr]) {
        let mut slow = lk(&self.slow);
        for a in list {
            slow.insert(*a, Instant::now() + Duration::from_secs(600));
        }
    }

    fn forward(&self, msg: &[u8], q: &Question, tcp: bool, parsed: bool) -> Option<Vec<u8>> {
        let (primary, rest) = self.upstreams().for_parts(&q.name);
        let mut servers = self.order(primary);
        servers.extend(self.order(rest));
        let start = Instant::now();
        let r = if servers.is_empty() {
            Err("no DNS server to ask".to_string())
        } else if tcp {
            self.ask_tcp(msg, &servers, q, parsed)
        } else {
            self.ask_udp(msg, &servers, q, parsed)
        };
        self.stats.forwarded(start.elapsed(), r.is_ok());
        match r {
            Ok(b) => Some(b),
            Err(_) if parsed => Some(reply(msg, q, 2, None, 0)),
            Err(_) => None,
        }
    }

    /// ask_udp asks the servers in turn, the next one as well each time one
    /// is slower than next_after; the first answer wins, and the ones that
    /// lost to a later server are tried last for 10 minutes.
    fn ask_udp(
        &self,
        msg: &[u8],
        servers: &[SocketAddr],
        q: &Question,
        parsed: bool,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + self.give_up_after;
        let (tx, rx) = mpsc::channel::<(usize, Result<Vec<u8>, String>)>();
        let mut failed = vec![false; servers.len()];
        let (mut launched, mut n_failed) = (0, 0);
        let mut last_err = String::from("timed out");
        let mut next_launch = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(last_err);
            }
            if launched < servers.len() && now >= next_launch {
                let (i, s, m, q, tx) = (
                    launched,
                    servers[launched],
                    msg.to_vec(),
                    q.clone(),
                    tx.clone(),
                );
                std::thread::spawn(move || {
                    let _ = tx.send((i, exchange_udp(s, &m, &q, parsed, deadline)));
                });
                launched += 1;
                next_launch = now + self.next_after;
            }
            let wait = if launched < servers.len() {
                next_launch.min(deadline)
            } else {
                deadline
            };
            match rx.recv_timeout(wait.saturating_duration_since(Instant::now())) {
                Ok((i, Ok(b))) => {
                    let slow: Vec<SocketAddr> =
                        (0..i).filter(|j| !failed[*j]).map(|j| servers[j]).collect();
                    if !slow.is_empty() {
                        self.mark_slow(&slow);
                    }
                    return Ok(b);
                }
                Ok((i, Err(e))) => {
                    failed[i] = true;
                    n_failed += 1;
                    last_err = e;
                    if n_failed == servers.len() {
                        return Err(last_err);
                    }
                    if launched == n_failed {
                        next_launch = Instant::now(); // every one asked failed: the next now
                    }
                }
                Err(_) => {}
            }
        }
    }

    fn ask_tcp(
        &self,
        msg: &[u8],
        servers: &[SocketAddr],
        q: &Question,
        parsed: bool,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + self.give_up_after;
        let mut last = String::from("timed out");
        for s in servers {
            match exchange_tcp(*s, msg, q, parsed, deadline) {
                Ok(b) => return Ok(b),
                Err(e) => last = e,
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        Err(last)
    }
}

impl Upstreams {
    /// for_parts: the servers for name's DNS suffix (the longest one that
    /// matches), and the default ones not among them.
    pub fn for_parts(&self, name: &str) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
        let mut best: Option<&DomainServers> = None;
        for d in &self.by_domain {
            if under(name, &d.suffix) && best.is_none_or(|b| b.suffix.len() < d.suffix.len()) {
                best = Some(d);
            }
        }
        let primary = best.map(|b| b.servers.clone()).unwrap_or_default();
        let mut rest = Vec::new();
        for a in &self.default {
            if !primary.contains(a) && !rest.contains(a) {
                rest.push(*a);
            }
        }
        (primary, rest)
    }
}

fn new_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(Instant::now().elapsed().as_nanos());
    (h.finish() >> 32) as u16
}

fn left(deadline: Instant) -> Result<Duration, String> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d.is_zero() {
        Err("timed out".into())
    } else {
        Ok(d)
    }
}

fn exchange_udp(
    s: SocketAddr,
    msg: &[u8],
    q: &Question,
    check: bool,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if s.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let c = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    c.connect(s).map_err(|e| e.to_string())?;
    let mut out = msg.to_vec();
    let id = new_id();
    put16(&mut out, id);
    c.send(&out).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 0xffff];
    loop {
        c.set_read_timeout(Some(left(deadline)?))
            .map_err(|e| e.to_string())?;
        let n = c.recv(&mut buf).map_err(|e| e.to_string())?;
        let b = &buf[..n];
        if n < 12 || be16(b) != id || b[2] & 0x80 == 0 || (check && !same_question(b, q)) {
            continue;
        }
        let rc = b[3] & 0x0f;
        if rc == 2 || rc == 5 {
            return Err(format!("{s} couldn't answer"));
        }
        let mut resp = b.to_vec();
        put16(&mut resp, q.id);
        return Ok(resp);
    }
}

fn exchange_tcp(
    s: SocketAddr,
    msg: &[u8],
    q: &Question,
    check: bool,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let e = |e: std::io::Error| e.to_string();
    let mut c = TcpStream::connect_timeout(&s, left(deadline)?).map_err(e)?;
    c.set_read_timeout(Some(left(deadline)?)).map_err(e)?;
    c.set_write_timeout(Some(left(deadline)?)).map_err(e)?;
    let mut out = msg.to_vec();
    let id = new_id();
    put16(&mut out, id);
    let mut frame = (out.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(&out);
    c.write_all(&frame).map_err(e)?;
    let mut hdr = [0u8; 2];
    c.read_exact(&mut hdr).map_err(e)?;
    let mut buf = vec![0u8; be16(&hdr) as usize];
    c.read_exact(&mut buf).map_err(e)?;
    if buf.len() < 12 || be16(&buf) != id || (check && !same_question(&buf, q)) {
        return Err(format!("{s} sent an answer to something else"));
    }
    put16(&mut buf, q.id);
    Ok(buf)
}

/// The query NetShield asks itself to see it's reachable.
pub fn check_query() -> Vec<u8> {
    let mut m = vec![0xAB, 0xA0, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for l in CHECK_NAME.split('.') {
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

/// reach asks NetShield's address for the check name; Ok if anything answers.
pub fn reach(addr: SocketAddr, timeout: Duration) -> std::io::Result<()> {
    let c = UdpSocket::bind("0.0.0.0:0")?;
    c.connect(addr)?;
    c.set_read_timeout(Some(timeout))?;
    c.send(&check_query())?;
    let mut buf = [0u8; 512];
    loop {
        let n = c.recv(&mut buf)?;
        if n >= 12 && buf[0] == 0xAB && buf[1] == 0xA0 && buf[2] & 0x80 != 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netshield::list::{hash, merge};

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.extend_from_slice(&[0, 0, qtype as u8, 0, 1]);
        m
    }

    #[test]
    fn parses_and_answers() {
        let m = query("Ads.Example.COM", 1);
        let q = parse_question(&m).unwrap();
        assert_eq!(
            (q.name.as_str(), q.qtype, q.class, q.id, q.rd),
            ("ads.example.com", 1, 1, 0x1234, true)
        );
        let r = reply(&m, &q, 0, Some(&[0; 4]), 60);
        assert_eq!(&r[2..4], &[0x81, 0x80]);
        assert_eq!(be16(&r[6..]), 1);
        assert_eq!(&r[r.len() - 4..], &[0, 0, 0, 0]);
        let nx = reply(&m, &q, 3, None, 60);
        assert_eq!((be16(&nx[6..]), be16(&nx[8..])), (0, 1));
        let t = truncate(&r);
        assert_eq!(t.len(), q.end);
        assert!(t[2] & 2 != 0);
        assert_eq!(refuse_with(&r, 5), None);
        assert_eq!(refuse_with(&m, 5).unwrap()[3] & 0x0f, 5);
    }

    #[test]
    fn decides() {
        let r = Resolver::new("127.97.98.97".parse().unwrap());
        assert_eq!(r.decide("ads.example.com").why, "off");
        r.set_on(true);
        let i = categories().iter().position(|c| c.id == "ads").unwrap();
        r.set_set(Some(Arc::new(merge(&[(
            vec![hash("example.com")],
            1 << i,
        )]))));
        let d = r.decide("ads.example.com");
        assert!(d.block);
        assert_eq!(
            (d.category.as_str(), d.listed.as_str()),
            ("ads", "example.com")
        );
        r.set_allow(&["example.com".into()]);
        assert_eq!(r.decide("ads.example.com").why, "allowed");
        r.set_allow(&[]);
        r.set_paused(chrono::Utc::now().timestamp() + 60);
        assert_eq!(r.decide("ads.example.com").why, "paused");
        r.set_paused(chrono::Utc::now().timestamp() - 60);
        assert!(r.decide("ads.example.com").block);
        assert_eq!(r.decide("x.github.com").why, "protected");
        assert!(!r.decide("notexample.com").block);
        let ans = r.handle(&query("ads.example.com", 28), false).unwrap();
        assert_eq!(&ans[ans.len() - 16..], &[0u8; 16]);
        assert_eq!(r.stats.snapshot().blocked_total, 1);
        let chk = r.handle(&check_query(), false).unwrap();
        assert_eq!(&chk[chk.len() - 4..], &[127, 97, 98, 97]);
    }

    #[test]
    fn hosts_and_suffixes() {
        assert_eq!(
            host_of("https://ntfy.example.org:8443/x"),
            "ntfy.example.org"
        );
        assert_eq!(host_of("smtp.example.com:587"), "smtp.example.com");
        protect(&["https://ntfy.example.org/".into()]);
        assert!(protected("a.ntfy.example.org").is_some());
        protect(&[]);
        let u = Upstreams {
            default: vec![
                "1.1.1.1:53".parse().unwrap(),
                "10.0.0.1:53".parse().unwrap(),
            ],
            by_domain: vec![DomainServers {
                suffix: "corp.example".into(),
                servers: vec!["10.0.0.1:53".parse().unwrap()],
            }],
        };
        let (p, rest) = u.for_parts("x.corp.example");
        assert_eq!((p.len(), rest.len()), (1, 1));
    }

    #[test]
    fn forwards_through_a_fake_upstream() {
        let up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = up.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (n, from) = up.recv_from(&mut b).unwrap();
            let q = parse_question(&b[..n]).unwrap();
            let r = reply(&b[..n], &q, 0, Some(&[93, 184, 216, 34]), 30);
            up.send_to(&r, from).unwrap();
        });
        let r = Resolver::new("127.97.98.97".parse().unwrap());
        r.set_on(true);
        r.set_upstreams(&Upstreams {
            default: vec![at],
            by_domain: vec![],
        });
        let ans = r.handle(&query("example.org", 1), false).unwrap();
        assert_eq!(be16(&ans), 0x1234);
        assert_eq!(&ans[ans.len() - 4..], &[93, 184, 216, 34]);
        assert_eq!(r.stats.snapshot().answered, 1);
    }
}
