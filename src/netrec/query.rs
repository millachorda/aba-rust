use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use chrono::TimeDelta;

use super::{
    Burst, Dest, Inner, Lapse, Lookup, Proc, Record, SAME_START, Time, local_network, near,
};

/// One process of the program being looked into (the one caught, and those
/// frozen with it). What they started is found by the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub pid: u32,
    /// None if unknown (it had exited).
    pub start: Option<Time>,
}

/// Asks what the members, and everything they started, sent between `from`
/// and `to`.
#[derive(Debug, Clone)]
pub struct Query {
    pub members: Vec<Member>,
    pub from: Time,
    pub to: Time,
}

/// What one process sent to one address over the time asked about (Go:
/// `Send`, renamed: it clashes with the prelude's `Send`).
#[derive(Debug, Clone)]
pub struct Sent {
    pub pid: u32,
    pub image: String,
    /// How it's known to be part of the program when it isn't a member
    /// itself: "started by pid 812".
    pub via: String,
    /// None: more addresses than the record keeps apart.
    pub remote: Option<SocketAddr>,
    /// The name it was looked up by, if the record saw that (the last one,
    /// if more).
    pub name: String,
    pub udp: bool,
    /// On a local network (see `local_network`).
    pub lan: bool,
    pub first: Time,
    pub last: Time,
    pub bytes: i64,
    pub sends: usize,
    /// Connections it opened.
    pub conns: usize,
    pub(super) bursts: Vec<Burst>,
    /// Per burst: the name it had looked the address up by.
    names: Vec<String>,
    /// The name anyone looked it up by.
    global: String,
}

impl Sent {
    /// The name (or names) of the address in what it sent at t or later:
    /// "discord.com".
    pub fn name_since(&self, t: Time) -> String {
        self.names_from(Some(t))
    }

    /// `name_since`, with None for "all of it" (Go's zero time).
    fn names_from(&self, t: Option<Time>) -> String {
        let mut out: Vec<&str> = Vec::new();
        for (b, n) in self.bursts.iter().zip(&self.names) {
            if t.is_some_and(|t| b.to < t) || n.is_empty() {
                continue;
            }
            if out.last() != Some(&n.as_str()) {
                out.push(n);
            }
        }
        if out.is_empty() {
            return self.global.clone();
        }
        if out.len() > 2 {
            out.truncate(2);
            out.push("…");
        }
        out.join(" / ")
    }

    /// Parts what it sent before t from what it sent at t or later (a burst
    /// that began before t and went on after counts as after). Either can be
    /// empty: then it's None.
    pub fn split(&self, t: Time) -> (Option<Sent>, Option<Sent>) {
        let part = |keep: &dyn Fn(&Burst) -> bool| -> Option<Sent> {
            let mut x = self.clone();
            x.bursts.clear();
            x.names.clear();
            x.bytes = 0;
            let (mut first, mut last) = (None::<Time>, None::<Time>);
            for (b, n) in self.bursts.iter().zip(&self.names) {
                if !keep(b) {
                    continue;
                }
                x.bursts.push(*b);
                x.names.push(n.clone());
                x.bytes += b.bytes;
                if first.is_none_or(|f| b.from < f) {
                    first = Some(b.from);
                }
                if last.is_none_or(|l| b.to > l) {
                    last = Some(b.to);
                }
            }
            x.first = first?;
            x.last = last?;
            x.name = x.names_from(None);
            if x.bursts.len() != self.bursts.len() {
                x.sends = 0;
                x.conns = 0;
            }
            Some(x)
        };
        (part(&|b| b.to < t), part(&|b| b.to >= t))
    }

    /// When it first sent something at t or later.
    pub fn first_since(&self, t: Time) -> Option<Time> {
        let b = self.bursts.iter().find(|b| b.to >= t)?;
        Some(if b.from < t { t } else { b.from })
    }

    /// Says whether it sent anything at t or later (a connection opened
    /// counts), and roughly how much: a burst that began before t is counted
    /// whole.
    pub fn since(&self, t: Time) -> (i64, bool) {
        if self.last < t {
            return (0, false);
        }
        let mut bytes = 0;
        let mut any = false;
        for b in self.bursts.iter().filter(|b| b.to >= t) {
            bytes += b.bytes;
            any = true;
        }
        (bytes, any)
    }

    /// The address in words: "discord.com (162.159.135.232:443)" (Go:
    /// `Where`; `where` is a Rust keyword).
    pub fn where_(&self) -> String {
        match self.remote {
            None => "other addresses".to_string(),
            Some(a) if !self.name.is_empty() => format!("{} ({a})", self.name),
            Some(a) => a.to_string(),
        }
    }

    /// The name, or the address without its port.
    pub fn host(&self) -> String {
        match self.remote {
            _ if !self.name.is_empty() => self.name.clone(),
            Some(a) => a.ip().to_string(),
            None => "other addresses".to_string(),
        }
    }
}

/// What the record can say (Go: `Result`, renamed: it clashes with the
/// prelude's `Result`).
#[derive(Debug, Clone, Default)]
pub struct QueryResult {
    pub running: bool,
    /// Why it isn't running.
    pub why: String,
    /// Running unbroken since.
    pub began: Option<Time>,
    /// Moments in the time asked about when sends may have been missed.
    pub lapses: Vec<Lapse>,
    /// Set when what happened in part of the time asked about may be gone
    /// (processes forgotten to stay within the limits).
    pub forgot: Option<Time>,
    /// Set when the record couldn't make sure the last moments had reached it.
    pub behind: bool,
    pub sends: Vec<Sent>,
}

/// The name looked up last before at (a moment's slack: the answer and the
/// connection are reported by different parts of the system), or the first
/// one looked up after.
fn name_at(l: &[Lookup], at: Time) -> String {
    let slack = at + TimeDelta::milliseconds(100);
    l.iter()
        .rev()
        .find(|x| x.at <= slack)
        .or(l.first())
        .map(|x| x.name.clone())
        .unwrap_or_default()
}

/// How long a query waits for the last moments to come in.
const CATCH_UP_WAIT: Duration = Duration::from_secs(4);

impl Record {
    /// Answers q. It never guesses: a send is listed only if it was
    /// certainly one of the members', or of what they started.
    pub fn query(&self, q: &Query) -> QueryResult {
        // Called without the lock: it waits for the reader, which needs it.
        let catch_up = self.lock().catch_up.clone();
        let behind = catch_up.is_some_and(|c| !c(CATCH_UP_WAIT));

        let r = self.lock();
        let mut res = QueryResult {
            running: r.began.is_some(),
            why: r.why.clone(),
            began: r.began,
            behind,
            ..Default::default()
        };
        res.lapses = r
            .lapses
            .iter()
            .filter(|l| l.to >= q.from && l.from <= q.to)
            .cloned()
            .collect();
        if let Some(f) = r.forgot
            && f > q.from
        {
            res.forgot = Some(f);
        }

        // The members' processes, and everything started by one of them,
        // keyed by (pid, index in procs[pid]).
        let mut inn: HashMap<(u32, usize), String> = HashMap::new(); // -> how it's theirs ("" if a member)
        let mut from: HashMap<(u32, usize), Time> = HashMap::new();
        let member = |p: &Proc| -> Option<Time> {
            for m in q.members.iter().filter(|m| m.pid == p.pid) {
                match (p.start, m.start) {
                    (Some(ps), Some(ms)) => {
                        if near(ps, ms) {
                            return Some(ps);
                        }
                    }
                    (_, None) => {
                        // The member had exited when the autopsy asked: only
                        // a process the record knows the life of can be
                        // pinned on it, and only if it lived in the time
                        // asked about.
                        if let Some(ps) = p.start
                            && p.exit.is_none_or(|e| e >= q.from)
                            && ps <= q.to
                        {
                            return Some(ps);
                        }
                    }
                    (None, Some(ms)) => {
                        // Never heard to start: what it did once the member
                        // was running is the member's (the number was free
                        // before).
                        if p.last >= ms {
                            return Some(ms);
                        }
                    }
                }
            }
            None
        };
        let mut changed = true;
        while changed {
            changed = false;
            for (&pid, list) in &r.procs {
                for (i, p) in list.iter().enumerate() {
                    let key = (pid, i);
                    if inn.contains_key(&key) {
                        continue;
                    }
                    if let Some(t) = member(p) {
                        inn.insert(key, String::new());
                        from.insert(key, t);
                        changed = true;
                        continue;
                    }
                    let Some(ps) = p.start else { continue };
                    if p.ppid == 0 {
                        continue;
                    }
                    let parent_in = match r.find(p.ppid, ps, None) {
                        Some(j) if (p.ppid, j) != key => inn.contains_key(&(p.ppid, j)),
                        // Its parent isn't in the record: one of the members
                        // still counts, if it was running then.
                        _ => q
                            .members
                            .iter()
                            .any(|m| m.pid == p.ppid && m.start.is_some_and(|s| ps >= s)),
                    };
                    if parent_in {
                        inn.insert(key, format!("started by pid {}", p.ppid));
                        from.insert(key, ps);
                        changed = true;
                    }
                }
            }
        }

        for (key, via) in &inn {
            let p = &r.procs[&key.0][key.1];
            let mut lo = q.from;
            let t = from[key];
            if t > lo {
                lo = t - SAME_START;
            }
            for d in p.dests.values().chain(p.other.as_ref()) {
                if let Some(s) = r.sent(p, d, via, lo, q.to) {
                    res.sends.push(s);
                }
            }
        }
        // Go's zero AddrPort prints as "invalid AddrPort".
        let key = |s: &Sent| {
            s.remote
                .map_or("invalid AddrPort".to_string(), |a| a.to_string())
        };
        res.sends
            .sort_by(|a, b| a.first.cmp(&b.first).then_with(|| key(a).cmp(&key(b))));
        res
    }
}

impl Inner {
    /// What p sent to d between lo and to, if anything.
    fn sent(&self, p: &Proc, d: &Dest, via: &str, lo: Time, to: Time) -> Option<Sent> {
        let mut looked: &[Lookup] = &[];
        let mut lan = false;
        let mut global = String::new();
        if let Some(a) = d.addr {
            let ip = a.ip();
            lan = local_network(ip);
            looked = p.names.get(&ip).map_or(&[], |v| v);
            global = self
                .names
                .get(&ip)
                .or_else(|| self.old.get(&ip))
                .cloned()
                .unwrap_or_default();
        }
        let all: Vec<Burst> = d.older.iter().chain(&d.bursts).copied().collect();
        let mut bursts = Vec::new();
        let mut names = Vec::new();
        let mut bytes = 0;
        let (mut first, mut last) = (None::<Time>, None::<Time>);
        for b in all.iter().filter(|b| b.to >= lo && b.from <= to) {
            bursts.push(*b);
            names.push(name_at(looked, b.from));
            bytes += b.bytes;
            if first.is_none_or(|f| b.from < f) {
                first = Some(b.from);
            }
            if last.is_none_or(|l| b.to > l) {
                last = Some(b.to);
            }
        }
        let first = first?.max(lo);
        let complete = bytes == d.bytes || bursts.len() == all.len();
        let mut s = Sent {
            pid: p.pid,
            image: p.image.clone(),
            via: via.to_string(),
            remote: d.addr,
            name: String::new(),
            udp: d.udp,
            lan,
            first,
            last: last?,
            bytes,
            sends: if complete { d.sends } else { 0 },
            conns: if complete { d.conns } else { 0 },
            bursts,
            names,
            global,
        };
        s.name = s.names_from(None);
        if let Some(i) = s.name.rfind(" / ") {
            s.name = s.name[i + 3..].to_string();
        }
        Some(s)
    }
}
