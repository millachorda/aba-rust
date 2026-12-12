//! ABA's network record (Go: `internal/netrec`): a small note, kept in
//! memory, of which programs sent something over the network, where to, when
//! and roughly how much.
//!
//! Like the flight recorder (package recorder) it never raises an alert and
//! never acts, and it isn't detection: it's read only after a catch, by the
//! autopsy (package autopsy), to answer "did anything leave this PC before ABA
//! froze it?". That answer is only worth something if the record was running
//! the whole time that matters and lost nothing, so it keeps track of that
//! too: when it began, and every moment it may have missed something.
//!
//! What it keeps is bounded: per process, the addresses it sent to (at most
//! `MAX_DESTS`, the rest counted together), a few bursts of sending per
//! address, and its parent, so what a program started is found too. Processes
//! are forgotten a while after they exit (`KEEP_EXITED`).
//!
//! How sends are noticed is up to each operating system's watcher (Windows'
//! own event tracing, in `watch_windows.rs`); they all report here.

mod dns;
mod query;
mod watch_windows;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Local, TimeDelta};

pub use dns::dns_addrs;
pub use query::{Member, Query, QueryResult, Sent};
pub use watch_windows::{SESSION_NAME, watch};

type Time = DateTime<Local>;

// Limits on what's kept.
/// Addresses kept per process; sends to more are counted together.
const MAX_DESTS: usize = 64;
/// Bursts kept per address; older ones are merged into one.
const MAX_BURSTS: usize = 8;
/// Sends to one address this far apart start a new burst.
const BURST_GAP: TimeDelta = TimeDelta::seconds(1);
/// Processes kept at most (most never send anything).
const MAX_PROCS: usize = 20000;
const KEEP_EXITED: TimeDelta = TimeDelta::hours(3);
/// DNS answers kept for naming addresses.
const MAX_NAMES: usize = 4096;
/// Per process.
const MAX_PROC_NAME: usize = 32;
/// What a process sent is still flushed out by the system a moment after it
/// exits.
const EXIT_SLACK: TimeDelta = TimeDelta::seconds(2);
/// How far apart two reports of one start time may be.
const SAME_START: TimeDelta = TimeDelta::seconds(1);
/// How many names are kept per address of one process.
const MAX_LOOKUPS: usize = 4;

/// A stretch of time the record may have missed sends in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lapse {
    pub from: Time,
    pub to: Time,
    pub why: String,
}

#[derive(Debug, Clone, Copy)]
struct Burst {
    from: Time,
    to: Time,
    bytes: i64,
}

/// A name a process looked up, and when.
#[derive(Debug, Clone)]
struct Lookup {
    name: String,
    at: Time,
}

#[derive(Debug, Default)]
struct Dest {
    /// None: "other addresses" (more than `MAX_DESTS`).
    addr: Option<SocketAddr>,
    udp: bool,
    bytes: i64,
    sends: usize,
    conns: usize,
    bursts: Vec<Burst>,
    /// The bursts merged to stay within `MAX_BURSTS`.
    older: Option<Burst>,
}

#[derive(Debug)]
struct Proc {
    /// Identity in the record (Go used the pointer).
    id: u64,
    pid: u32,
    ppid: u32,
    /// None: unknown (the record never heard it start).
    start: Option<Time>,
    exit: Option<Time>,
    image: String,
    dests: HashMap<SocketAddr, Dest>,
    other: Option<Dest>,
    /// The names it looked up, per address, with when: one address can serve
    /// many names (a CDN), and the one it looked up just before connecting is
    /// the one it meant.
    names: HashMap<IpAddr, Vec<Lookup>>,
    /// Its first and last activity.
    first: Time,
    last: Time,
}

impl Proc {
    fn new(pid: u32, ppid: u32, start: Option<Time>, image: &str, at: Time) -> Proc {
        Proc {
            id: 0,
            pid,
            ppid,
            start,
            exit: None,
            image: image.to_string(),
            dests: HashMap::new(),
            other: None,
            names: HashMap::new(),
            first: at,
            last: at,
        }
    }
}

/// How the autopsy makes sure what happened up to now has come in; false if
/// it couldn't make sure within the time given.
pub type CatchUp = Arc<dyn Fn(Duration) -> bool + Send + Sync>;

/// The network record. Safe for concurrent use.
pub struct Record {
    inner: Mutex<Inner>,
}

struct Inner {
    /// By PID, oldest first.
    procs: HashMap<u32, Vec<Proc>>,
    nprocs: usize,
    next_id: u64,
    /// When the record began, unbroken since; None: not running.
    began: Option<Time>,
    /// Why it isn't running.
    why: String,
    lapses: Vec<Lapse>,
    /// What happened before this may be gone (a process forgotten to stay
    /// within the limits).
    forgot: Option<Time>,
    names: HashMap<IpAddr, String>,
    /// The previous generation of names.
    old: HashMap<IpAddr, String>,
    /// Set by the watcher: waits until everything that happened up to now
    /// has reached the record.
    catch_up: Option<CatchUp>,
    now: Box<dyn Fn() -> Time + Send>,
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

impl Record {
    /// Makes an empty record. It isn't running until `began` says so.
    pub fn new() -> Record {
        Record {
            inner: Mutex::new(Inner {
                procs: HashMap::new(),
                nprocs: 0,
                next_id: 0,
                began: None,
                why: "it hasn't started".to_string(),
                lapses: Vec::new(),
                forgot: None,
                names: HashMap::new(),
                old: HashMap::new(),
                catch_up: None,
                now: Box::new(Local::now),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Says the record is running, unbroken, from at on. catch_up (may be
    /// None) is how the autopsy makes sure what happened up to now has come in.
    pub fn began(&self, at: Time, catch_up: Option<CatchUp>) {
        let mut r = self.lock();
        r.began = Some(at);
        r.why = String::new();
        r.catch_up = catch_up;
    }

    /// Says the record isn't running from at on, and why.
    pub fn stopped(&self, at: Time, why: &str) {
        let mut r = self.lock();
        if r.began.is_some() {
            r.lapses.push(Lapse {
                from: at,
                to: at,
                why: why.to_string(),
            });
        }
        r.began = None;
        r.why = why.to_string();
        r.catch_up = None;
    }

    /// Says sends between from and to may have been missed.
    pub fn lost(&self, from: Time, to: Time, why: &str) {
        let mut r = self.lock();
        if let Some(l) = r.lapses.last_mut()
            && l.why == why
            && from <= l.to + TimeDelta::seconds(1)
        {
            if to > l.to {
                l.to = to;
            }
            return;
        }
        r.lapses.push(Lapse {
            from,
            to,
            why: why.to_string(),
        });
        if r.lapses.len() > 1000 {
            let n = r.lapses.len() - 1000;
            r.lapses.drain(..n);
        }
    }

    /// Records that a process started (or was already running when the
    /// record began).
    pub fn started(&self, pid: u32, ppid: u32, start: Time, image: &str) {
        let mut r = self.lock();
        if let Some(list) = r.procs.get_mut(&pid) {
            for p in list.iter_mut() {
                if let Some(ps) = p.start
                    && near(ps, start)
                {
                    if p.image.is_empty() {
                        p.image = image.to_string();
                    }
                    return; // heard twice (a start event and the first look around)
                }
                if p.start.is_none() && p.exit.is_none() && p.first >= start - SAME_START {
                    // Its sends came in before its start (the system's
                    // reports can arrive out of order): the same process.
                    p.ppid = ppid;
                    p.start = Some(start);
                    p.image = image.to_string();
                    return;
                }
            }
        }
        r.add(Proc::new(pid, ppid, Some(start), image, start));
    }

    /// Records that a process exited.
    pub fn exited(&self, pid: u32, start: Time, exit: Time) {
        let mut r = self.lock();
        if let Some(i) = r.find(pid, exit, Some(start)) {
            let p = &mut r.procs.get_mut(&pid).expect("found")[i];
            if p.exit.is_none() {
                p.exit = Some(exit);
                if exit > p.last {
                    p.last = exit;
                }
            }
        }
    }

    /// Records that pid sent bytes to remote at at. conn: it's the start of a
    /// connection, not data (bytes is 0 then). Sends that stay on this PC, or
    /// go to no one device (multicast, broadcast), aren't kept.
    pub fn send(&self, at: Time, pid: u32, remote: SocketAddr, bytes: i64, conn: bool, udp: bool) {
        if ignored(remote.ip()) {
            return;
        }
        let mut r = self.lock();
        let i = match r.find(pid, at, None) {
            Some(i) => i,
            None => {
                let id = r.add(Proc::new(pid, 0, None, "", at));
                match r
                    .procs
                    .get(&pid)
                    .and_then(|l| l.iter().position(|p| p.id == id))
                {
                    Some(i) => i,
                    None => return, // forgotten at once to stay within the limits
                }
            }
        };
        let p = &mut r.procs.get_mut(&pid).expect("found")[i];
        if at > p.last {
            p.last = at;
        }
        if at < p.first {
            p.first = at;
        }
        let d = if p.dests.contains_key(&remote) || p.dests.len() < MAX_DESTS {
            p.dests.entry(remote).or_insert_with(|| Dest {
                addr: Some(remote),
                udp,
                ..Default::default()
            })
        } else {
            p.other.get_or_insert_with(Dest::default)
        };
        d.add(at, bytes, conn);
    }

    /// Records the addresses a name resolved to, for pid.
    pub fn resolved(&self, at: Time, pid: u32, name: &str, addrs: &[IpAddr]) {
        if name.is_empty() || addrs.is_empty() {
            return;
        }
        let mut r = self.lock();
        for a in addrs {
            if r.names.len() >= MAX_NAMES {
                r.old = std::mem::take(&mut r.names);
            }
            r.names.insert(a.to_canonical(), name.to_string());
        }
        if let Some(i) = r.find(pid, at, None) {
            let p = &mut r.procs.get_mut(&pid).expect("found")[i];
            for a in addrs {
                let a = a.to_canonical();
                if !p.names.contains_key(&a) && p.names.len() >= MAX_PROC_NAME {
                    continue;
                }
                let l = p.names.entry(a).or_default();
                if l.last().is_some_and(|x| x.name == name) {
                    continue; // looked up again
                }
                l.push(Lookup {
                    name: name.to_string(),
                    at,
                });
                if l.len() > MAX_LOOKUPS {
                    l.remove(0);
                }
            }
        }
    }

    /// Forgets processes that exited more than `KEEP_EXITED` ago (and those
    /// never heard to start or exit, quiet as long); the service calls it now
    /// and then.
    pub fn prune(&self) {
        let mut r = self.lock();
        let now = (r.now)();
        let old: Vec<(u32, u64)> = r
            .procs
            .values()
            .flatten()
            .filter(|p| (p.exit.is_some() || p.start.is_none()) && now - p.last > KEEP_EXITED)
            .map(|p| (p.pid, p.id))
            .collect();
        for (pid, id) in old {
            r.forget(pid, id);
        }
        r.lapses.retain(|l| now - l.to < TimeDelta::hours(24));
    }

    /// Summarises the record.
    pub fn status(&self) -> Status {
        let r = self.lock();
        Status {
            running: r.began.is_some(),
            since: r.began,
            why: r.why.clone(),
            procs: r.nprocs,
            sending: r
                .procs
                .values()
                .flatten()
                .filter(|p| !p.dests.is_empty() || p.other.is_some())
                .count(),
        }
    }
}

impl Inner {
    /// The process pid that was running at at (and started at start, if
    /// that's known), as its index in `procs[pid]`.
    fn find(&self, pid: u32, at: Time, start: Option<Time>) -> Option<usize> {
        let list = self.procs.get(&pid)?;
        for (i, p) in list.iter().enumerate().rev() {
            if let (Some(s), Some(ps)) = (start, p.start) {
                if near(ps, s) {
                    return Some(i);
                }
                continue;
            }
            if let Some(ps) = p.start
                && at < ps - SAME_START
            {
                continue;
            }
            if let Some(e) = p.exit
                && at > e + EXIT_SLACK
            {
                continue;
            }
            return Some(i);
        }
        None
    }

    /// Adds p and returns its id.
    fn add(&mut self, mut p: Proc) -> u64 {
        self.next_id += 1;
        p.id = self.next_id;
        self.procs.entry(p.pid).or_default().push(p);
        self.nprocs += 1;
        if self.nprocs > MAX_PROCS {
            self.trim(MAX_PROCS * 9 / 10);
        }
        self.next_id
    }

    /// Forgets exited processes, longest gone first, until at most n are
    /// left, and remembers that what happened before then may be gone.
    fn trim(&mut self, n: usize) {
        let mut gone: Vec<(Time, u32, u64)> = self
            .procs
            .values()
            .flatten()
            .filter(|p| p.exit.is_some() || p.start.is_none())
            .map(|p| (p.last, p.pid, p.id))
            .collect();
        gone.sort_by_key(|g| g.0);
        for (_, pid, id) in gone {
            if self.nprocs <= n {
                break;
            }
            self.forget(pid, id);
        }
    }

    fn forget(&mut self, pid: u32, id: u64) {
        let Some(list) = self.procs.get_mut(&pid) else {
            return;
        };
        let Some(i) = list.iter().position(|p| p.id == id) else {
            return;
        };
        let p = list.remove(i);
        if list.is_empty() {
            self.procs.remove(&pid);
        }
        self.nprocs -= 1;
        if self.forgot.is_none_or(|f| p.last > f) {
            self.forgot = Some(p.last);
        }
    }
}

impl Dest {
    fn add(&mut self, at: Time, bytes: i64, conn: bool) {
        if conn {
            self.conns += 1;
        } else {
            self.sends += 1;
            self.bytes += bytes;
        }
        if !conn && let Some(b) = self.bursts.last_mut() {
            // (A new connection starts a burst of its own: it may be to
            // another name at the same address.)
            if at >= b.from && at - b.to <= BURST_GAP {
                if at > b.to {
                    b.to = at;
                }
                b.bytes += bytes;
                return;
            }
        }
        self.bursts.push(Burst {
            from: at,
            to: at,
            bytes,
        });
        self.bursts.sort_by_key(|b| b.from);
        if self.bursts.len() > MAX_BURSTS {
            let b = self.bursts.remove(0);
            let o = self.older.get_or_insert(Burst {
                from: b.from,
                to: b.to,
                bytes: 0,
            });
            if b.from < o.from {
                o.from = b.from;
            }
            if b.to > o.to {
                o.to = b.to;
            }
            o.bytes += b.bytes;
        }
    }
}

/// Says whether a send to a stays on this PC (loopback, which is also where
/// the miner trap's fake pool lives) or goes to no one device in particular
/// (multicast, broadcast): those never count as leaving it.
pub fn ignored(a: IpAddr) -> bool {
    match a.to_canonical() {
        IpAddr::V4(v) => {
            v.is_loopback() || v.is_unspecified() || v.is_multicast() || v.is_broadcast()
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_multicast(),
    }
}

/// Says whether a is on a local network (a router, a printer, a proxy): it
/// left this PC, but maybe not the building.
pub fn local_network(a: IpAddr) -> bool {
    match a.to_canonical() {
        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    }
}

fn near(a: Time, b: Time) -> bool {
    let d = a - b;
    d > -SAME_START && d < SAME_START
}

/// How the record is doing, for `aba doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub running: bool,
    pub since: Option<Time>,
    pub why: String,
    pub procs: usize,
    /// Processes it has sends of.
    pub sending: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn t0() -> Time {
        Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0)
            .unwrap()
            .with_timezone(&Local)
    }

    fn remote() -> SocketAddr {
        "162.159.135.232:443".parse().unwrap()
    }

    fn s(n: i64) -> TimeDelta {
        TimeDelta::seconds(n)
    }

    fn ms(n: i64) -> TimeDelta {
        TimeDelta::milliseconds(n)
    }

    fn query(r: &Record, pid: u32, start: Time) -> QueryResult {
        r.query(&Query {
            members: vec![Member {
                pid,
                start: Some(start),
            }],
            from: start,
            to: t0() + TimeDelta::hours(1),
        })
    }

    #[test]
    fn bursts_and_since() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        r.send(t0 + s(1), 10, remote(), 100, false, false);
        r.send(t0 + ms(1500), 10, remote(), 100, false, false); // same burst
        r.send(t0 + s(10), 10, remote(), 1000, false, false); // a new one
        let res = query(&r, 10, t0);
        assert_eq!(res.sends.len(), 1, "sends = {:?}", res.sends);
        let x = &res.sends[0];
        assert!(
            x.bytes == 1200 && x.sends == 3 && x.first == t0 + s(1) && x.last == t0 + s(10),
            "send = {x:?}"
        );
        assert_eq!(x.since(t0 + s(5)), (1000, true), "since 5 s");
        assert_eq!(
            x.since(t0 + ms(1200)),
            (1200, true),
            "a burst that began before is counted whole"
        );
        assert!(!x.since(t0 + s(11)).1, "nothing after the last send");
    }

    #[test]
    fn bounded() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        for i in 0..MAX_DESTS + 10 {
            let a = SocketAddr::from(([8, 8, (i >> 8) as u8, i as u8], 443));
            for j in 0..MAX_BURSTS + 5 {
                r.send(t0 + s(j as i64 * 10), 10, a, 10, false, false);
            }
        }
        let res = query(&r, 10, t0);
        assert_eq!(
            res.sends.len(),
            MAX_DESTS + 1,
            "want MAX_DESTS and one for the rest"
        );
        let mut other = None;
        for x in &res.sends {
            if x.remote.is_none() {
                other = Some(x);
            }
            assert!(
                x.bursts.len() <= MAX_BURSTS + 1,
                "{} bursts kept",
                x.bursts.len()
            );
        }
        let other = other.expect("the rest");
        assert!(
            other.bytes == 10 * 10 * (MAX_BURSTS as i64 + 5) && other.where_() == "other addresses",
            "the rest: {other:?}"
        );
        assert_eq!(
            res.sends[0].bytes,
            10 * (MAX_BURSTS as i64 + 5),
            "merged bursts lost bytes"
        );
    }

    /// A send heard before its process's start (reports out of order) is
    /// still that process's.
    #[test]
    fn start_heard_after_send() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.send(t0 + s(2), 10, remote(), 100, false, false);
        r.started(10, 5, t0 + s(1), "x.exe");
        r.started(5, 1, t0, "parent.exe");
        let res = query(&r, 5, t0);
        assert!(
            res.sends.len() == 1
                && res.sends[0].pid == 10
                && res.sends[0].image == "x.exe"
                && res.sends[0].via == "started by pid 5",
            "sends = {:?}",
            res.sends
        );
        assert_eq!(r.status().procs, 2);
    }

    /// PID reuse: the process that had the number before isn't the member,
    /// and a child of that earlier process isn't the member's either.
    #[test]
    fn pid_reuse() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "old.exe");
        r.started(11, 10, t0 + s(1), "oldchild.exe");
        r.send(t0 + s(2), 10, remote(), 100, false, false);
        r.exited(10, t0, t0 + s(3));
        r.send(t0 + s(4), 11, remote(), 100, false, false);
        let new_start = t0 + s(60);
        r.started(10, 1, new_start, "new.exe");
        r.send(new_start + s(1), 10, remote(), 7, false, false);
        let res = r.query(&Query {
            members: vec![Member {
                pid: 10,
                start: Some(new_start),
            }],
            from: t0,
            to: t0 + TimeDelta::hours(1),
        });
        assert!(
            res.sends.len() == 1 && res.sends[0].bytes == 7 && res.sends[0].image == "new.exe",
            "sends = {:?}",
            res.sends
        );
    }

    /// A member that had exited when asked (its start unknown): only a
    /// process the record knows the life of, in the time asked about, is it.
    #[test]
    fn member_start_unknown() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        r.send(t0 + s(1), 10, remote(), 5, false, false);
        r.exited(10, t0, t0 + s(2));
        let q = |from, to| Query {
            members: vec![Member {
                pid: 10,
                start: None,
            }],
            from,
            to,
        };
        let res = r.query(&q(t0, t0 + s(60)));
        assert_eq!(res.sends.len(), 1, "sends = {:?}", res.sends);
        let res = r.query(&q(t0 + s(60), t0 + s(120)));
        assert!(
            res.sends.is_empty(),
            "one that exited before the time asked about isn't it: {:?}",
            res.sends
        );
    }

    #[test]
    fn ignored_and_lan() {
        let ip = |a: &str| a.parse::<IpAddr>().unwrap();
        for a in [
            "127.0.0.1",
            "127.97.98.97",
            "::1",
            "::ffff:127.0.0.1",
            "224.0.0.251",
            "ff02::fb",
            "255.255.255.255",
            "0.0.0.0",
        ] {
            assert!(ignored(ip(a)), "{a} should be ignored");
        }
        for a in [
            "192.168.89.1",
            "10.0.0.8",
            "172.16.4.1",
            "fe80::1",
            "fd00::1",
            "169.254.1.1",
        ] {
            assert!(
                !ignored(ip(a)) && local_network(ip(a)),
                "{a}: a device on the local network"
            );
        }
        for a in ["162.159.135.232", "2606:4700::1", "100.64.0.1"] {
            assert!(
                !ignored(ip(a)) && !local_network(ip(a)),
                "{a}: the internet"
            );
        }
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        r.send(
            t0 + s(1),
            10,
            "127.97.98.97:443".parse().unwrap(),
            100,
            false,
            false,
        );
        let res = query(&r, 10, t0);
        assert!(res.sends.is_empty(), "loopback kept: {:?}", res.sends);
    }

    #[test]
    fn names() {
        let t0 = t0();
        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        r.resolved(t0, 99, "other.example", &[remote().ip()]);
        r.resolved(
            t0,
            10,
            "discord.com",
            &["::ffff:162.159.135.232".parse().unwrap()],
        );
        r.send(t0 + s(1), 10, remote(), 5, false, false);
        let res = query(&r, 10, t0);
        assert!(
            res.sends.len() == 1
                && res.sends[0].name == "discord.com"
                && res.sends[0].where_() == "discord.com (162.159.135.232:443)",
            "its own lookup names it: {:?}",
            res.sends
        );
        let got = dns_addrs("type:  5 discord.com;::ffff:162.159.135.232;2606:4700::6810:84e5;");
        let want: Vec<IpAddr> = vec![
            "162.159.135.232".parse().unwrap(),
            "2606:4700::6810:84e5".parse().unwrap(),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn lapses_stops_and_forgetting() {
        let t0 = t0();
        let r = Record::new();
        let st = r.status();
        assert!(
            !st.running && !st.why.is_empty(),
            "a new record isn't running: {st:?}"
        );
        r.began(t0, None);
        r.lost(t0 + s(1), t0 + s(2), "dropped");
        r.lost(t0 + s(2), t0 + s(3), "dropped");
        r.started(10, 1, t0, "x.exe");
        let res = query(&r, 10, t0);
        assert!(
            res.lapses.len() == 1 && res.lapses[0].to == t0 + s(3) && res.running,
            "lapses = {:?}",
            res.lapses
        );
        r.stopped(t0 + s(60), "the service stopped");
        let res = query(&r, 10, t0);
        assert!(
            !res.running && res.why == "the service stopped",
            "stopped: {res:?}"
        );

        let r = Record::new();
        r.began(t0, None);
        r.started(10, 1, t0, "x.exe");
        r.send(t0 + s(1), 10, remote(), 5, false, false);
        r.exited(10, t0, t0 + s(2));
        let now = t0 + KEEP_EXITED + TimeDelta::hours(1);
        r.lock().now = Box::new(move || now);
        r.prune();
        let res = r.query(&Query {
            members: vec![Member {
                pid: 20,
                start: Some(t0),
            }],
            from: t0,
            to: now,
        });
        assert!(
            res.forgot.is_some() && r.status().procs == 0,
            "a forgotten process must show: forgot {:?} procs {}",
            res.forgot,
            r.status().procs
        );
    }
}
