//! Questions to the recorder (Go: `query.go`).

use std::collections::HashMap;

use chrono::Duration;

use super::{ABSENT, Entry, Lapse, Recorder, Time};

/// Member is one process of the program being looked into: the one caught
/// and those that belong to it (what it started, what started it and was
/// frozen with it).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Member {
    pub pid: u32,
    /// when it started; `None` if unknown (it had exited)
    pub start: Option<Time>,
    pub image: String,
}

/// Query asks about the members, between From (when the first of them
/// started) and To (now: they're frozen, they can't open anything more).
#[derive(Clone, Debug, PartialEq)]
pub struct Query {
    pub members: Vec<Member>,
    pub from: Time,
    pub to: Time,
}

/// Read is a real store's file one of the members opened, for certain.
#[derive(Clone, Debug, PartialEq)]
pub struct Read {
    pub store: String,
    pub store_name: String,
    pub kind: String,
    pub path: String,
    pub first: Time,
    pub last: Time,
    pub count: i64,
    pub pid: u32,
    pub image: String,
    /// Via says how it's known to be one of them when it's not a member
    /// itself: "started by pid 812" (a helper that has exited since).
    pub via: String,
}

/// Doubt is an open that may have been one of the members', but can't be
/// pinned on them for certain.
#[derive(Clone, Debug, PartialEq)]
pub struct Doubt {
    pub store: String,
    pub store_name: String,
    pub path: String,
    pub at: Time,
    pub pid: u32,
    pub why: String,
}

/// Coverage is how well one store was watched over the query's time.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Coverage {
    pub store: String,
    pub name: String,
    pub kind: String,
    pub files: i64,
    /// no such files on this computer
    pub absent: bool,
    /// watched the whole time, every file
    pub watched: bool,
    /// watched without a break since then (`None`: not watched now)
    pub since: Option<Time>,
    /// why not the whole time, when it wasn't
    pub why: String,
}

/// Result is what the recorder can say (Go: `recorder.Result`; renamed so it
/// doesn't shadow the prelude's `Result`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    pub reads: Vec<Read>,
    pub doubts: Vec<Doubt>,
    pub stores: Vec<Coverage>,
    /// moments in the time asked about when opens may have been missed
    pub lapses: Vec<Lapse>,
    /// Forgot is set when opens from part of the time asked about may have
    /// been dropped (the recorder keeps a day, and only so many).
    pub forgot: Option<Time>,
}

/// slack is how close to a process's start an open can be and still not be
/// told apart from the program that had its number before: timestamps come
/// from different clocks in the operating system, rounded differently.
fn slack() -> Duration {
    Duration::milliseconds(50)
}

/// sameStart is how far apart two reports of one start time may be.
fn same_start() -> Duration {
    Duration::seconds(1)
}

#[derive(PartialEq)]
enum Verdict {
    NotMine,
    Mine,
    Unsure,
}

/// attribute says whether e was opened by one of members, and if so which.
fn attribute<'a>(
    e: &Entry,
    members: &'a [Member],
) -> (Verdict, Option<&'a Member>, String, String) {
    let pid = e.open.pid;
    if pid == 0 {
        return (
            Verdict::Unsure,
            None,
            String::new(),
            "the system couldn't say which program opened it".into(),
        );
    }
    for x in members.iter().filter(|x| x.pid == pid) {
        match (e.open.start, x.start) {
            (Some(es), Some(xs)) => {
                let d = es - xs;
                if d > -same_start() && d < same_start() {
                    return (Verdict::Mine, Some(x), String::new(), String::new());
                }
                // another process that had the same number
            }
            (_, None) => {
                return (
                    Verdict::Unsure,
                    Some(x),
                    String::new(),
                    format!(
                        "process {pid} had exited by the time ABA looked, so it can't be sure no other program had that number then"
                    ),
                );
            }
            (None, Some(xs)) => {
                if e.last >= xs + slack() {
                    return (Verdict::Mine, Some(x), String::new(), String::new());
                }
                if e.last < xs - slack() {
                    continue;
                }
                return (
                    Verdict::Unsure,
                    Some(x),
                    String::new(),
                    format!(
                        "opened within a moment of process {pid} starting, too close to tell it from the program that had that number before"
                    ),
                );
            }
        }
    }
    let ppid = e.open.ppid;
    if ppid == 0 {
        return (Verdict::NotMine, None, String::new(), String::new());
    }
    for x in members.iter().filter(|x| x.pid == ppid) {
        match x.start {
            None => {
                return (
                    Verdict::Unsure,
                    Some(x),
                    String::new(),
                    format!(
                        "opened by a program process {ppid} started, which had exited by the time ABA looked"
                    ),
                );
            }
            Some(xs) if e.first >= xs + slack() => {
                return (
                    Verdict::Mine,
                    Some(x),
                    format!("started by pid {}", x.pid),
                    String::new(),
                );
            }
            Some(_) => {}
        }
    }
    (Verdict::NotMine, None, String::new(), String::new())
}

/// Status is how the recorder is doing, for `aba doctor` and the autopsy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Status {
    pub stores: i64,
    pub watched: i64,
    pub absent: i64,
    pub entries: i64,
    pub oldest: Option<Time>,
}

impl Recorder {
    /// Query answers q. It never guesses: an open is in reads only if it was
    /// certainly one of the members'.
    pub fn query(&self, q: &Query) -> Answer {
        let r = self.lock();
        let mut res = Answer::default();
        let names: HashMap<&str, _> = r.covers.iter().map(|(k, c)| (k.as_str(), c)).collect();
        let lo = q.from - slack();
        let inside = |t: Time| t >= lo && t <= q.to;
        for e in r.by_key.values() {
            if !inside(e.last) && !inside(e.first) {
                continue;
            }
            let (name, kind) = match names.get(e.store.as_str()) {
                Some(c) => (c.store.name.clone(), c.store.kind.clone()),
                None => (e.store.clone(), String::new()),
            };
            let (v, m, via, why) = attribute(e, &q.members);
            match v {
                Verdict::Mine => {
                    let m = m.expect("a Mine verdict names its member");
                    let mut first = e.first;
                    if m.start.is_some_and(|s| first < s) {
                        first = e.last; // the earlier ones were another program's with the same number
                    }
                    let image = if e.open.image.is_empty() {
                        m.image.clone()
                    } else {
                        e.open.image.clone()
                    };
                    res.reads.push(Read {
                        store: e.store.clone(),
                        store_name: name,
                        kind,
                        path: e.open.path.clone(),
                        first,
                        last: e.last,
                        count: e.count,
                        pid: e.open.pid,
                        image,
                        via,
                    });
                }
                Verdict::Unsure => res.doubts.push(Doubt {
                    store: e.store.clone(),
                    store_name: name,
                    path: e.open.path.clone(),
                    at: e.first,
                    pid: e.open.pid,
                    why,
                }),
                Verdict::NotMine => {}
            }
        }
        res.reads.sort_by_key(|x| x.first);
        res.doubts.sort_by_key(|x| x.at);

        for s in &r.stores {
            let mut cv = Coverage {
                store: s.id.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                ..Default::default()
            };
            let Some(c) = r.covers.get(&s.id) else {
                cv.why = "ABA wasn't watching it".into();
                res.stores.push(cv);
                continue;
            };
            cv.files = c.files;
            if let Some(sp) = c.spans.last()
                && sp.to.is_none()
            {
                cv.since = Some(sp.from);
            }
            if c.spans
                .iter()
                .any(|sp| sp.from <= q.from && sp.to.is_none_or(|to| to >= q.to))
            {
                cv.watched = true;
            }
            if cv.watched {
            } else if c.why == ABSENT && c.spans.is_empty() {
                cv.absent = true;
            } else if c.why == ABSENT {
                cv.absent = true; // there at some point, gone now: say so if it was read
                cv.why = "its files are gone now".into();
            } else if let Some(since) = cv.since {
                cv.why = format!(
                    "ABA only started watching it at {}, after the program started",
                    since.format("%H:%M:%S")
                );
            } else if !c.why.is_empty() {
                cv.why = c.why.clone();
            } else {
                cv.why = "ABA wasn't watching it".into();
            }
            res.stores.push(cv);
        }
        res.stores.sort_by(|a, b| a.name.cmp(&b.name));

        res.lapses = r
            .lapses
            .iter()
            .filter(|l| l.to >= q.from && l.from <= q.to)
            .cloned()
            .collect();
        if r.forgot.is_some_and(|f| f > q.from) {
            res.forgot = r.forgot;
        }
        res
    }

    /// Status summarises the recorder.
    pub fn status(&self) -> Status {
        let r = self.lock();
        let mut st = Status {
            stores: r.stores.len() as i64,
            entries: r.by_key.len() as i64,
            ..Default::default()
        };
        for s in &r.stores {
            let Some(c) = r.covers.get(&s.id) else {
                continue;
            };
            if let Some(sp) = c.spans.last()
                && sp.to.is_none()
            {
                st.watched += 1;
                if st.oldest.is_none_or(|o| sp.from < o) {
                    st.oldest = Some(sp.from);
                }
            } else if c.why == ABSENT {
                st.absent += 1;
            }
        }
        st
    }
}
