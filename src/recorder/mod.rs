//! ABA's flight recorder (Go: `internal/recorder`): a quiet note, kept in
//! memory, of every open of your real passwords, cookies, wallets and keys
//! (the real counterparts of the baits, see `baits::real_stores`), and of which
//! process made it.
//!
//! It never raises an alert and never acts. It's read only after a catch:
//! when a program has tripped a bait and is frozen, the autopsy (module
//! `autopsy`) asks it "did this program, or anything it started, open any of
//! the real things, and could you have seen it if it had?". The second half
//! matters as much as the first: an answer of "nothing" is only worth
//! something if the recorder was watching that store, for the whole time the
//! program ran, and could name every opener.
//!
//! How opens are noticed is up to each operating system's watcher (the
//! Security log on Windows); they all report here, in the same form.

mod query;
#[cfg(test)]
mod recorder_test;

pub use query::*;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Local};

use crate::baits::{self, Store};

type Time = DateTime<Local>;

/// Open is one open of a real store's file, as a watcher reported it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Open {
    /// when it happened (the operating system's timestamp); `None`: now
    pub at: Option<Time>,
    pub path: String,
    /// 0: the operating system couldn't say who
    pub pid: u32,
    /// its parent at the time, 0 if unknown
    pub ppid: u32,
    /// Start is when the opener started, as the operating system said at the
    /// time: with the PID it names the process for good. `None` if unknown.
    pub start: Option<Time>,
    /// its executable, as reported ("" if not)
    pub image: String,
}

/// entry is what's kept: one process's opens of one file.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub(crate) open: Open,
    pub(crate) first: Time,
    pub(crate) last: Time,
    pub(crate) count: i64,
    pub(crate) store: String,
    key: String,
}

/// span is a stretch of time a store was watched.
#[derive(Clone, Debug)]
pub(crate) struct Span {
    pub(crate) from: Time,
    /// `None`: still watched
    pub(crate) to: Option<Time>,
}

/// cover is what the recorder knows about watching one store.
#[derive(Clone, Debug)]
pub(crate) struct Cover {
    pub(crate) store: Store,
    pub(crate) spans: Vec<Span>,
    /// why it isn't watched now ("" if it is, or was never asked to be)
    pub(crate) why: String,
    /// how many of its files were being watched last time
    pub(crate) files: i64,
}

/// Lapse is a moment the recorder may have missed opens of every store: the
/// operating system dropped events, or the watcher stopped.
#[derive(Clone, Debug, PartialEq)]
pub struct Lapse {
    pub from: Time,
    pub to: Time,
    pub why: String,
}

/// maxEntries bounds what's kept: one entry per process and file, so a
/// browser opening its own cookies all day is one entry.
pub(crate) const MAX_ENTRIES: usize = 20000;

/// splitAfter: opens by the same PID this far apart, with no start time to
/// tell processes apart, are kept as separate entries.
fn split_after() -> Duration {
    Duration::minutes(10)
}

/// keepFor is how long opens are kept.
fn keep_for() -> Duration {
    Duration::hours(24)
}

pub(crate) const ABSENT: &str = "absent";

type IsBait = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) stores: Vec<Store>,
    is_bait: Option<IsBait>,
    pub(crate) covers: HashMap<String, Cover>,
    pub(crate) by_key: HashMap<String, Entry>,
    pub(crate) lapses: Vec<Lapse>,
    /// forgot is the moment before which opens may have been dropped to
    /// stay within maxEntries or keepFor.
    pub(crate) forgot: Option<Time>,
}

/// Recorder is safe for concurrent use.
pub struct Recorder {
    mu: Mutex<Inner>,
    pub(crate) now: Box<dyn Fn() -> Time + Send + Sync>,
}

impl Default for Recorder {
    fn default() -> Self {
        Self::new()
    }
}

impl Cover {
    fn open(&mut self, at: Time) {
        if self.spans.last().is_some_and(|s| s.to.is_none()) {
            return;
        }
        self.spans.push(Span { from: at, to: None });
        self.why.clear();
    }

    fn close(&mut self, at: Time, why: &str) {
        if let Some(s) = self.spans.last_mut()
            && s.to.is_none()
        {
            s.to = Some(at);
        }
        self.why = why.to_string();
    }
}

impl Recorder {
    /// New makes an empty recorder; it watches nothing until `set_stores` and
    /// `watching` say so.
    pub fn new() -> Recorder {
        Recorder {
            mu: Mutex::new(Inner::default()),
            now: Box::new(Local::now),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.mu.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// SetStores sets which real stores there are. is_bait says whether a path
    /// is a bait (a bait profile inside a real browser is in the same folder as
    /// the real one): those are never recorded here, the bait watchers have them.
    pub fn set_stores(&self, stores: &[Store], is_bait: Option<IsBait>) {
        let now = (self.now)();
        let mut r = self.lock();
        r.stores = stores.to_vec();
        r.is_bait = is_bait;
        for s in stores {
            match r.covers.get_mut(&s.id) {
                Some(c) => c.store = s.clone(),
                None => {
                    r.covers.insert(
                        s.id.clone(),
                        Cover {
                            store: s.clone(),
                            spans: vec![],
                            why: String::new(),
                            files: 0,
                        },
                    );
                }
            }
        }
        for (id, c) in r.covers.iter_mut() {
            if !stores.iter().any(|s| &s.id == id) {
                c.close(now, "it's no longer one of your stores");
            }
        }
    }

    /// Stores lists the real stores.
    pub fn stores(&self) -> Vec<Store> {
        self.lock().stores.clone()
    }

    /// Match says which store path is a file of (never a bait).
    pub fn r#match(&self, path: &str) -> Option<Store> {
        let (stores, is_bait) = {
            let r = self.lock();
            (r.stores.clone(), r.is_bait.clone())
        };
        if is_bait.is_some_and(|f| f(path)) {
            return None;
        }
        baits::store_for(&stores, path)
    }

    /// Watching says a store's files are all being watched from at on (files:
    /// how many). Saying it again changes nothing.
    pub fn watching(&self, store_id: &str, files: i64, at: Time) {
        if let Some(c) = self.lock().covers.get_mut(store_id) {
            c.files = files;
            c.open(at);
        }
    }

    /// NotWatching says a store is not (fully) watched from at on, and why. The
    /// watcher says so as soon as it knows: a file it couldn't watch, a watch
    /// that was found gone (then at is when it was last seen in place).
    pub fn not_watching(&self, store_id: &str, at: Time, why: &str) {
        if let Some(c) = self.lock().covers.get_mut(store_id) {
            c.close(at, why);
        }
    }

    /// Absent says a store has no files on this computer (the app isn't there,
    /// or not used yet). Nothing to watch, and nothing to steal.
    pub fn absent(&self, store_id: &str, at: Time) {
        if let Some(c) = self.lock().covers.get_mut(store_id) {
            c.close(at, ABSENT);
            c.files = 0;
        }
    }

    /// Lost says opens of any store may have been missed between from and to
    /// (the operating system dropped events, the watcher was restarting).
    pub fn lost(&self, from: Time, to: Time, why: &str) {
        let mut r = self.lock();
        if let Some(l) = r.lapses.last_mut()
            && l.why == why
            && from <= l.to + Duration::seconds(1)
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

    /// Note records an open. One that isn't of a real store is ignored.
    pub fn note(&self, o: Open) {
        if let Some(s) = self.r#match(&o.path) {
            self.note_store(&s.id, o);
        }
    }

    /// NoteStore records an open of store_id's file (the watcher already matched it).
    pub fn note_store(&self, store_id: &str, mut o: Open) {
        let at = *o.at.get_or_insert_with(|| (self.now)());
        // Go keys on uint32(Start.Unix()); the zero time gives a fixed value too.
        let start = o.start.map_or(0, |t| t.timestamp() as u32);
        let key = [
            store_id.to_string(),
            o.path.clone(),
            o.pid.to_string(),
            start.to_string(),
            o.ppid.to_string(),
        ]
        .join("|");
        let now = (self.now)();
        let mut r = self.lock();
        if o.start.is_none()
            && let Some(e) = r.by_key.get(&key)
            && at - e.last > split_after()
        {
            // Without a start time the PID alone doesn't say it's the same
            // process as before: keep the earlier opens apart.
            let mut e = r.by_key.remove(&key).unwrap();
            e.key = format!("{key}#{}", e.first.to_rfc3339());
            r.by_key.insert(e.key.clone(), e);
        }
        if let Some(e) = r.by_key.get_mut(&key) {
            e.count += 1;
            if at < e.first {
                e.first = at;
            }
            if at > e.last {
                e.last = at;
            }
            if e.open.image.is_empty() {
                e.open.image = o.image;
            }
            return;
        }
        r.by_key.insert(
            key.clone(),
            Entry {
                open: o,
                first: at,
                last: at,
                count: 1,
                store: store_id.to_string(),
                key,
            },
        );
        if r.by_key.len() > MAX_ENTRIES {
            trim(&mut r, now);
        }
    }

    /// Prune drops what's older than keepFor; the service calls it now and then.
    pub fn prune(&self) {
        let now = (self.now)();
        let mut r = self.lock();
        let mut forgot = r.forgot;
        r.by_key.retain(|_, e| {
            if now - e.last > keep_for() {
                if forgot.is_none_or(|f| e.last > f) {
                    forgot = Some(e.last);
                }
                return false;
            }
            true
        });
        r.forgot = forgot;
        for c in r.covers.values_mut() {
            c.spans
                .retain(|s| s.to.is_none_or(|to| now - to < keep_for()));
        }
    }
}

/// trim drops the oldest entries (and anything older than keepFor), and
/// remembers that opens from before then may be gone.
fn trim(r: &mut Inner, now: Time) {
    let mut all: Vec<(Time, String)> = r.by_key.values().map(|e| (e.last, e.key.clone())).collect();
    all.sort_by_key(|(last, _)| *last);
    let drop = all.len() - MAX_ENTRIES * 9 / 10;
    for (i, (last, key)) in all.into_iter().enumerate() {
        if i >= drop && now - last < keep_for() {
            break;
        }
        if r.forgot.is_none_or(|f| last > f) {
            r.forgot = Some(last);
        }
        r.by_key.remove(&key);
    }
}
