//! Package autopsy looks into a caught program while it's frozen, to answer
//! the question a catch leaves you with: did it already take my real
//! passwords, cookies or keys before it hit the bait?
//!
//! It runs after the freeze and after the first notification, never before:
//! it can take seconds, and the freeze and the alert can't wait. What it
//! gathers:
//!
//!   - From the flight recorder (module recorder): which real stores this
//!     program, or anything it started, opened, and when, relative to the
//!     bait; and how well each store was watched while it ran.
//!   - The files it has open, and the files that appeared where stealers put
//!     what they collect while it ran; for an archive, the names inside it
//!     and which of them are baits and which are real.
//!   - Where it was sending: its connections still open, and the generic
//!     shapes of an exfiltration address (a Telegram bot, a Discord webhook, a
//!     web address) in its memory and its program file.
//!   - From the network record (module netrec): whether it, or anything it
//!     started, sent anything off this PC, and whether that was before or
//!     after it first opened real data.
//!
//! Then one of three honest answers (see decide.rs), and an evidence folder
//! only administrators can read, saved before `aba kill` can erase anything.

mod archive;
mod bundle;
mod decide;
mod decide_net;
mod ioc;
mod patterns;
mod report;
mod staged;
mod system;

#[cfg(test)]
mod autopsy_test;
#[cfg(test)]
mod bundle_test;
#[cfg(test)]
mod decide_net_test;
#[cfg(test)]
mod decide_test;
#[cfg(test)]
mod ioc_test;
#[cfg(test)]
mod own_test;
#[cfg(test)]
mod patterns_test;
#[cfg(test)]
mod running_test;
#[cfg(test)]
mod unpacked_test;

pub use ioc::{Ioc, IocAddr, IocFile, make_ioc, marshal_ioc};
pub use patterns::{
    KIND_CONN, KIND_DISCORD, KIND_TELEGRAM, KIND_URL, Scanner, addresses, shareable,
};
pub use report::*;
pub use staged::{default_staging_dirs, startup_dirs};
pub use system::{case_from, system_hooks, wait};

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use chrono::{DateTime, Local, TimeDelta, TimeZone};

use crate::alerts::{self, Autopsy, FileSeen, StoreRead};
use crate::baits::{self, Store};
use crate::config::UserInfo;
use crate::procinfo::Conn;
use crate::{gofs, gojson, netrec, paths, recorder};
use archive::{IS_REAL, Known, archive_kind, file_crc};
use bundle::{MemImage, save_evidence};
use decide::{Facts, StagedFact, clock, decide};
use staged::{SelfCopy, add_mine, all_code, find_staged, own_code, unpacked_list};

type Time = DateTime<Local>;

// What Windows calls things (Go: words_windows.go).
const PC_WORD: &str = "PC";

/// limits is what the flight recorder can't see on Windows, said after "no sign".
const LIMITS: &str = "ABA sees a file being opened through Windows' own file auditing. A program that reads the disk underneath the file system, reads a shadow copy, or has your browser hand it the data (through its debugging port, or code injected into it) doesn't show up as opening the file, and connections it had already closed aren't known.";

/// vouchWord names what vouches for a program; adminWhere is where its
/// commands are typed.
const VOUCH_WORD: &str = "Signature";
const ADMIN_WHERE: &str = "type one of these in a command window opened as administrator (or answer ABA's first popup about it)";

/// Case is what the autopsy is about: copied out of the alert when it's
/// raised, so the autopsy never touches an alert the engine is still adding to.
#[derive(Clone, Debug, Default)]
pub struct Case {
    pub alert_id: String,
    pub test: bool,
    pub pid: u32,
    pub image: String,
    /// the caught process and what it started, as forensics found them
    pub tree: Vec<u32>,
    /// everything frozen for this alert
    pub frozen: Vec<u32>,
    /// None: Go's zero time (the autopsy then looks back from now)
    pub bait_at: Option<Time>,
    /// the attacker's wallet address, when a clipper swapped one in
    pub wallet: String,
    /// WalletNote says what Wallet is, when it isn't what a clipper swapped
    /// in ("the wallet it mines for").
    pub wallet_note: String,
    pub conns: Vec<Conn>,
    pub user: UserInfo,
    /// BaitFiles are the bait files (path -> the bait's name), and Stores the
    /// real stores: what's found is checked against both.
    pub bait_files: BTreeMap<String, String>,
    pub stores: Vec<Store>,
    /// Own are processes that are the genuine app of a store (pid -> store
    /// ID): a real browser frozen for something else (a sweep it was part
    /// of). Its opens of its own data are the browser at work, not a theft,
    /// and aren't counted. (A browser a stealer started and ran its code in
    /// is never in here: what that copy opened, it opened for the stealer.)
    pub own: BTreeMap<u32, String>,
    /// Running are processes of a genuine browser that had been running as a
    /// normal browser when something in it went through the fake profile
    /// (pid -> its store's ID): it opens its own passwords and cookies all
    /// the time, so its opens of them can't be told apart from the injected
    /// code's. Those make the answer "can't tell" for that store, never
    /// "read", and aren't dropped either. (A browser created suspended never
    /// ran as one: everything it opened counts, and it's in neither map.)
    pub running: BTreeMap<u32, String>,
    /// Blocked: ABA cut its network access when it froze it.
    pub blocked: bool,
}

/// Asks the flight recorder; the string says why it can't ("" if it can).
pub type RecorderFn = Arc<dyn Fn(&recorder::Query) -> (recorder::Answer, String) + Send + Sync>;
/// Asks the network record; the string says why it can't ("" if it can).
pub type NetworkFn = Arc<dyn Fn(&netrec::Query) -> (netrec::QueryResult, String) + Send + Sync>;
pub type StartedAtFn = Arc<dyn Fn(u32) -> anyhow::Result<Time> + Send + Sync>;
pub type FilesFn = Arc<dyn Fn(u32) -> anyhow::Result<Vec<String>> + Send + Sync>;
/// Hands the callback a process's memory, a chunk at a time (base address,
/// bytes; it returns false to stop), at most limit bytes; returns how many.
pub type ReadMemoryFn =
    Arc<dyn Fn(u32, i64, &mut dyn FnMut(u64, &[u8]) -> bool) -> anyhow::Result<i64> + Send + Sync>;
pub type WorkingDirFn = Arc<dyn Fn(u32) -> String + Send + Sync>;
pub type StagingDirsFn = Arc<dyn Fn(&Case) -> Vec<Dir> + Send + Sync>;
pub type StartupDirsFn = Arc<dyn Fn(&Case) -> Vec<String> + Send + Sync>;
pub type LogFn = Arc<dyn Fn(fmt::Arguments<'_>) + Send + Sync>;

/// Hooks are the operating system's part, and the service's.
#[derive(Clone, Default)]
pub struct Hooks {
    pub recorder: Option<RecorderFn>,
    pub network: Option<NetworkFn>,
    pub started_at: Option<StartedAtFn>,
    pub open_files: Option<FilesFn>,
    pub read_memory: Option<ReadMemoryFn>,
    pub working_dir: Option<WorkingDirFn>,
    /// CodeFiles lists the program files a process runs code from (its
    /// program and loaded libraries).
    pub code_files: Option<FilesFn>,
    pub staging_dirs: Option<StagingDirsFn>,
    /// StartupDirs are the folders whose programs start at every sign-in: a
    /// file that appears there while it ran is listed as left behind.
    pub startup_dirs: Option<StartupDirsFn>,
    /// EvidenceDir is where evidence folders go ("" to save none), and
    /// MemoryImage whether one includes a copy of the program's memory.
    pub evidence_dir: String,
    pub memory_image: bool,
    /// Settle is how long to wait for the operating system's reports of the
    /// last moments before the freeze to come in.
    pub settle: std::time::Duration,
    pub logf: Option<LogFn>,
}

impl Hooks {
    fn logf(&self, args: fmt::Arguments<'_>) {
        if let Some(l) = &self.logf {
            l(args);
        }
    }
}

/// Dir is a folder to look through for staged files, and how deep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dir {
    pub path: String,
    pub depth: i64,
}

// Limits on how much is read.
const MEM_PER_PROCESS: i64 = 1 << 30;
const MEM_TOTAL: i64 = 2 << 30;
const MEM_IMAGE_MAX: i64 = 512 << 20;
const FILE_SCAN_MAX: u64 = 64 << 20;
const SAMPLE_MAX: i64 = 200 << 20;
const STAGED_COPY_MAX: i64 = 100 << 20;

/// withoutOwn leaves out of res the opens of a store by its own app (see
/// Case.own).
fn without_own(mut res: recorder::Answer, own: &BTreeMap<u32, String>) -> recorder::Answer {
    if own.is_empty() {
        return res;
    }
    res.reads.retain(|r| own.get(&r.pid) != Some(&r.store));
    res.doubts.retain(|d| own.get(&d.pid) != Some(&d.store));
    res
}

/// withoutRunning takes out of res the opens of a store by a normally running
/// browser of it (see Case.running), and says which stores they were.
fn without_running(
    mut res: recorder::Answer,
    running: &BTreeMap<u32, String>,
) -> (recorder::Answer, BTreeSet<String>) {
    let mut busy = BTreeSet::new();
    res.reads.retain(|r| {
        let mine = running.get(&r.pid) == Some(&r.store);
        if mine {
            busy.insert(r.store.clone());
        }
        !mine
    });
    res.doubts.retain(|d| {
        let mine = running.get(&d.pid) == Some(&d.store);
        if mine {
            busy.insert(d.store.clone());
        }
        !mine
    });
    (res, busy)
}

/// addBusy adds the store id to the stores a running browser of it was busy
/// with (see Case.running), once.
fn add_busy(list: &mut Vec<Store>, stores: &[Store], id: &str) {
    if list.iter().any(|s| s.id == id) {
        return;
    }
    list.push(
        stores
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .unwrap_or(Store {
                id: id.into(),
                name: id.into(),
                kind: baits::STORE_BROWSER.into(),
                ..Default::default()
            }),
    );
}

/// Run looks into c and returns what it found. It never fails as a whole:
/// what it couldn't do is in Notes.
pub fn run(c: Case, h: &Hooks) -> Autopsy {
    let mut a = Autopsy {
        started: Some(Local::now()),
        attacker_wallet: c.wallet.clone(),
        wallet_note: c.wallet_note.clone(),
        ..Default::default()
    };
    if !h.settle.is_zero() {
        std::thread::sleep(h.settle);
    }
    let to = Local::now();
    // With no bait time Go subtracts 10 minutes from its zero time (year 1):
    // in effect "since ever". Same here.
    let look_back = match c.bait_at {
        Some(t) => t - TimeDelta::minutes(10),
        None => Local
            .with_ymd_and_hms(1, 1, 1, 0, 0, 0)
            .earliest()
            .unwrap_or(to),
    };

    // Who it is: the processes, and when the first of them started.
    let mut members: Vec<recorder::Member> = Vec::new();
    let mut seen = HashSet::new();
    let mut start: Option<Time> = None;
    let mut start_why = String::new();
    for &p in std::iter::once(&c.pid).chain(&c.frozen).chain(&c.tree) {
        if p == 0 || !seen.insert(p) {
            continue;
        }
        let mut m = recorder::Member {
            pid: p,
            ..Default::default()
        };
        if let Some(started_at) = &h.started_at {
            match started_at(p) {
                Ok(t) => {
                    m.start = Some(t);
                    if start.is_none_or(|s| t < s) {
                        start = Some(t);
                    }
                }
                Err(_) if p == c.pid => {
                    start_why = "it had exited by the time ABA looked".into();
                }
                Err(_) => {}
            }
        }
        members.push(m);
    }
    if !start_why.is_empty() {
        start = None; // the caught program itself is gone: no window can be trusted
    }

    let mut f = Facts {
        start,
        start_why,
        bait_at: c.bait_at,
        ..Default::default()
    };
    if let Some(rec) = &h.recorder {
        let from = start.unwrap_or(look_back);
        let (mut res, why) = rec(&recorder::Query {
            members: members.clone(),
            from,
            to,
        });
        let n = res.reads.len() + res.doubts.len();
        if !c.own.is_empty() {
            res = without_own(res, &c.own);
            if n > res.reads.len() + res.doubts.len() {
                a.notes.push("Some of these processes are the genuine app whose data they opened (a real browser reading its own profiles): those opens are the app at work, and aren't counted as taken.".into());
            }
        }
        if !c.running.is_empty() {
            let (r, busy) = without_running(res, &c.running);
            res = r;
            for id in busy {
                add_busy(&mut f.own_busy, &c.stores, &id);
            }
        }
        // Without the recorder, coverage is still listed (all unwatched).
        f.res = res;
        f.recorder_on = why.is_empty();
        f.recorder_why = why;
    } else {
        f.recorder_why = "the service wasn't there to ask".into();
        for s in &c.stores {
            let n = s.resolve().len() as i64;
            f.res.stores.push(recorder::Coverage {
                store: s.id.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                files: n,
                absent: n == 0,
                why: "not watched".into(),
                ..Default::default()
            });
        }
    }

    // What it sent.
    f.frozen = !c.frozen.is_empty();
    f.blocked = c.blocked;
    f.alert_id = c.alert_id.clone();
    f.busy = c.running.keys().copied().collect();
    if let Some(network) = &h.network {
        let nm = members
            .iter()
            .map(|m| netrec::Member {
                pid: m.pid,
                start: m.start,
            })
            .collect();
        let from = start.unwrap_or(look_back);
        let (mut res, mut why) = network(&netrec::Query {
            members: nm,
            from,
            to: Local::now(),
        });
        if !c.own.is_empty() {
            // A genuine app frozen for something else: its traffic is the
            // app at work, like its opens of its own data.
            res.sends.retain(|s| !c.own.contains_key(&s.pid));
        }
        if why.is_empty() && !res.running {
            why = res.why.clone();
        }
        f.net = res;
        f.net_on = why.is_empty();
        f.net_why = why;
    } else {
        f.net_why = "only ABA's service keeps it".into();
    }

    let mut real_files: BTreeMap<String, String> = BTreeMap::new();
    for s in &c.stores {
        for p in s.resolve() {
            if !c.bait_files.contains_key(&p) {
                real_files.insert(p, s.name.clone());
            }
        }
    }
    let mut k = Known::new(&c.bait_files, &c.stores, &real_files);

    // Files it has open.
    let mut open: BTreeSet<String> = BTreeSet::new();
    if let Some(open_files) = &h.open_files {
        for m in &members {
            let files = match open_files(m.pid) {
                Ok(files) => files,
                Err(e) => {
                    if m.pid == c.pid {
                        a.notes
                            .push(format!("Couldn't list the files it has open: {e:#}"));
                    }
                    continue;
                }
            };
            for p in files {
                if open.contains(&p) || system_file(&p) {
                    continue;
                }
                open.insert(p.clone());
                let mut fs = FileSeen {
                    path: p.clone(),
                    pid: m.pid,
                    ..Default::default()
                };
                if let Some(name) = c.bait_files.get(&p) {
                    fs.what = format!("a bait ({name})");
                } else if let Some(s) = baits::store_for(&c.stores, &p) {
                    fs.what = format!("a file of {}", s.name);
                    if c.own.get(&m.pid) == Some(&s.id) {
                        fs.what += " (its own data: it's that app)";
                    } else if c.running.get(&m.pid) == Some(&s.id) {
                        fs.what += " (its own data: it's that browser)";
                        add_busy(&mut f.own_busy, &c.stores, &s.id);
                    } else {
                        f.held.push(StoreRead {
                            store: s.id.clone(),
                            name: s.name.clone(),
                            kind: s.kind.clone(),
                            path: p.clone(),
                            at: Some(to),
                            pid: m.pid,
                            how: "it has it open right now".into(),
                            ..Default::default()
                        });
                    }
                }
                if a.open_files.len() < 300 {
                    a.open_files.push(fs);
                }
            }
        }
    }

    // What appeared where stealers stage what they collect.
    let since = start.unwrap_or_else(|| {
        a.notes.push("Not knowing when it started, ABA looked for files that appeared in the 10 minutes before the catch.".into());
        look_back
    });
    let mut dirs: Vec<Dir> = h.staging_dirs.as_ref().map(|f| f(&c)).unwrap_or_default();
    if let Some(wd) = &h.working_dir {
        let wd = wd(c.pid);
        if !wd.is_empty() {
            dirs.push(Dir { path: wd, depth: 2 });
        }
    }
    if !c.image.is_empty() {
        dirs.push(Dir {
            path: gofs::dir(&c.image),
            depth: 2,
        });
    }
    for p in &open {
        dirs.push(Dir {
            path: gofs::dir(p),
            depth: 0,
        });
    }
    let mut skip: HashSet<String> = c.bait_files.keys().cloned().collect();
    skip.insert(c.image.clone()); // the program itself
    // a real file rewritten in place (a browser's Local State) is no copy of itself
    skip.extend(real_files.keys().cloned());
    // the data folders of browsers in c.running -> store ID
    let mut running_roots: BTreeMap<String, String> = BTreeMap::new();
    for id in c.running.values() {
        for s in &c.stores {
            if &s.id == id && !s.root.is_empty() {
                running_roots.insert(s.root.clone(), s.id.clone());
            }
        }
    }
    let startup = h.startup_dirs.as_ref().map(|f| f(&c)).unwrap_or_default();
    for d in &startup {
        dirs.push(Dir {
            path: d.clone(),
            depth: 0,
        });
    }
    // The program's own code: the files its processes run code from, and the
    // folders they're in (a self-unpacking program's own libraries are
    // counted there, not listed as what it collected).
    let mut code = HashSet::new();
    let mut code_dirs = HashSet::new();
    // The person's own folders are never its code folder, even when it runs
    // from one (a download): anything else that appears there gets listed.
    let u = &c.user;
    let personal: HashSet<String> = [
        &u.downloads,
        &u.desktop,
        &u.documents,
        &u.profile,
        &u.local_app_data,
        &u.roaming_app_data,
    ]
    .into_iter()
    .filter(|d| !d.is_empty())
    .map(|d| paths::key(d))
    .collect();
    if let Some(code_files) = &h.code_files {
        for m in &members {
            for f in code_files(m.pid).unwrap_or_default() {
                if system_file(&f) {
                    continue;
                }
                code.insert(paths::key(&f));
                let d = paths::key(&gofs::dir(&f));
                if !personal.contains(&d) {
                    code_dirs.insert(d);
                }
            }
        }
    }
    let is_own = |p: &str| own_code(p, &code, &code_dirs);
    let (staged, r#where, mut mine) = find_staged(
        &dirs,
        since - TimeDelta::seconds(1),
        &skip,
        &h.evidence_dir,
        Some(&is_own),
    );
    a.staged_where = r#where;
    let mut self_copy = SelfCopy::new(&c.image);
    for mut st in staged {
        if real_files.get(&st.path).is_some_and(|n| !n.is_empty()) {
            continue;
        }
        let in_own = running_roots
            .iter()
            .filter(|(root, _)| paths::under(&st.path, root))
            .map(|(_, id)| id.clone())
            .next_back();
        if let Some(id) = in_own {
            // A file a normally running browser wrote in its own data folder:
            // the browser at work, which ABA can't tell apart (see Running).
            add_busy(&mut f.own_busy, &c.stores, &id);
            continue;
        }
        st.held_open = open.contains(&st.path);
        let kind = archive_kind(&st.path);
        if !kind.is_empty() {
            st.archive = kind.into();
            if kind == "7z" || kind == "rar" {
                st.what = format!("a {kind} archive (ABA can't list what's in one)");
            } else {
                let (entries, more, err) = k.list_archive(&st.path, kind);
                if let Some(e) = &err {
                    st.what = format!("an archive ABA couldn't read all of: {e:#}");
                }
                let (mut nb, mut nr) = (0, 0);
                for e in &entries {
                    if e.what.starts_with("a bait") {
                        nb += 1;
                    } else if e.what.contains("the same bytes as your real file") {
                        nr += 1;
                        let (name, store, kind) = store_of_what(&c.stores, &e.what);
                        f.staged_real.push(StagedFact {
                            path: format!("{} > {}", st.path, e.name),
                            store,
                            name,
                            kind,
                            what: format!("the archive {}", st.path),
                            held: st.held_open,
                            at: st.appeared,
                        });
                    } else if e.what.starts_with("named like your")
                        || e.what.starts_with("named like a file of")
                    {
                        f.leads.push(format!(
                            "The archive {}, which appeared at {} while it ran, holds {}, {}.",
                            st.path,
                            clock(st.appeared),
                            e.name,
                            e.what
                        ));
                    }
                }
                if st.what.is_empty() {
                    st.what = format!(
                        "an archive of {} files ({nb} baits, {nr} copies of your real files)",
                        entries.len() as i64 + more
                    );
                }
                let mine_code = err.is_none()
                    && more == 0
                    && code_dirs.contains(&paths::key(&gofs::dir(&st.path)))
                    && all_code(&entries);
                st.entries = entries;
                st.more = more;
                if mine_code {
                    // An archive of program code beside its libraries (PyInstaller's
                    // base_library.zip): part of the program, not what it collected.
                    add_mine(&mut mine, &st);
                    continue;
                }
            }
        } else if self_copy.is(&st.path, st.size) {
            st.what = "a copy of the program itself".into();
        } else {
            let p = st.path.clone();
            let (v, what) = k.classify(&p, st.size, Some(&mut || file_crc(&p)));
            st.what = what;
            if v == IS_REAL {
                let (name, store, kind) = store_of_what(&c.stores, &st.what);
                f.staged_real.push(StagedFact {
                    path: p.clone(),
                    store,
                    name,
                    kind,
                    what: format!("the file {p}"),
                    held: st.held_open,
                    at: st.appeared,
                });
            }
        }
        for d in &startup {
            if paths::same(&gofs::dir(&st.path), d) {
                let what = if st.what == "a copy of the program itself" {
                    "a copy of itself"
                } else {
                    "a new file"
                };
                a.left.push(format!("It put {what} in a folder whose programs start at every sign-in: {}. Delete it once you've ended the program (aba kill), or it may start again.", st.path));
            }
        }
        a.staged.push(st);
    }
    a.unpacked = unpacked_list(mine);

    // Where it was sending: its memory, its file, its connections.
    let mut mem = Scanner::new();
    let mut image = (!h.evidence_dir.is_empty() && h.memory_image && !c.test)
        .then(|| MemImage::new(&evidence_dir(&h.evidence_dir, &c.alert_id), c.pid));
    if let Some(read_memory) = &h.read_memory {
        let mut total = 0i64;
        for m in &members {
            if total >= MEM_TOTAL {
                break;
            }
            let mut last = 0u64;
            let res = read_memory(m.pid, MEM_PER_PROCESS, &mut |base, b| {
                if base != last {
                    mem.r#break();
                }
                last = base + b.len() as u64;
                mem.feed(b);
                if m.pid == c.pid
                    && let Some(img) = &mut image
                {
                    img.write(base, b);
                }
                true
            });
            // Go returns what it read with its error: an error here counts nothing.
            match res {
                Ok(n) => total += n,
                Err(e) if m.pid == c.pid => {
                    a.notes.push(format!("Couldn't read its memory: {e:#}"));
                }
                Err(_) => {}
            }
        }
        a.memory_scanned = total;
    }
    let mut in_file = BTreeMap::new();
    if !c.image.is_empty() {
        let mut fs = Scanner::new();
        if scan_file(&c.image, &mut fs).is_ok() {
            in_file = fs.found();
        }
    }
    a.addresses = addresses(&mem.found(), &in_file);
    for cn in &c.conns {
        if !cn.remote.is_empty()
            && !cn.remote.starts_with("127.")
            && !cn.remote.starts_with("[::1]")
            && cn.remote != "*:*"
        {
            a.addresses.push(alerts::Address {
                kind: KIND_CONN.into(),
                value: cn.remote.clone(),
                r#where: "connection".into(),
            });
        }
    }
    a.notes.push("Connections: only the ones still open when it was frozen are known; any it had already closed aren't.".into());

    decide(&f, &mut a);

    if !h.evidence_dir.is_empty()
        && let Err(e) = save_evidence(&c, h, &mut a, image.as_mut())
    {
        a.notes
            .push(format!("Couldn't save all the evidence: {e:#}"));
    }
    a.finished = Some(Local::now());
    if !a.evidence.is_empty() {
        let _ = write_json(&gofs::j(&[&a.evidence, "autopsy.json"]), &a);
    }
    h.logf(format_args!(
        "autopsy of {}: {} ({})",
        c.alert_id, a.answer, a.headline
    ));
    a
}

/// storeOfWhat finds the store a classification names ("your real Chrome: the
/// same bytes…" starts with the store's name): (name, id, kind).
fn store_of_what(stores: &[Store], what: &str) -> (String, String, String) {
    for s in stores {
        if what.starts_with(&format!("{}:", s.name)) {
            return (s.name.clone(), s.id.clone(), s.kind.clone());
        }
    }
    ("one of your stores".into(), String::new(), String::new())
}

/// systemFile: the operating system's own files every program has open.
fn system_file(p: &str) -> bool {
    let l = gofs::to_slash(p).to_lowercase();
    if l == "c:/windows" {
        return true; // the folder itself, which programs hold open as where they started
    }
    [
        "c:/windows/",
        "/system/",
        "/usr/lib/",
        "/usr/share/",
        "/lib/",
        "/lib64/",
        "/usr/lib64/",
        "/dev/",
        "/proc/",
        "/sys/",
        "/private/var/db/",
        "/library/preferences/",
        "/usr/libexec/",
    ]
    .iter()
    .any(|pre| l.starts_with(pre))
}

/// scanFile looks through (at most FILE_SCAN_MAX of) a file for addresses.
fn scan_file(p: &str, s: &mut Scanner) -> std::io::Result<()> {
    let mut f = File::open(p)?.take(FILE_SCAN_MAX);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match f.read(&mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(k) => s.feed(&buf[..k]),
        }
    }
}

fn evidence_dir(root: &str, alert_id: &str) -> String {
    gofs::j(&[root, alert_id])
}

fn write_json<T: serde::Serialize>(p: &str, v: &T) -> anyhow::Result<()> {
    std::fs::write(p, gojson::marshal_indent(v)?)?;
    Ok(())
}
