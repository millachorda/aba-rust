//! ABA's record of its copies, and what changes it: taking, pruning, holding,
//! letting go, turning off (Go: undo's state.go and take.go).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use super::policy::{self, Policy};
use super::{BUSY, Copy, KIND_ABA, Space, System, UNAVAILABLE, logf};
use crate::alerts::Alert;
use crate::config::{self, Config, UndoCopy, UndoDisk, UndoState};
use crate::gojson::gotime;
use crate::paths;

/// The journal of ABA's copies: DataDir\undo\copies.log. Every copy made or
/// deleted is written here before the state, so a copy made while the state
/// couldn't be saved is still found (Reconcile).
pub fn journal_file(data_dir: &str) -> String {
    paths::join(&[data_dir, "undo", "copies.log"])
}

/// One copy or restore at a time, across the service and the CLI.
pub fn lock_file(data_dir: &str) -> String {
    paths::join(&[data_dir, "undo", ".lock"])
}

/// A journal line (Go: undo.entry).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    #[serde(rename = "op")]
    op: String,
    #[serde(rename = "copy")]
    c: UndoCopy,
    #[serde(rename = "at", with = "gotime")]
    at: Option<DateTime<Local>>,
}

/// Where the undo state lives: config::State.undo in the real service, a
/// value in tests.
pub trait Store: Send + Sync {
    fn load(&self) -> Result<UndoState>;
    fn update(&self, f: &mut dyn FnMut(&mut UndoState) -> Result<()>) -> Result<()>;
}

/// The real store: state.json (requires admin).
pub struct StateFile;

impl Store for StateFile {
    fn load(&self) -> Result<UndoState> {
        Ok(config::load_state()?.undo.unwrap_or_default())
    }
    fn update(&self, f: &mut dyn FnMut(&mut UndoState) -> Result<()>) -> Result<()> {
        // Go's updateErr: up to 5 tries, 200 ms more apart each time.
        let mut last = None;
        for i in 0..5u64 {
            if i > 0 {
                std::thread::sleep(StdDuration::from_millis(200 * i));
            }
            match config::update_state(|s| {
                let u = s.undo.get_or_insert_with(Default::default);
                f(u)
            }) {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow!("state")))
    }
}

/// Held by whoever takes, deletes or restores copies; released on drop.
pub struct Lock(#[allow(dead_code)] fs::File);

/// Undo ties the backend, the state and the data folder together.
pub struct Undo<'a> {
    pub sys: &'a dyn System,
    pub store: &'a dyn Store,
    /// the data folder (paths::data_dir(); a temp folder in tests)
    pub dir: String,
}

#[cfg(windows)]
impl Undo<'static> {
    /// The real thing: Windows' VSS, state.json, the data folder.
    pub fn real() -> Undo<'static> {
        static FILE: StateFile = StateFile;
        Undo {
            sys: super::system(),
            store: &FILE,
            dir: paths::data_dir(),
        }
    }
}

impl Undo<'_> {
    /// Lock waits up to `wait` for the copies' lock.
    pub fn lock(&self, wait: StdDuration) -> Result<Lock> {
        if !self.sys.supported() {
            return Err(anyhow!(UNAVAILABLE));
        }
        let p = lock_file(&self.dir);
        if let Some(d) = std::path::Path::new(&p).parent() {
            fs::create_dir_all(d)?;
        }
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)?;
        let end = Instant::now() + wait;
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(Lock(f)),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < end => {
                    std::thread::sleep(StdDuration::from_millis(200));
                }
                Err(fs::TryLockError::WouldBlock) => return Err(anyhow!(BUSY)),
                Err(fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }

    fn note(&self, op: &str, c: &UndoCopy) -> Result<()> {
        let p = journal_file(&self.dir);
        if let Some(d) = std::path::Path::new(&p).parent() {
            fs::create_dir_all(d)?;
        }
        let e = Entry {
            op: op.into(),
            c: c.clone(),
            at: Some(Local::now()),
        };
        let mut f = fs::OpenOptions::new().create(true).append(true).open(&p)?;
        writeln!(f, "{}", serde_json::to_string(&e)?)?;
        Ok(())
    }

    /// The copies the journal says ABA has (key: lowercase ID). The journal
    /// is rewritten with just those, so it doesn't grow forever.
    fn journaled(&self) -> Result<BTreeMap<String, UndoCopy>> {
        let p = journal_file(&self.dir);
        let b = match fs::read_to_string(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
        };
        let mut m = BTreeMap::new();
        let mut lines = 0;
        for l in b.lines().filter(|l| !l.trim().is_empty()) {
            lines += 1;
            let Ok(e) = serde_json::from_str::<Entry>(l) else {
                continue;
            };
            let k = e.c.id.to_lowercase();
            if e.op == "made" {
                m.insert(k, e.c);
            } else {
                m.remove(&k);
            }
        }
        if lines > m.len() {
            let mut out = String::new();
            for c in m.values() {
                let e = Entry {
                    op: "made".into(),
                    c: c.clone(),
                    at: c.created,
                };
                out.push_str(&serde_json::to_string(&e)?);
                out.push('\n');
            }
            let tmp = format!("{p}.tmp");
            fs::write(&tmp, out)?;
            fs::rename(&tmp, &p)?;
        }
        Ok(m)
    }

    /// Reconcile puts copies the journal has, but the state lost, back on the
    /// record.
    pub fn reconcile(&self) -> Result<()> {
        let j = self.journaled()?;
        if j.is_empty() {
            return Ok(());
        }
        self.store.update(&mut |u| {
            for (k, c) in &j {
                if !u.copies.iter().any(|x| x.id.to_lowercase() == *k) {
                    logf(format!(
                        "ransomware undo: back on ABA's record (from its journal): {}",
                        c.id
                    ));
                    u.copies.push(c.clone());
                }
            }
            Ok(())
        })
    }

    /// The volumes holding the protected user's folders.
    pub fn volumes(&self, cfg: &Config) -> Result<Vec<String>> {
        let roots = scope(cfg, "");
        if roots.is_empty() {
            return Err(anyhow!("ABA doesn't know whose files to protect"));
        }
        let mut vols: Vec<String> = Vec::new();
        for r in roots {
            let v = self.sys.volume_of(&r)?;
            if !vols.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
                vols.push(v);
            }
        }
        Ok(vols)
    }

    /// DueNow: whether any disk needs a copy now.
    pub fn due_now(&self, cfg: &Config, now: DateTime<Local>) -> bool {
        let Ok(vols) = self.volumes(cfg) else {
            return false;
        };
        let p = policy::policy_of(&cfg.undo);
        let copies = self.store.load().map(|u| u.copies).unwrap_or_default();
        vols.iter().any(|v| policy::due(&p, &copies, v, now))
    }

    fn space_with_baseline(&self, u: &mut UndoState, vol: &str, ours: i64) -> Result<Space> {
        let mut sp = self.sys.space(vol)?;
        // The baseline is what others' copies held when ABA had none here.
        if ours == 0 && sp.known {
            u.baselines.insert(vol.to_string(), sp.used);
        }
        sp.others = u.baselines.get(vol).copied().unwrap_or(0);
        Ok(sp)
    }

    /// Take makes a copy of every disk the user's folders are on (what room
    /// and the policy allow). It returns whether it made one, and the disks
    /// copied or why not; errors are joined.
    pub fn take(&self, cfg: &Config, why: &str) -> Result<(bool, String)> {
        let vols = self.volumes(cfg)?;
        let p = policy::policy_of(&cfg.undo);
        let mut u = self.store.load()?;
        let now = Local::now();
        let (mut made, mut skips, mut errs) = (Vec::new(), Vec::new(), Vec::new());
        for vol in &vols {
            let ours = u
                .copies
                .iter()
                .filter(|c| c.volume.eq_ignore_ascii_case(vol))
                .count() as i64;
            if ours >= p.max_copies {
                skips.push(format!("ABA already has {ours} copies of this disk"));
                continue;
            }
            let sp = match self.space_with_baseline(&mut u, vol, ours) {
                Ok(sp) => sp,
                Err(e) => {
                    errs.push(format!("{e:#}"));
                    continue;
                }
            };
            let why_not = policy::room(&p, &sp);
            if !why_not.is_empty() {
                skips.push(why_not);
                continue;
            }
            // guess: ABA asks for its cap of the disk on top of the limit
            // that was there before it.
            let want = p.cap * sp.total / 100;
            if let Err(e) = self.fit_limit(&mut u, vol, &sp, want) {
                logf(format!("ransomware undo: {e:#}"));
            }
            match self.sys.create(vol) {
                Ok(c) => {
                    let uc = UndoCopy {
                        id: c.id.clone(),
                        volume: c.volume.clone(),
                        device: c.device.clone(),
                        created: c.created,
                        ..Default::default()
                    };
                    logf(format!(
                        "ransomware undo: made {} ({})",
                        c.id,
                        c.created.unwrap_or(now).format("%Y-%m-%d %H:%M:%S")
                    ));
                    let _ = self.note("made", &uc);
                    u.copies.push(uc);
                    made.push(self.sys.disk_name(vol));
                }
                Err(e) => errs.push(format!("{e:#}")),
            }
        }
        let (skip, err) = (skips.join("; "), errs.join("; "));
        let baselines = u.baselines.clone();
        let storage = u.storage.clone();
        let mine = u.copies.clone();
        self.store.update(&mut |s| {
            s.last_try = Some(now);
            s.last_error = err.clone();
            s.last_skip = skip.clone();
            s.baselines = baselines.clone();
            s.storage = storage.clone();
            for c in &mine {
                if !s.copies.iter().any(|x| x.id.eq_ignore_ascii_case(&c.id)) {
                    s.copies.push(c.clone());
                }
            }
            Ok(())
        })?;
        let _ = self.note_disks(&vols);
        if !err.is_empty() {
            return Err(anyhow!(err));
        }
        let _ = why;
        if made.is_empty() {
            return Ok((false, skip));
        }
        Ok((true, made.join(", ")))
    }

    /// fitLimit sets Windows' shadow storage limit of vol so ABA's copies fit.
    fn fit_limit(&self, u: &mut UndoState, vol: &str, sp: &Space, want: i64) -> Result<()> {
        let at = u
            .storage
            .iter()
            .position(|r| r.volume.eq_ignore_ascii_case(vol));
        let rec = at.map(|i| u.storage[i].clone());
        let (limit, set, next) = policy::fit_limit(rec.as_ref(), sp, want);
        let Some(mut next) = next else {
            return Ok(());
        };
        next.volume = vol.to_string();
        if next.theirs && !rec.as_ref().is_some_and(|r| r.theirs) {
            logf(format!(
                "ransomware undo: someone changed the shadow storage limit of {} to {}: ABA leaves it as it is",
                self.sys.disk_name(vol),
                policy::size(sp.max)
            ));
        }
        if set {
            self.sys.resize(vol, limit)?;
            logf(format!(
                "ransomware undo: shadow storage of {}: at most {} (was {})",
                self.sys.disk_name(vol),
                policy::size(limit),
                policy::size(sp.max)
            ));
        }
        match at {
            Some(i) => u.storage[i] = next,
            None => u.storage.push(next),
        }
        Ok(())
    }

    /// PutLimitsBack gives each disk back the shadow storage limit it had
    /// before ABA, once ABA has no copies there (unless someone changed it).
    pub fn put_limits_back(&self) -> Result<()> {
        let u = self.store.load()?;
        let mut done: Vec<String> = Vec::new();
        let mut errs = Vec::new();
        for r in &u.storage {
            if u.copies
                .iter()
                .any(|c| c.volume.eq_ignore_ascii_case(&r.volume))
            {
                continue;
            }
            if !r.theirs && r.set != r.before && r.before != 0 {
                match self.sys.resize(&r.volume, r.before) {
                    Ok(()) => logf(format!(
                        "ransomware undo: shadow storage limit of {} back to {}",
                        self.sys.disk_name(&r.volume),
                        super::limit_text(r.before)
                    )),
                    Err(e) => {
                        errs.push(format!("put Windows' shadow storage limit back: {e:#}"));
                        continue;
                    }
                }
            }
            done.push(r.volume.clone());
        }
        if !done.is_empty() {
            self.store.update(&mut |s| {
                s.storage.retain(|r| !done.contains(&r.volume));
                Ok(())
            })?;
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errs.join("; ")))
        }
    }

    /// NoteDisks records each disk's room for the status.
    pub fn note_disks(&self, vols: &[String]) -> Result<()> {
        let now = Local::now();
        let disks: Vec<UndoDisk> = vols
            .iter()
            .filter_map(|v| {
                let sp = self.sys.space(v).ok()?;
                Some(UndoDisk {
                    volume: v.clone(),
                    total: sp.total,
                    free: sp.free,
                    known: sp.known,
                    used: sp.used,
                    max: sp.max,
                    at: Some(now),
                })
            })
            .collect();
        self.store.update(&mut |s| {
            s.disks = disks.clone();
            Ok(())
        })
    }

    /// forget takes copies off ABA's record (and its journal).
    fn forget(&self, ids: &[String], op: &str) -> Result<()> {
        let u = self.store.load()?;
        for c in u.copies.iter().filter(|c| ids.contains(&c.id)) {
            logf(format!("ransomware undo: off ABA's record: {}", c.id));
            let _ = self.note(op, c);
        }
        self.store.update(&mut |s| {
            s.copies.retain(|c| !ids.contains(&c.id));
            Ok(())
        })
    }

    /// PruneNow deletes the copies the policy no longer keeps. It returns
    /// what it deleted, for the log.
    pub fn prune_now(&self, cfg: &Config, now: DateTime<Local>) -> Result<Vec<String>> {
        let p = policy::policy_of(&cfg.undo);
        let mut u = self.store.load()?;
        let mut vols: Vec<String> = Vec::new();
        for c in &u.copies {
            if !vols.iter().any(|v| v.eq_ignore_ascii_case(&c.volume)) {
                vols.push(c.volume.clone());
            }
        }
        let mut said = Vec::new();
        let mut errs = Vec::new();
        for vol in &vols {
            let ours = u.copies.iter().filter(|c| &c.volume == vol).count() as i64;
            let sp = self
                .space_with_baseline(&mut u, vol, ours)
                .unwrap_or_default();
            for d in policy::prune(&p, &u.copies, vol, &sp, now) {
                match self.sys.delete(&d.copy.id) {
                    Ok(()) => {
                        said.push(format!(
                            "deleted ABA's copy {} from {}: {}",
                            d.copy.id,
                            self.sys.disk_name(vol),
                            d.why
                        ));
                        self.forget(std::slice::from_ref(&d.copy.id), "deleted")?;
                        u.copies.retain(|c| c.id != d.copy.id);
                    }
                    Err(e) => errs.push(format!("{e:#}")),
                }
            }
        }
        if errs.is_empty() {
            Ok(said)
        } else {
            Err(anyhow!(errs.join("; ")))
        }
    }

    /// Vanished finds ABA's copies Windows no longer has, takes them off the
    /// record into `vanished`, and says whether Windows removed them itself.
    pub fn vanished(&self) -> Result<(Vec<UndoCopy>, bool)> {
        let u = self.store.load()?;
        if u.copies.is_empty() {
            return Ok((Vec::new(), false));
        }
        let all = self.sys.list_all()?;
        let gone: Vec<UndoCopy> = u
            .copies
            .iter()
            .filter(|c| {
                !all.iter().any(|x| x.id.eq_ignore_ascii_case(&c.id))
                    && (c.device.is_empty() || self.sys.gone(&c.device))
            })
            .cloned()
            .collect();
        if gone.is_empty() {
            return Ok((gone, false));
        }
        let since = gone
            .iter()
            .filter_map(|c| c.created)
            .min()
            .unwrap_or_else(Local::now);
        let evicted = self.sys.evicted(since);
        for c in &gone {
            logf(format!("ransomware undo: gone from the system: {}", c.id));
            let _ = self.note("gone", c);
        }
        let g = gone.clone();
        self.store.update(&mut |s| {
            s.copies.retain(|c| !g.iter().any(|x| x.id == c.id));
            // guess: Go's Vanished also reads the policy (likely to let
            // copies past their age go quietly); that wasn't recovered.
            s.vanished.extend(g.iter().cloned());
            Ok(())
        })?;
        Ok((gone, evicted))
    }

    /// HoldCopies keeps the copies from before alert a's program started
    /// (Policy.hold).
    pub fn hold_copies(&self, a: &Alert, now: DateTime<Local>) -> Result<()> {
        let (from, _, _) = policy::window(a);
        let from = from.unwrap_or(now);
        let until = now + Policy::default().hold;
        let id = a.id.clone();
        self.store.update(&mut |s| {
            s.copies = policy::hold(&s.copies, from, until, &id);
            Ok(())
        })
    }

    /// ReleaseFor lets go of the copies held for an alert (resolved).
    pub fn release_for(&self, alert_id: &str) -> Result<()> {
        self.store.update(&mut |s| {
            for c in &mut s.copies {
                if let Some(i) = c.held_for.iter().position(|x| x == alert_id) {
                    c.held_for.remove(i);
                    if c.held_for.is_empty() {
                        c.held = None;
                    }
                }
            }
            Ok(())
        })
    }

    /// Off says what turning off leaves behind (the copies age out).
    pub fn off(&self, cfg: &Config) -> String {
        let n = self.store.load().map(|u| u.copies.len()).unwrap_or(0);
        if n == 0 {
            return String::new();
        }
        let _ = cfg;
        format!("ABA's {n} copies stay until they age out")
    }

    /// TurnOff deletes all of ABA's copies and gives Windows its limits
    /// back (`aba undo off --delete-copies`).
    pub fn turn_off(&self) -> Result<String> {
        let u = self.store.load()?;
        logf(format!(
            "ransomware undo: turning off, deleting ABA's {} copies",
            u.copies.len()
        ));
        let mut deleted = Vec::new();
        let mut errs = Vec::new();
        for c in &u.copies {
            match self.sys.delete(&c.id) {
                Ok(()) => deleted.push(c.id.clone()),
                Err(e) => errs.push(format!("{e:#}")),
            }
        }
        self.forget(&deleted, "deleted")?;
        if let Err(e) = self.put_limits_back() {
            errs.push(format!("{e:#}"));
        }
        if let Ok(cfg) = config::load_config()
            && let Ok(v) = self.volumes(&cfg)
        {
            let _ = self.note_disks(&v);
        }
        let n = deleted.len();
        let msg = format!("deleted ABA's {n} cop{}", if n == 1 { "y" } else { "ies" });
        if errs.is_empty() {
            Ok(msg)
        } else {
            Err(anyhow!("{msg}; {}", errs.join("; ")))
        }
    }

    /// All lists every copy of the user's disks, newest first, ABA's marked.
    pub fn all(&self, cfg: &Config) -> Result<Vec<Copy>> {
        let vols = self.volumes(cfg)?;
        let mine = self.store.load()?.copies;
        let mut out: Vec<Copy> = self
            .sys
            .list_all()?
            .into_iter()
            .filter(|c| vols.iter().any(|v| v.eq_ignore_ascii_case(&c.volume)))
            .map(|mut c| {
                if mine.iter().any(|m| m.id.eq_ignore_ascii_case(&c.id)) {
                    c.ours = true;
                    c.kind = KIND_ABA.into();
                }
                c
            })
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.created));
        Ok(out)
    }

    /// Refit sets each disk's shadow storage limit for the current cap.
    pub fn refit(&self, cfg: &Config) -> Result<()> {
        let p = policy::policy_of(&cfg.undo);
        let mut u = self.store.load()?;
        for vol in self.volumes(cfg)? {
            let ours = u.copies.iter().filter(|c| c.volume == vol).count() as i64;
            let sp = self.space_with_baseline(&mut u, &vol, ours)?;
            self.fit_limit(&mut u, &vol, &sp, p.cap * sp.total / 100)
                .context("ABA's state (the limit is left as it is)")?;
        }
        let storage = u.storage.clone();
        self.store.update(&mut |s| {
            s.storage = storage.clone();
            Ok(())
        })
    }
}

/// Scope is the user's folders ransomware undo looks after, narrowed to
/// `only` when given (a folder inside them, or holding some of them).
// guess: the three folders are Desktop, Documents and Downloads (Go passes
// three strings of config.UserInfo).
pub fn scope(cfg: &Config, only: &str) -> Vec<String> {
    let u = &cfg.user;
    let dirs = [&u.desktop, &u.documents, &u.downloads];
    let only = if only.is_empty() {
        String::new()
    } else {
        paths::clean_lexical(only)
    };
    let mut out: Vec<String> = Vec::new();
    for d in dirs.into_iter().filter(|d| !d.is_empty()) {
        let d = paths::clean_lexical(d);
        let pick = if only.is_empty() || within(&d, &only) {
            d
        } else if within(&only, &d) {
            only.clone()
        } else {
            continue;
        };
        if !out.iter().any(|x| paths::same(x, &pick)) {
            out.push(pick);
        }
    }
    out
}

/// within: p is dir or inside it (case-insensitive).
pub fn within(p: &str, dir: &str) -> bool {
    if dir.is_empty() || dir == "." {
        return false;
    }
    match crate::gofs::rel(&dir.to_lowercase(), &p.to_lowercase()) {
        Some(r) => r == "." || !(r == ".." || r.starts_with("..\\") || r.starts_with("../")),
        None => false,
    }
}
