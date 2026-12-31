//! Planting, checking, repairing, blending in, retiring and removing baits.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Local, TimeDelta};

use super::blend_windows::*;
use super::content::{Gen, rint};
use super::*;
use crate::config::{BaitFile, BaitState, State, UserInfo};
use crate::gofs::{dir, j, read_dir, walk};
use crate::paths;

/// legacyMarkers identify baits planted by the original PowerShell honeypot
/// script, so we adopt (and later clean up) them as our own.
pub(crate) const LEGACY_MARKERS: &[&str] = &["j.marsh.1987@outlook.com"];

fn has_legacy_marker(b: &[u8]) -> bool {
    let s = String::from_utf8_lossy(b);
    LEGACY_MARKERS.iter().any(|m| s.contains(m))
}

/// A file's size and last-write time (Go: os.Stat).
fn stat(p: &str) -> std::io::Result<(i64, DateTime<Local>)> {
    let md = fs::metadata(p)?;
    Ok((md.len() as i64, DateTime::from(md.modified()?)))
}

fn not_exist<T>(r: &std::io::Result<T>) -> bool {
    matches!(r, Err(e) if e.kind() == ErrorKind::NotFound)
}

/// Create plants a bait and returns its state. A file that's already there is
/// never overwritten: a bait you added yourself takes it over as it is
/// (s.adopt), a catalog bait is refused. Requires admin for audit rules.
///
/// Create, Repair, Blend and Remove change files in folders that belong to the
/// user while running as administrator. Each does its work through as_owner
/// (blend_windows), which is how an operating system keeps that from being
/// turned against it.
///
/// The state is returned even when planting fails part way (Go returns both).
pub fn create(s: &Spec, u: &UserInfo, g: &Gen) -> (BaitState, anyhow::Result<()>) {
    let files = s.files_for(u);
    let Some(first) = files.first() else {
        return create_inner(s, u, g);
    };
    match as_owner(&first.path, || create_inner(s, u, g)) {
        Ok(r) => r,
        Err(e) => (
            BaitState {
                id: s.id.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                status: "error".into(),
                created_at: Some(Local::now()),
                ..Default::default()
            },
            Err(e),
        ),
    }
}

pub(crate) fn create_inner(s: &Spec, u: &UserInfo, g: &Gen) -> (BaitState, anyhow::Result<()>) {
    let mut bs = BaitState {
        id: s.id.clone(),
        name: s.name.clone(),
        kind: s.kind.clone(),
        status: "ok".into(),
        created_at: Some(Local::now()),
        ..Default::default()
    };
    let r = plant(s, u, g, &mut bs);
    (bs, r)
}

fn plant(s: &Spec, u: &UserInfo, g: &Gen, bs: &mut BaitState) -> anyhow::Result<()> {
    let mut created = HashSet::new();
    for f in s.files_for(u) {
        let d = dir(&f.path);
        let top = top_missing_dir(&d);
        if !top.is_empty() && created.insert(top.clone()) {
            bs.created_dirs.push(top);
        }
        fs::create_dir_all(&d).with_context(|| d.clone())?;
        let mut bf = BaitFile {
            path: f.path.clone(),
            audit: f.audit,
            ..Default::default()
        };
        let there = !not_exist(&fs::symlink_metadata(&f.path));
        if there && !s.adopt {
            // Something of yours is here already (Settle and Plan keep baits
            // away from such files; this is for one that appeared since). It is
            // not a bait and never becomes one. Not opened to look: it could be
            // a bait itself, and opening one gets this program frozen.
            anyhow::bail!(
                "{} is already there and isn't ABA's: left as it is, and {} wasn't planted",
                f.path,
                s.name
            );
        }
        if there {
            // Take over the file you chose yourself (`aba bait add <path>`).
            let b = fs::read(&f.path).with_context(|| f.path.clone())?;
            if f.text {
                bf.text = String::from_utf8_lossy(&b).into_owned();
            }
            bf.created = has_legacy_marker(&b); // the original honeypot script's: cleaned up as ABA's
        } else {
            let data = (f.generate)(g);
            fs::write(&f.path, &data).with_context(|| f.path.clone())?;
            bf.created = true;
            if f.text {
                bf.text = String::from_utf8_lossy(&data).into_owned();
            }
            age_file(&f.path);
            owned_by(&f.path, &u.sid);
        }
        if f.audit {
            set_tripwire(&f.path).with_context(|| format!("audit rule on {}", f.path))?;
        }
        if let Ok((size, mt)) = stat(&f.path) {
            (bf.size, bf.mod_time) = (size, Some(mt));
        }
        bs.files.push(bf);
    }
    // Folders ABA made: owned by you and older than what's in them, like a
    // real app's. (Last, because creating a file updates its folder's dates.)
    for d in &bs.created_dirs {
        age_tree(d, &u.sid);
    }
    Ok(())
}

/// topMissingDir returns the highest ancestor of d that doesn't exist yet.
fn top_missing_dir(d: &str) -> String {
    let mut top = String::new();
    let mut d = d.to_string();
    loop {
        if fs::metadata(&d).is_ok() {
            return top;
        }
        top = d.clone();
        let parent = dir(&d);
        if parent == d {
            return top;
        }
        d = parent;
    }
}

// Blending in.
//
// A bait has to pass for an ordinary file at a glance, because a stealer can
// look at a file's properties (a folder listing gives them all) without
// opening it, and so without tripping anything. Things real files have that a
// freshly planted one doesn't, unless ABA takes care of them:
//
//   - an age: nothing a browser wrote was created this minute;
//   - three different timestamps: created, modified and last opened are never
//     the same instant on a file that's been used;
//   - a folder older than the files in it;
//   - you as the owner: files created by an installer running as
//     administrator belong to "Administrators", which nothing on your Desktop
//     normally does;
//   - the same indexing setting as their neighbours. (ABA used to mark baits
//     "don't index" to keep Windows Search away, which made them the only such
//     files in Documents. Windows Search is ignored by name anyway.)
//
// The logic here is the same everywhere. Reading and setting a file's dates,
// owner and indexing flag is up to the operating system: blend_windows.

/// up to a second, to the 100 ns
fn jitter() -> TimeDelta {
    TimeDelta::nanoseconds(rint(1_000_000_000))
}

/// ageFile backdates a new bait: created 1 to 14 months ago, last changed some
/// time after that, last opened later still.
pub(crate) fn age_file(path: &str) {
    let now = Local::now();
    let created =
        now - TimeDelta::hours((30 + rint(400)) * 24) - TimeDelta::seconds(rint(86400)) - jitter();
    let age = now - created;
    let written = created + TimeDelta::hours(rint(age.num_hours() * 3 / 4 + 1)) + jitter();
    let accessed = written + TimeDelta::hours(rint((now - written).num_hours() / 2 + 1)) + jitter();
    set_times(path, created, accessed, written);
}

/// ageTree makes a folder ABA created (and the folders inside it) look as old
/// as its contents: created a while before its oldest entry, last changed when
/// its newest was. It returns the folder's creation time.
pub(crate) fn age_tree(d: &str, owner_sid: &str) -> Option<DateTime<Local>> {
    let entries = read_dir(d)?;
    let (mut oldest, mut newest): (Option<DateTime<Local>>, Option<DateTime<Local>>) = (None, None);
    let mut note = |c: Option<DateTime<Local>>, w: Option<DateTime<Local>>| {
        if let Some(c) = c
            && oldest.is_none_or(|o| c < o)
        {
            oldest = Some(c);
        }
        if let Some(w) = w
            && newest.is_none_or(|n| w > n)
        {
            newest = Some(w);
        }
    };
    for (name, is_dir) in entries {
        let p = j(&[d, &name]);
        if is_dir {
            let c = age_tree(&p, owner_sid);
            note(c, c);
            continue;
        }
        if let Some((c, w)) = get_times(&p) {
            note(Some(c), Some(w));
        }
    }
    let oldest = oldest?;
    let newest = newest.unwrap_or(oldest);
    let created = oldest - TimeDelta::minutes(1 + rint(30 * 24 * 60)) - jitter();
    set_times(d, created, newest + jitter(), newest + jitter());
    owned_by(d, owner_sid);
    Some(created)
}

/// legacyEmptyDB is the size of the empty, table-less database older versions
/// planted as "Login Data", "Cookies"…: one page, on every install.
pub(crate) const LEGACY_EMPTY_DB: i64 = 4096;

/// Blend brings the baits of an install made by an older version in line with
/// the list above: owner and indexing, and real-looking databases in place of
/// the empty ones (see sqlite). Only files ABA created itself and nothing
/// has written to since. It reports whether it rewrote anything.
pub fn blend(bs: &mut BaitState, s: &Spec, u: &UserInfo, g: &Gen) -> bool {
    let Some(first) = bs.files.first().map(|f| f.path.clone()) else {
        return false;
    };
    as_owner(&first, || blend_inner(bs, s, u, g)).unwrap_or(false)
}

fn blend_inner(bs: &mut BaitState, s: &Spec, u: &UserInfo, g: &Gen) -> bool {
    let mut changed = false;
    let gens: HashMap<String, FileSpec> = s
        .files_for(u)
        .into_iter()
        .map(|f| (f.path.to_lowercase(), f))
        .collect();
    for f in bs.files.iter_mut() {
        if !f.created {
            continue;
        }
        let Ok(md) = fs::symlink_metadata(&f.path) else {
            continue;
        };
        owned_by(&f.path, &u.sid);
        indexed_like_folder(&f.path);
        let mt = md.modified().ok().map(DateTime::<Local>::from);
        let untouched = md.len() as i64 == f.size && mt.is_some() && mt == f.mod_time;
        // Older versions gave a bait one timestamp for created, modified and
        // opened alike: spread them out.
        if let Some((c, w)) = get_times(&f.path)
            && untouched
            && c == w
        {
            age_file(&f.path);
            if let Ok((_, mt)) = stat(&f.path) {
                f.mod_time = Some(mt);
                changed = true;
            }
        }
        let Some(spec) = gens.get(&f.path.to_lowercase()) else {
            continue;
        };
        if !untouched || f.size != LEGACY_EMPTY_DB {
            continue;
        }
        let data = (spec.generate)(g);
        if data.len() as i64 == LEGACY_EMPTY_DB || !data.starts_with(b"SQLite format 3") {
            continue;
        }
        // Written in place: the file keeps its audit rule.
        if fs::write(&f.path, &data).is_err() {
            continue;
        }
        age_file(&f.path);
        if let Ok((size, mt)) = stat(&f.path) {
            (f.size, f.mod_time) = (size, Some(mt));
        }
        changed = true;
    }
    for d in &bs.created_dirs {
        // A folder newer than something in it is one ABA made in a hurry.
        let mut newer = false;
        let dc = get_times(d).map(|t| t.0);
        walk(d, &mut |p, md| {
            if md.is_dir() {
                owned_by(p, &u.sid);
            }
            if let (Some(dc), Some((c, _))) = (dc, get_times(p))
                && p != d
                && c < dc
            {
                newer = true;
            }
        });
        if newer {
            age_tree(d, &u.sid);
        }
    }
    changed
}

/// Problem found by Check.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Problem {
    pub file: String,
    /// missing | no-audit | modified
    pub kind: String,
    pub detail: String,
}

/// Check inspects a bait without reading its contents (reading would trip it).
pub fn check(bs: &BaitState) -> Vec<Problem> {
    let mut out = Vec::new();
    for f in &bs.files {
        let st = stat(&f.path);
        if not_exist(&st) {
            out.push(Problem {
                file: f.path.clone(),
                kind: "missing".into(),
                detail: String::new(),
            });
            continue;
        }
        let Ok((size, mt)) = st else { continue };
        if f.audit && matches!(has_tripwire(&f.path), Ok(false)) {
            out.push(Problem {
                file: f.path.clone(),
                kind: "no-audit".into(),
                detail: "audit rule was stripped (an editor rewrote the file?)".into(),
            });
        }
        if f.size != 0 && (size != f.size || Some(mt) != f.mod_time) {
            out.push(Problem {
                file: f.path.clone(),
                kind: "modified".into(),
                detail: "contents changed".into(),
            });
        }
    }
    out
}

/// Repair fixes problems: recreates missing files and re-applies audit rules.
pub fn repair(
    bs: &mut BaitState,
    s: &Spec,
    u: &UserInfo,
    g: &Gen,
    probs: &[Problem],
) -> anyhow::Result<()> {
    let Some(first) = probs.first() else {
        return Ok(());
    };
    as_owner(&first.file, || repair_inner(bs, s, u, g, probs))?
}

fn repair_inner(
    bs: &mut BaitState,
    s: &Spec,
    u: &UserInfo,
    g: &Gen,
    probs: &[Problem],
) -> anyhow::Result<()> {
    let specs: HashMap<String, FileSpec> = s
        .files_for(u)
        .into_iter()
        .map(|f| (f.path.to_lowercase(), f))
        .collect();
    let mut first_err: Option<anyhow::Error> = None;
    for p in probs {
        let Some(idx) = bs
            .files
            .iter()
            .rposition(|f| f.path.to_lowercase() == p.file.to_lowercase())
        else {
            continue;
        };
        let bf = &mut bs.files[idx];
        let mut reaudit = p.kind == "no-audit";
        match p.kind.as_str() {
            "missing" => {
                let Some(fs_) = specs.get(&p.file.to_lowercase()) else {
                    continue;
                };
                let _ = fs::create_dir_all(dir(&p.file));
                // Go: a text bait gets its recorded text back (even an empty
                // one), anything else fresh content.
                let data = if fs_.text {
                    bf.text.clone().into_bytes()
                } else {
                    (fs_.generate)(g)
                };
                if let Err(e) = fs::write(&p.file, &data) {
                    first_err.get_or_insert(e.into());
                    continue;
                }
                age_file(&p.file);
                owned_by(&p.file, &u.sid);
                bf.created = true;
                if fs_.text {
                    bf.text = String::from_utf8_lossy(&data).into_owned();
                }
                reaudit = true; // Go: fallthrough
            }
            "modified" => {
                // Something (you, or a real app) wrote to it: from now on we never
                // delete it, we only take our audit rule off when removing.
                bf.created = false;
                if let Ok((size, mt)) = stat(&p.file) {
                    (bf.size, bf.mod_time) = (size, Some(mt));
                }
            }
            _ => {}
        }
        if reaudit {
            if bf.audit
                && let Err(e) = set_tripwire(&p.file)
            {
                first_err.get_or_insert(e);
            }
            if let Ok((size, mt)) = stat(&p.file) {
                (bf.size, bf.mod_time) = (size, Some(mt));
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// Downloads is the person's Downloads folder: the one Windows knows if it's
/// inside their profile, else the usual one (Go: baits.Downloads).
pub fn downloads(u: &UserInfo) -> String {
    if !u.downloads.is_empty() && paths::under(&u.downloads, &u.profile) {
        return u.downloads.clone();
    }
    if u.profile.is_empty() {
        return String::new();
    }
    j(&[&u.profile, "Downloads"])
}

/// Remove takes a bait away: audit rules first (so deleting doesn't alert),
/// then files ABA created, then folders it created if they're now empty.
/// Adopted files the user made themselves are kept.
pub fn remove(bs: &mut BaitState) -> anyhow::Result<()> {
    let Some(first) = bs.files.first().map(|f| f.path.clone()) else {
        return remove_inner(bs);
    };
    as_owner(&first, || remove_inner(bs))?
}

fn remove_inner(bs: &mut BaitState) -> anyhow::Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    for f in &bs.files {
        if f.audit {
            let _ = clear_tripwire(&f.path);
        }
        // Only delete a file if it's still exactly what we planted. If anything
        // rewrote it (e.g. the real app moved in and saved its own data there),
        // it's no longer ours: keep it.
        if f.created && unchanged(f) {
            match remove_file(&f.path) {
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    first_err.get_or_insert(anyhow::Error::new(e).context(f.path.clone()));
                }
                Err(_) => {}
                Ok(()) => {
                    // The name stays visible until every handle closes (the service's
                    // instant-freeze guard lets go a moment after the delete), so wait
                    // for it: callers report "removed" right after this returns.
                    for _ in 0..20 {
                        if not_exist(&fs::symlink_metadata(&f.path)) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
    }
    if let Some(e) = first_err {
        // The bait stays on record with what's left of it (see remove_file's
        // callers): drop the files that are gone, or the next check would take
        // them for deleted by someone and put them back.
        bs.files.retain(|f| fs::symlink_metadata(&f.path).is_ok());
        return Err(e);
    }
    // A just-deleted file can linger for a moment while another handle on it
    // closes (e.g. ABA's own instant-freeze guard letting go), so retry briefly.
    for d in bs.created_dirs.iter().rev() {
        for _ in 0..5 {
            if remove_empty_tree(d) {
                break;
            }
            if fs::metadata(d).is_err() || !only_pending_deletes(d, bs) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    Ok(())
}

/// removeFile deletes path, giving a program that has it open a few seconds to
/// let go. On Windows a file can't be deleted while a program has it open
/// without allowing that (most do, e.g. ABA's own guard; many don't, e.g. any
/// Go or C program's plain open), and the bait was often read just before it
/// is removed: by a reader that was frozen, then let go or killed, and is still
/// on its way out.
fn remove_file(path: &str) -> std::io::Result<()> {
    let mut r = Ok(());
    for _ in 0..20 {
        r = fs::remove_file(path);
        match &r {
            Ok(()) => return r,
            Err(e) if e.kind() == ErrorKind::NotFound => return r,
            Err(_) => std::thread::sleep(Duration::from_millis(150)),
        }
    }
    r
}

/// removeEmptyTree deletes d and empty subdirectories, keeping anything with
/// files in it (e.g. if the real app has since moved in).
fn remove_empty_tree(d: &str) -> bool {
    let Some(entries) = read_dir(d) else {
        return false;
    };
    // Our own files (including fake leveldb LOCK files) were already deleted by
    // Remove; anything left belongs to someone else (e.g. the real app) and
    // keeps the folder.
    let mut empty = true;
    for (name, is_dir) in entries {
        if is_dir && remove_empty_tree(&j(&[d, &name])) {
            continue;
        }
        empty = false;
    }
    empty && fs::remove_dir(d).is_ok()
}

/// Index maps lowercase file paths (paths::key) to bait IDs, for event lookup.
pub fn index(st: &State) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for (id, bs) in &st.baits {
        if bs.status == "retired" {
            continue;
        }
        for f in bs.files.iter().filter(|f| f.audit) {
            m.insert(paths::key(&f.path), id.clone());
        }
    }
    m
}

/// unchanged reports whether a bait file still has the size and timestamp we recorded.
fn unchanged(f: &BaitFile) -> bool {
    match stat(&f.path) {
        Err(_) => true, // already gone; nothing to protect
        Ok((size, mt)) => size == f.size && Some(mt) == f.mod_time,
    }
}

/// Retire removes a decoy whose real app is now installed, plus any baits
/// living inside it (e.g. fake MetaMask inside a fake browser the user now
/// really uses). Returns the IDs retired.
pub fn retire(st: &mut State, u: &UserInfo, id: &str, why: &str) -> Vec<String> {
    match st.baits.get(id) {
        Some(bs) if bs.status != "retired" => {}
        _ => return vec![],
    }
    let mut out = Vec::new();
    if let Some(root) = by_id(id).and_then(|s| s.root.map(|r| r(u))) {
        let inside: Vec<String> = st
            .baits
            .iter()
            .filter(|(oid, o)| {
                *oid != id
                    && o.status != "retired"
                    && o.files
                        .first()
                        .is_some_and(|f| paths::under(&f.path, &root))
            })
            .map(|(oid, _)| oid.clone())
            .collect();
        for oid in inside {
            let other = st.baits.get_mut(&oid).unwrap();
            let _ = remove(other);
            (other.status, other.status_note, other.retired_at) = (
                "retired".into(),
                format!("{HOST_RETIRED}{why}"),
                Some(Local::now()),
            );
            out.push(oid);
        }
    }
    let bs = st.baits.get_mut(id).unwrap();
    let _ = remove(bs);
    (bs.status, bs.status_note, bs.retired_at) = ("retired".into(), why.into(), Some(Local::now()));
    out.push(id.into());
    out
}

/// HostRetired starts the status note of a bait retired only because the decoy
/// it lived in was.
pub const HOST_RETIRED: &str = "its host decoy was retired: ";

/// RecentlyRetired counts decoys retired in their own right within d.
pub fn recently_retired(st: &State, d: Duration) -> usize {
    let now = Local::now();
    st.baits
        .values()
        .filter(|bs| {
            bs.status == "retired"
                && bs
                    .retired_at
                    .is_some_and(|t| (now - t).to_std().is_ok_and(|since| since < d) || t > now)
                && !bs.status_note.starts_with(HOST_RETIRED)
        })
        .count()
}

/// onlyPendingDeletes reports whether everything left under d is one of our
/// own bait files (i.e. waiting to vanish), so it's worth retrying.
fn only_pending_deletes(d: &str, bs: &BaitState) -> bool {
    let ours: HashSet<String> = bs
        .files
        .iter()
        .filter(|f| f.created)
        .map(|f| paths::key(&f.path))
        .collect();
    let mut only = true;
    walk(d, &mut |p, md| {
        if !md.is_dir() && !ours.contains(&paths::key(p)) {
            only = false;
        }
    });
    only
}
