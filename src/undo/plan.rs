//! What a restore would put back (the preview), and putting it back (Go:
//! undo.PlanFor, MakePlan, Restore, Record and the planner).
//!
//! guess: this file is rebuilt from the binary's strings only (the walk,
//! the classification and restore_one); Go's checkRoot owner check, os.Root
//! relative opens, sameAs (owner/ACL) and setAttrs are not ported. Do not
//! wire the restore before those are decoded and tried on a VM.
//!
//! A restore never writes through a junction or link, never overwrites: what
//! is there now is kept aside under a new name, and the copy's file is linked
//! into place only where no file is.

use std::fs;
use std::io::Read;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::state::scope;
use super::{Copy, Undo, choose, entropy, size, window};
use crate::alerts::Alert;
use crate::config::Config;
use crate::gojson::gotime;
use crate::paths;

/// One file of a plan (Go: undo.Item).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "size", skip_serializing_if = "is_zero")]
    pub size: i64,
    #[serde(
        rename = "was",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub was: Option<DateTime<Local>>,
    #[serde(
        rename = "now",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub now: Option<DateTime<Local>>,
    #[serde(rename = "nowSize", skip_serializing_if = "is_zero")]
    pub now_size: i64,
    #[serde(rename = "copy", skip_serializing_if = "String::is_empty")]
    pub copy: String,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// Go: undo.Counts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    #[serde(rename = "restore")]
    pub restore: i64,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "unsure")]
    pub unsure: i64,
    #[serde(rename = "kept")]
    pub kept: i64,
    #[serde(rename = "new")]
    pub new: i64,
    #[serde(rename = "skipped")]
    pub skipped: i64,
}

/// A root folder of a plan (Go: undo.RootInfo).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootInfo {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "moved", skip_serializing_if = "String::is_empty")]
    pub moved: String,
}

/// What a restore would do (Go: undo.Plan). The window shows it, and the
/// restore runs it only if its digest still matches.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    #[serde(rename = "alert", skip_serializing_if = "String::is_empty")]
    pub alert: String,
    #[serde(rename = "program", skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(rename = "from", with = "gotime")]
    pub from: Option<DateTime<Local>>,
    #[serde(rename = "to", with = "gotime")]
    pub to: Option<DateTime<Local>>,
    #[serde(rename = "stopped")]
    pub stopped: bool,
    #[serde(rename = "manual", skip_serializing_if = "String::is_empty")]
    pub manual: String,
    #[serde(rename = "copies")]
    pub copies: Vec<Copy>,
    #[serde(rename = "restore")]
    pub restore: Vec<Item>,
    #[serde(rename = "unsure")]
    pub unsure: Vec<Item>,
    #[serde(rename = "kept")]
    pub kept: Vec<Item>,
    #[serde(rename = "new")]
    pub new: Vec<Item>,
    #[serde(rename = "skipped")]
    pub skipped: Vec<Item>,
    #[serde(rename = "counts")]
    pub counts: Counts,
    #[serde(rename = "notes")]
    pub notes: Vec<String>,
    #[serde(rename = "roots")]
    pub roots: Vec<RootInfo>,
    #[serde(rename = "digest")]
    pub digest: String,
    #[serde(rename = "truncated", skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(rename = "incomplete", skip_serializing_if = "std::ops::Not::not")]
    pub incomplete: bool,
    #[serde(rename = "scanned")]
    pub scanned: i64,
}

/// One file put back, or not (Go: undo.Done).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Done {
    #[serde(rename = "path")]
    pub path: String,
    /// where it went, when not at path (a file was there)
    #[serde(rename = "as", skip_serializing_if = "String::is_empty")]
    pub as_: String,
    /// where what was at path went
    #[serde(rename = "kept", skip_serializing_if = "String::is_empty")]
    pub kept: String,
    #[serde(rename = "error", skip_serializing_if = "String::is_empty")]
    pub err: String,
}

/// What a restore did (Go: undo.Outcome).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Outcome {
    #[serde(rename = "alert", skip_serializing_if = "String::is_empty")]
    pub alert: String,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
    #[serde(rename = "restored")]
    pub restored: Vec<Done>,
    #[serde(rename = "failed")]
    pub failed: Vec<Done>,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "record", skip_serializing_if = "String::is_empty")]
    pub record: String,
}

/// The most files a plan lists.
// guess: the binary's limit wasn't recovered.
const MAX_ITEMS: usize = 50_000;

/// Files nobody minds (never restored, never "new").
fn ignored(name: &str) -> bool {
    let n = name.to_lowercase();
    matches!(
        n.as_str(),
        ".ds_store" | "thumbs.db" | "desktop.ini" | ".localized"
    ) || n.starts_with("~$")
}

fn when(t: Option<DateTime<Local>>) -> String {
    t.map(|t| t.format("%b %-d %H:%M").to_string())
        .unwrap_or_default()
}

/// PlanFor works out what a restore for alert a (or from copy `copy_id`)
/// would put back, under `only` (a folder; "" for all the user's folders).
pub fn plan_for(
    u: &Undo,
    cfg: &Config,
    a: Option<&Alert>,
    copy_id: &str,
    only: &str,
    now: DateTime<Local>,
) -> Result<Plan> {
    let roots = scope(cfg, only);
    if roots.is_empty() {
        return Err(anyhow!("ABA doesn't know whose files to protect"));
    }
    let copies = u.all(cfg).context("listing the copies")?;
    let mut p = Plan::default();
    match a {
        Some(a) => {
            let (from, to, stopped) = window(a);
            p.alert = a.id.clone();
            p.program = a.exe_name();
            p.from = from;
            p.to = if stopped { to } else { Some(now) };
            p.stopped = stopped;
            if stopped {
                p.notes.push(format!(
                    "{} started: everything that changed since the copy, up to when it was stopped, counts.",
                    p.program
                ));
            } else {
                p.notes.push(format!(
                    "{} wasn't stopped: end it first (Kill it), or it can damage the files again.",
                    p.program
                ));
            }
        }
        None => {
            p.to = Some(now);
            p.stopped = true;
        }
    }
    let mut chosen: Vec<Copy> = Vec::new();
    for root in &roots {
        let vol = u.sys.volume_of(root)?;
        let c = if !copy_id.is_empty() {
            copies
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(copy_id.trim_matches(['{', '}'])))
                .cloned()
                .ok_or_else(|| anyhow!("there's no copy {copy_id:?} (see `aba undo list`)"))?
        } else {
            let from = p.from.unwrap_or(now);
            match choose(&copies, &vol, from) {
                Some(c) => c,
                None => {
                    // A program older than every copy: the oldest one counts.
                    let oldest = copies
                        .iter()
                        .filter(|c| c.volume.eq_ignore_ascii_case(&vol))
                        .min_by_key(|c| c.created)
                        .cloned();
                    match oldest {
                        Some(c) if a.is_some() => {
                            p.notes.push(format!(
                                "{} (or another copy of it) was already running before the oldest copy: everything that changed since the copy of {} counts.",
                                p.program,
                                when(c.created)
                            ));
                            c
                        }
                        _ => {
                            return Err(anyhow!(
                                "there's no copy from before {} started ({}): ransomware undo can't bring these files back",
                                if p.program.is_empty() {
                                    "it"
                                } else {
                                    &p.program
                                },
                                when(p.from)
                            ));
                        }
                    }
                }
            }
        };
        if a.is_none() {
            p.from = c.created;
            p.manual = c.id.clone();
        }
        let mut r = u.sys.open(&c)?;
        let in_copy = r.path(root)?;
        p.roots.push(RootInfo {
            path: root.clone(),
            id: c.id.clone(),
            ..Default::default()
        });
        let from = p.from.or(c.created).unwrap_or(now);
        let to = p.to.unwrap_or(now);
        walk(&mut p, &c.id, root, &in_copy, from, to);
        if !chosen.iter().any(|x| x.id == c.id) {
            chosen.push(c);
        }
    }
    p.copies = chosen;
    count(&mut p);
    p.digest = digest(&p)?;
    Ok(p)
}

fn mtime(m: &fs::Metadata) -> Option<DateTime<Local>> {
    m.modified().ok().map(DateTime::<Local>::from)
}

fn birth(m: &fs::Metadata) -> Option<DateTime<Local>> {
    m.created().ok().map(DateTime::<Local>::from)
}

#[cfg(windows)]
fn is_link(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
}

#[cfg(not(windows))]
fn is_link(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

fn total(p: &Plan) -> usize {
    p.restore.len() + p.unsure.len() + p.kept.len() + p.new.len() + p.skipped.len()
}

/// walk compares live folder `live` with its copy `copy`, file by file.
fn walk(
    p: &mut Plan,
    id: &str,
    live: &str,
    copy: &str,
    from: DateTime<Local>,
    to: DateTime<Local>,
) {
    let Ok(rd) = fs::read_dir(copy) else {
        p.incomplete = true;
        return;
    };
    let mut seen = std::collections::HashSet::new();
    for e in rd.flatten() {
        if total(p) >= MAX_ITEMS {
            p.truncated = true;
            return;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        seen.insert(name.to_lowercase());
        let (cp, lp) = (paths::join(&[copy, &name]), paths::join(&[live, &name]));
        let Ok(cm) = fs::symlink_metadata(&cp) else {
            continue;
        };
        p.scanned += 1;
        if is_link(&cm) || ignored(&name) {
            continue;
        }
        let lm = fs::symlink_metadata(&lp).ok();
        if cm.is_dir() {
            match &lm {
                Some(m) if !m.is_dir() => p.skipped.push(Item {
                    path: lp,
                    kind: "folder".into(),
                    why: "a file is where this folder was".into(),
                    ..Default::default()
                }),
                Some(m) if is_link(m) => {}
                _ => walk(p, id, &lp, &cp, from, to),
            }
            continue;
        }
        let mut it = Item {
            path: lp.clone(),
            size: cm.len() as i64,
            was: mtime(&cm),
            copy: id.to_string(),
            ..Default::default()
        };
        let Some(lm) = lm else {
            // Gone: it counts if its folder changed while the program ran.
            let dir_changed = fs::metadata(live)
                .ok()
                .and_then(|m| mtime(&m))
                .is_some_and(|t| t >= from && t <= to);
            if dir_changed {
                it.kind = "missing".into();
                it.why = "deleted or renamed while it ran".into();
                p.restore.push(it);
            } else {
                it.kind = "gone".into();
                it.why =
                    "gone, but its folder didn't change while it ran (deleted before, or after)"
                        .into();
                p.kept.push(it);
            }
            continue;
        };
        if is_link(&lm) || lm.is_dir() {
            continue;
        }
        it.now = mtime(&lm);
        it.now_size = lm.len() as i64;
        if it.now == it.was && it.now_size == it.size {
            continue; // unchanged
        }
        let t = it.now.unwrap_or(to);
        if t < from {
            it.kind = "before".into();
            it.why = "changed before it started (your own change, kept)".into();
            p.kept.push(it);
        } else if p.stopped && t > to {
            it.kind = "after".into();
            it.why = "changed after it was stopped (your own work since, kept)".into();
            p.kept.push(it);
        } else if scrambled(&lp, &cp) {
            it.kind = "damaged".into();
            it.why = "changed while it ran, and scrambled".into();
            p.restore.push(it);
        } else {
            it.kind = "differs".into();
            it.why = "changed while it ran, but doesn't look encrypted".into();
            p.unsure.push(it);
        }
    }
    // Files only there now: what the program wrote.
    let Ok(rd) = fs::read_dir(live) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if seen.contains(&name.to_lowercase()) || ignored(&name) {
            continue;
        }
        let Ok(m) = e.metadata() else { continue };
        if m.is_dir() || is_link(&m) {
            continue;
        }
        let b = birth(&m).or(mtime(&m));
        if b.is_some_and(|b| b >= from && b <= to) {
            p.new.push(Item {
                path: paths::join(&[live, &name]),
                kind: "new".into(),
                now: mtime(&m),
                now_size: m.len() as i64,
                why: "appeared while it ran (an encrypted copy, or its note)".into(),
                ..Default::default()
            });
        }
    }
}

fn head(p: &str) -> Vec<u8> {
    let mut b = Vec::new();
    if let Ok(f) = fs::File::open(p) {
        let _ = f.take(64 << 10).read_to_end(&mut b);
    }
    b
}

/// scrambled: the file now looks random where its copy didn't.
// guess: thresholds (7.5 bits per byte, the first 64 KiB) weren't recovered.
fn scrambled(live: &str, copy: &str) -> bool {
    let now = head(live);
    now.len() >= 64 && entropy(&now) > 7.5 && entropy(&head(copy)) <= 7.5
}

fn count(p: &mut Plan) {
    p.counts = Counts {
        restore: p.restore.len() as i64,
        bytes: p.restore.iter().map(|i| i.size).sum(),
        unsure: p.unsure.len() as i64,
        kept: p.kept.len() as i64,
        new: p.new.len() as i64,
        skipped: p.skipped.len() as i64,
    };
}

/// digest is the plan's SHA-256 (with no digest), so a restore runs only the
/// plan that was shown.
pub fn digest(p: &Plan) -> Result<String> {
    let mut q = p.clone();
    q.digest.clear();
    let h = Sha256::digest(serde_json::to_vec(&q)?);
    Ok(h.iter().map(|b| format!("{b:02x}")).collect())
}

/// free_name: "name (label)ext", or "name (label 2)ext"… one not taken.
pub(super) fn free_name(p: &str, label: &str) -> String {
    let dir = crate::gofs::dir(p);
    let base = crate::gofs::base(p);
    let (stem, ext) = match base.rfind('.') {
        Some(i) if i > 0 => (&base[..i], &base[i..]),
        _ => (base.as_str(), ""),
    };
    for n in 1.. {
        let l = if n == 1 {
            label.to_string()
        } else {
            format!("{label} {n}")
        };
        let q = paths::join(&[&dir, &format!("{stem} ({l}){ext}")]);
        if fs::symlink_metadata(&q).is_err() {
            return q;
        }
    }
    unreachable!()
}

/// through_link: some folder between root and p is a junction or link.
fn through_link(root: &str, p: &str) -> bool {
    let mut d = crate::gofs::dir(p);
    while d.len() >= root.len() {
        if fs::symlink_metadata(&d).is_ok_and(|m| is_link(&m)) {
            return true;
        }
        let up = crate::gofs::dir(&d);
        if up == d {
            break;
        }
        d = up;
    }
    false
}

/// restore_one puts the copy's file `src` back at `dst`.
pub(super) fn restore_one(
    root: &str,
    src: &str,
    dst: &str,
    want: i64,
    label: &str,
) -> Result<Done> {
    let mut d = Done {
        path: dst.to_string(),
        ..Default::default()
    };
    if through_link(root, dst) {
        return Err(anyhow!(
            "{root} is a junction or link: ABA doesn't restore through it"
        ));
    }
    let dir = crate::gofs::dir(dst);
    fs::create_dir_all(&dir).context("making its folder again")?;
    let tmp = paths::join(&[
        &dir,
        &format!(
            ".{}.aba-restore-{}",
            crate::gofs::base(dst),
            std::process::id()
        ),
    ]);
    let n = fs::copy(src, &tmp).context("reading the copy")? as i64;
    if n != want {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow!("the copy gave {n} bytes, not {want}"));
    }
    if fs::symlink_metadata(dst).is_ok() {
        let aside = free_name(dst, label);
        if let Err(e) = fs::rename(dst, &aside) {
            let _ = fs::remove_file(&tmp);
            return Err(e).context("keeping the current file aside");
        }
        d.kept = aside;
    }
    // A hard link never replaces a file: if one appeared meanwhile, the copy
    // goes next to it.
    if let Err(e) = fs::hard_link(&tmp, dst) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        let other = free_name(dst, "restored");
        fs::hard_link(&tmp, &other)?;
        d.as_ = other;
    }
    let _ = fs::remove_file(&tmp);
    Ok(d)
}

/// Restore puts back the plan's `restore` files. Hold the lock meanwhile.
pub fn restore(u: &Undo, p: &Plan, now: DateTime<Local>) -> Result<Outcome> {
    if digest(p)? != p.digest {
        return Err(anyhow!("the plan changed since it was made: make it again"));
    }
    let mut out = Outcome {
        alert: p.alert.clone(),
        at: Some(now),
        ..Default::default()
    };
    // guess: Go picks "damaged copy" or "before undo" on a flag not
    // recovered; a catch's files are the damaged ones.
    let label = if p.alert.is_empty() {
        "before undo"
    } else {
        "damaged copy"
    };
    let mut readers = std::collections::HashMap::new();
    for it in &p.restore {
        let root = p
            .roots
            .iter()
            .filter(|r| super::state::within(&it.path, &r.path))
            .max_by_key(|r| r.path.len());
        let res = (|| -> Result<Done> {
            let root = root.ok_or_else(|| anyhow!("{} isn't in the plan's folders", it.path))?;
            let c =
                p.copies.iter().find(|c| c.id == it.copy).ok_or_else(|| {
                    anyhow!("there's no copy {:?} (see `aba undo list`)", it.copy)
                })?;
            if !readers.contains_key(&c.id) {
                readers.insert(c.id.clone(), u.sys.open(c).context("opening the copy")?);
            }
            let src = readers.get_mut(&c.id).unwrap().path(&it.path)?;
            restore_one(&root.path, &src, &it.path, it.size, label)
        })();
        match res {
            Ok(d) => {
                out.bytes += it.size;
                out.restored.push(d);
            }
            Err(e) => out.failed.push(Done {
                path: it.path.clone(),
                err: format!("{e:#}"),
                ..Default::default()
            }),
        }
    }
    super::logf(format!(
        "ransomware undo: restored {} files ({}), {} failed",
        out.restored.len(),
        size(out.bytes),
        out.failed.len()
    ));
    Ok(out)
}

/// Record keeps what a restore did: DataDir\undo\restore-[alert-]time.json.
pub fn record(data_dir: &str, o: &Outcome) -> Result<String> {
    let dir = paths::join(&[data_dir, "undo"]);
    fs::create_dir_all(&dir)?;
    let at = o.at.unwrap_or_else(Local::now).format("%Y%m%d-%H%M%S");
    let name = if o.alert.is_empty() {
        format!("restore-{at}.json")
    } else {
        format!("restore-{}-{at}.json", o.alert)
    };
    let p = paths::join(&[&dir, &name]);
    fs::write(&p, crate::gojson::marshal_indent(o)?)?;
    Ok(p)
}
