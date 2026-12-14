//! The schedule, retention and disk-space math of ransomware undo (Go:
//! undo.PolicyOf, Due, Room, Prune, Hold, FitLimit, Window, Choose, days, ago,
//! Size). Pure functions: no Windows, no state file.

use chrono::{DateTime, Duration, Local};

use super::{Copy, Drop, Space};
use crate::alerts::Alert;
use crate::config::{Undo, UndoCopy, UndoStorage};

/// How often a copy may be taken, in hours (Go: a package table). The first is
/// the default.
pub const EVERY_HOURS: [i64; 4] = [4, 2, 8, 24];
/// How long copies are kept, in days. The first is the default.
pub const KEEP_DAYS: [i64; 3] = [3, 1, 7];
/// The most of the disk ABA's copies may take, in percent. The first is the
/// default.
pub const CAP_PERCENT: [i64; 3] = [3, 2, 5];
/// Caps offered before 2026-12-01: kept when chosen then, no longer offered.
pub const CAP_EARLIER: [i64; 3] = [10, 15, 20];

/// Policy is config.Undo with every value made valid (Go: undo.Policy, 7 words).
#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub every: Duration,
    pub keep: Duration,
    pub cap: i64,
    /// No copy while less than this percent of the disk is free.
    pub min_free: i64,
    /// At most this many of ABA's copies per disk.
    pub max_copies: i64,
    /// How long a catch holds the copies from before it.
    pub hold: Duration,
    // guess: the 7th word (1 hour) is read by nothing seen in the binary;
    // kept as the clock slack Due uses.
    pub slack: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        policy_of(&Undo::default())
    }
}

/// config.Undo.Every: the hours if offered, else the default.
pub fn every_hours(u: &Undo) -> i64 {
    if EVERY_HOURS.contains(&u.every_hours) {
        u.every_hours
    } else {
        EVERY_HOURS[0]
    }
}

/// config.Undo.Keep: the days if offered, else the default.
pub fn keep_days(u: &Undo) -> i64 {
    if KEEP_DAYS.contains(&u.keep_days) {
        u.keep_days
    } else {
        KEEP_DAYS[0]
    }
}

/// config.Undo.Cap: an offered cap, or one offered earlier, else the default.
pub fn cap_percent(u: &Undo) -> i64 {
    if CAP_EARLIER.contains(&u.cap_percent) || CAP_PERCENT.contains(&u.cap_percent) {
        u.cap_percent
    } else {
        CAP_PERCENT[0]
    }
}

pub fn policy_of(u: &Undo) -> Policy {
    Policy {
        every: Duration::hours(every_hours(u)),
        keep: Duration::days(keep_days(u)),
        cap: cap_percent(u),
        min_free: 10,
        max_copies: 32,
        hold: Duration::days(14),
        slack: Duration::hours(1),
    }
}

/// Due reports whether vol needs a new copy: none of ABA's yet, the newest is
/// `every` old, or the newest is from the future (the clock went back).
pub fn due(p: &Policy, copies: &[UndoCopy], vol: &str, now: DateTime<Local>) -> bool {
    let newest = copies
        .iter()
        .filter(|c| c.volume == vol)
        .filter_map(|c| c.created)
        .max();
    let Some(newest) = newest else {
        return true;
    };
    if now - newest >= p.every {
        return true;
    }
    newest > now + Duration::hours(1)
}

/// Room says why no copy fits on the disk now ("" if one does).
pub fn room(p: &Policy, sp: &Space) -> String {
    if sp.total <= 0 {
        return String::new();
    }
    if sp.free * 100 < p.min_free * sp.total {
        return format!("less than {}% of the disk is free", p.min_free);
    }
    if sp.known && (sp.used - sp.others).max(0) * 100 >= p.cap * sp.total {
        return format!(
            "ABA's copies already take {}% of the disk, its limit",
            p.cap
        );
    }
    String::new()
}

/// days writes d the way the log and status do ("a day", "3 days", "an hour").
pub fn days(d: Duration) -> String {
    let h = round_hours(d);
    if h % 24 == 0 {
        if h == 24 {
            return "a day".into();
        }
        return format!("{} days", h / 24);
    }
    if h == 1 {
        return "an hour".into();
    }
    format!("{h} hours")
}

/// Go's `int(d.Round(time.Hour).Hours())`.
fn round_hours(d: Duration) -> i64 {
    let ns = d.num_nanoseconds().unwrap_or(i64::MAX);
    let h = 3_600_000_000_000i64;
    let r = ns.rem_euclid(h);
    let mut q = ns.div_euclid(h);
    if r + r >= h {
        q += 1;
    }
    q
}

/// ago writes an age: whole days from two days on, else whole hours.
pub fn ago(d: Duration) -> String {
    let hours = d.num_nanoseconds().unwrap_or(i64::MAX) as f64 / 3.6e12;
    if d >= Duration::hours(48) {
        return format!("{} days", (hours / 24.0) as i64);
    }
    format!("{} hours", hours as i64)
}

/// Size writes a byte count (one decimal for MB and GB).
pub fn size(n: i64) -> String {
    if n >= 1 << 30 {
        return format!("{:.1} GB", n as f64 / (1u64 << 30) as f64);
    }
    if n >= 1 << 20 {
        return format!("{:.1} MB", n as f64 / (1u64 << 20) as f64);
    }
    if n >= 1024 {
        return format!("{} KB", n >> 10);
    }
    format!("{n} bytes")
}

/// Prune picks which of ABA's copies of vol to delete, and why: too old (unless
/// held by a catch), made while the clock was wrong, more than max_copies, then
/// the oldest unheld one (never the newest) if the disk is short of room.
pub fn prune(
    p: &Policy,
    copies: &[UndoCopy],
    vol: &str,
    sp: &Space,
    now: DateTime<Local>,
) -> Vec<Drop> {
    let mut mine: Vec<&UndoCopy> = copies.iter().filter(|c| c.volume == vol).collect();
    mine.sort_by_key(|c| c.created);
    let mut drops: Vec<Drop> = Vec::new();
    let held = |c: &UndoCopy| c.held.is_some_and(|h| h > now);
    let mut gone = std::collections::HashSet::new();
    let mut drop = |c: &UndoCopy, why: String, drops: &mut Vec<Drop>| {
        if gone.insert(c.id.clone()) {
            drops.push(Drop {
                copy: c.clone(),
                why,
            });
        }
    };
    for c in &mine {
        let created = c.created.unwrap_or(now);
        if !held(c) && now - created > p.keep {
            drop(c, format!("older than {}", days(p.keep)), &mut drops);
        } else if created - now > Duration::hours(24) {
            drop(c, "made while the clock was wrong".into(), &mut drops);
        }
    }
    let rest = |drops: &Vec<Drop>| -> Vec<&UndoCopy> {
        mine.iter()
            .copied()
            .filter(|c| !drops.iter().any(|d| d.copy.id == c.id))
            .collect()
    };
    loop {
        let r = rest(&drops);
        if r.len() as i64 <= p.max_copies {
            break;
        }
        let Some(c) = r.iter().find(|c| !held(c)) else {
            break;
        };
        drop(c, format!("more than {} copies", p.max_copies), &mut drops);
    }
    if sp.total > 0 {
        let short = sp.free * 100 < p.min_free * sp.total;
        let over = sp.known && (sp.used - sp.others).max(0) * 100 > p.cap * sp.total;
        if short || over {
            let r = rest(&drops);
            // the newest is never dropped for room
            if let Some(c) = r.iter().take(r.len().saturating_sub(1)).find(|c| !held(c)) {
                let why = if short {
                    format!("less than {}% of the disk was free", p.min_free)
                } else {
                    format!("ABA's copies took more than {}% of the disk", p.cap)
                };
                drop(c, why, &mut drops);
            }
        }
    }
    drops
}

/// Hold keeps, for each disk, ABA's newest copy from before `before` until
/// `until`, for alert `alert_id`.
pub fn hold(
    copies: &[UndoCopy],
    before: DateTime<Local>,
    until: DateTime<Local>,
    alert_id: &str,
) -> Vec<UndoCopy> {
    let mut out = copies.to_vec();
    let mut pick: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, c) in out.iter().enumerate() {
        let Some(t) = c.created else { continue };
        if t >= before {
            continue;
        }
        match pick.get(&c.volume) {
            Some(&j) if out[j].created >= Some(t) => {}
            _ => {
                pick.insert(c.volume.clone(), i);
            }
        }
    }
    for &i in pick.values() {
        let c = &mut out[i];
        if c.held.is_none_or(|h| until > h) {
            c.held = Some(until);
        }
        if !c.held_for.iter().any(|x| x == alert_id) {
            c.held_for.push(alert_id.to_string());
        }
    }
    out
}

/// FitLimit works out Windows' shadow storage limit for a disk so ABA's copies
/// get `want` bytes on top of what was allowed before ABA (its record `rec`).
/// It returns the new limit and whether to set it, and the record to keep.
/// A limit someone else changed since is left alone (Theirs).
pub fn fit_limit(
    rec: Option<&UndoStorage>,
    sp: &Space,
    want: i64,
) -> (i64, bool, Option<UndoStorage>) {
    if !sp.known || sp.max == 0 || want <= 0 {
        return (0, false, rec.cloned());
    }
    let Some(rec) = rec else {
        // First time: no limit, or one of half the disk or more, is enough.
        if sp.max == -1 || (sp.total > 0 && sp.max >= sp.total / 2) {
            let r = UndoStorage {
                before: sp.max,
                set: sp.max,
                ..Default::default()
            };
            return (0, false, Some(r));
        }
        let set = sp.max + want;
        let r = UndoStorage {
            before: sp.max,
            set,
            ..Default::default()
        };
        return (set, true, Some(r));
    };
    if rec.theirs {
        return (0, false, Some(rec.clone()));
    }
    if rec.set != sp.max {
        let mut r = rec.clone();
        r.theirs = true;
        r.set = sp.max;
        return (0, false, Some(r));
    }
    let mut target = want;
    // Go adds Before even when it is -1 (no limit): kept as is.
    if !rec.created {
        if rec.before != -1 && sp.total > 0 && rec.before >= sp.total / 2 {
            return (0, false, Some(rec.clone()));
        }
        target += rec.before;
    }
    // Shrink only down to what's used plus half a percent of the disk.
    if (sp.max == -1 || sp.max > target) && target < sp.used + sp.total / 200 {
        return (0, false, Some(rec.clone()));
    }
    if sp.max == target {
        return (0, false, Some(rec.clone()));
    }
    let mut r = rec.clone();
    r.set = target;
    (target, true, Some(r))
}

/// Window is when the program of alert a was at the files: from when it started
/// (or its first bait touch) to when ABA stopped it (or its last touch), and
/// whether it was stopped.
pub fn window(a: &Alert) -> (Option<DateTime<Local>>, Option<DateTime<Local>>, bool) {
    let start = a.autopsy.as_ref().and_then(|x| x.process_start);
    let mut stop: Option<DateTime<Local>> = None;
    let mut stopped = false;
    for r in &a.actions {
        if !r.ok || !(r.action.0 == "freeze" || r.action.0 == "kill") {
            continue;
        }
        stopped = true;
        if stop.is_none() || r.time < stop {
            stop = r.time;
        }
    }
    let first = a.baits.iter().filter_map(|b| b.time).min();
    let last = a.baits.iter().filter_map(|b| b.time).max();
    // guess: an instant catch (frozen as it touched) ends at the alert; a
    // program that has exited is as good as stopped, at its last touch.
    if !stopped && a.instant {
        stop = a.time;
        stopped = a.time.is_some();
    }
    if !stopped && a.process.as_ref().is_some_and(|p| p.exited) {
        stop = last.or(a.time);
        stopped = true;
    }
    let from = start.or(first).or(a.time);
    let to = if stopped { stop } else { last.or(a.time) };
    (from, to, stopped)
}

/// Choose picks the newest copy of vol from before t.
pub fn choose(copies: &[Copy], vol: &str, t: DateTime<Local>) -> Option<Copy> {
    let mut best: Option<&Copy> = None;
    for c in copies {
        if !c.volume.eq_ignore_ascii_case(vol) {
            continue;
        }
        let Some(ct) = c.created else { continue };
        if ct >= t {
            continue;
        }
        if best.is_none_or(|b| Some(ct) > b.created) {
            best = Some(c);
        }
    }
    best.cloned()
}

/// entropy is the Shannon entropy of b in bits per byte (8 = random).
pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = [0i64; 256];
    for &x in b {
        n[x as usize] += 1;
    }
    let total = b.len() as f64;
    let mut e = 0.0;
    for &c in &n {
        if c > 0 {
            let p = c as f64 / total;
            e -= p * p.log2();
        }
    }
    e
}
