//! Ransomware undo (Go: internal/undo): ABA takes Volume Shadow Copies of the
//! disks holding the user's folders every few hours, keeps them a few days
//! within a share of the disk, holds the ones from before a catch, and puts
//! back what the caught program changed.
//!
//! The parts:
//! - policy.rs: schedule, retention and disk-space math (pure).
//! - state.rs: ABA's record of its copies (config::State.undo, a journal),
//!   taking, pruning, holding, turning off.
//! - plan.rs: what a restore would do (preview) and doing it.
//! - vss_windows.rs: the Volume Shadow Copy backend behind [`System`].

use std::sync::RwLock;

use anyhow::Result;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use crate::config::{Config, UndoCopy, UndoDisk, UndoState};
use crate::gojson::gotime;

mod plan;
pub mod policy;
mod state;
#[cfg(windows)]
mod vss_windows;

pub use plan::{Counts, Done, Item, Outcome, Plan, RootInfo, plan_for, record, restore};
pub use policy::{
    Policy, ago, choose, days, due, entropy, fit_limit, hold, policy_of, prune, room, size, window,
};
pub use state::{Undo, journal_file, lock_file};

/// A shadow copy as Windows lists it (Go: undo.Copy).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Copy {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "volume")]
    pub volume: String,
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device: String,
    #[serde(rename = "created", with = "gotime")]
    pub created: Option<DateTime<Local>>,
    /// one of ABA's (on its record)
    #[serde(rename = "ours")]
    pub ours: bool,
    #[serde(rename = "kind")]
    pub kind: String,
}

/// Kind of a copy ABA made.
pub const KIND_ABA: &str = "ABA";
/// Kind of every other copy.
pub const KIND_OTHER: &str = "Windows (System Restore or another program)";

/// A copy Prune would delete, and why (Go: undo.Drop).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Drop {
    pub copy: UndoCopy,
    pub why: String,
}

/// A disk's room, and what its shadow storage holds (Go: undo.Space).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Space {
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "free")]
    pub free: i64,
    /// Windows said how much its shadow storage holds (used, max)
    #[serde(rename = "known")]
    pub known: bool,
    #[serde(rename = "used")]
    pub used: i64,
    /// the shadow storage limit; -1 is none
    #[serde(rename = "max")]
    pub max: i64,
    /// what other programs' copies held when ABA started (its baseline)
    #[serde(rename = "others", skip_serializing_if = "is_zero")]
    pub others: i64,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// What the window offers in Settings > Undo (Go: undo.Choices).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choices {
    #[serde(rename = "everyHours")]
    pub every_hours: Vec<i64>,
    #[serde(rename = "keepDays")]
    pub keep_days: Vec<i64>,
    #[serde(rename = "capPercent")]
    pub cap_percent: Vec<i64>,
}

/// The choices, smallest first.
// guess: the binary's tables start with the default (4h, 3d, 3%); the window
// sorts nothing, and its own lists are [2,4,8,24], [1,3,7], [2,3,5].
pub fn choices() -> Choices {
    let sorted = |v: &[i64]| {
        let mut v = v.to_vec();
        v.sort_unstable();
        v
    };
    Choices {
        every_hours: sorted(&policy::EVERY_HOURS),
        keep_days: sorted(&policy::KEEP_DAYS),
        cap_percent: sorted(&policy::CAP_PERCENT),
    }
}

/// Status is what `aba undo` and the window show (Go: undo.Status).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    #[serde(rename = "supported")]
    pub supported: bool,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "everyHours")]
    pub every_hours: i64,
    #[serde(rename = "keepDays")]
    pub keep_days: i64,
    #[serde(rename = "capPercent")]
    pub cap_percent: i64,
    #[serde(rename = "copies")]
    pub copies: i64,
    #[serde(rename = "held")]
    pub held: i64,
    #[serde(
        rename = "newest",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub newest: Option<DateTime<Local>>,
    #[serde(
        rename = "oldest",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub oldest: Option<DateTime<Local>>,
    #[serde(rename = "disks")]
    pub disks: Vec<UndoDisk>,
    #[serde(
        rename = "lastTry",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_try: Option<DateTime<Local>>,
    #[serde(rename = "lastError", skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(rename = "lastSkip", skip_serializing_if = "String::is_empty")]
    pub last_skip: String,
    #[serde(rename = "vanished", skip_serializing_if = "Vec::is_empty")]
    pub vanished: Vec<UndoCopy>,
    #[serde(rename = "problem", skip_serializing_if = "String::is_empty")]
    pub problem: String,
    #[serde(rename = "warn", skip_serializing_if = "String::is_empty")]
    pub warn: String,
    #[serde(rename = "notes", skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(rename = "choices")]
    pub choices: Choices,
}

/// Reader finds a live path's file inside a copy (Go: undo.Reader).
pub trait Reader {
    /// The path, in the copy, of live path p.
    fn path(&mut self, p: &str) -> Result<String>;
}

/// System is Windows' side of ransomware undo (Go: the sysWindows methods).
/// Tests use a fake; nothing un-ignored builds the real one.
pub trait System: Send + Sync {
    /// Whether this Windows has Volume Shadow Copy at all.
    fn supported(&self) -> bool;
    /// The volume (`\\?\Volume{…}\`) of a path.
    fn volume_of(&self, path: &str) -> Result<String>;
    /// The disk's name for people ("C:"), or the volume.
    fn disk_name(&self, vol: &str) -> String;
    fn create(&self, vol: &str) -> Result<Copy>;
    /// Every copy of every disk.
    fn list_all(&self) -> Result<Vec<Copy>>;
    fn delete(&self, id: &str) -> Result<()>;
    /// Whether a copy's device no longer exists.
    fn gone(&self, device: &str) -> bool;
    fn open(&self, c: &Copy) -> Result<Box<dyn Reader>>;
    fn space(&self, vol: &str) -> Result<Space>;
    /// Sets Windows' shadow storage limit of vol (on vol itself).
    fn resize(&self, vol: &str, size: i64) -> Result<()>;
    /// Whether Windows itself removed copies since then (room, feature update).
    fn evicted(&self, since: DateTime<Local>) -> bool;
    /// What's wrong with the Volume Shadow Copy service ("" if nothing).
    fn service_problem(&self) -> String;

    /// The copies of vol.
    fn list(&self, vol: &str) -> Result<Vec<Copy>> {
        Ok(self
            .list_all()?
            .into_iter()
            .filter(|c| c.volume.eq_ignore_ascii_case(vol))
            .collect())
    }
}

/// The real backend (Windows' Volume Shadow Copy service).
#[cfg(windows)]
pub fn system() -> &'static dyn System {
    static SYS: vss_windows::Vss = vss_windows::Vss;
    &SYS
}

/// LOG, if set, gets ABA's log lines from this package (Go: undo.Logf).
#[allow(clippy::type_complexity)]
pub static LOG: RwLock<Option<Box<dyn Fn(&str) + Send + Sync>>> = RwLock::new(None);

pub(crate) fn logf(s: String) {
    if let Some(f) = LOG.read().ok().as_deref().and_then(Option::as_ref) {
        f(&s);
    }
}

/// Unavailable is why ransomware undo can't work here.
pub const UNAVAILABLE: &str = "ransomware undo isn't available on this system";
/// Busy is the error while another copy or restore runs.
pub const BUSY: &str = "ABA is busy with its copies (a copy is being taken, or a restore is running): try again in a minute";

/// StatusFrom builds the status from the config and state, without asking
/// Windows anything but whether VSS is there (Go: undo.StatusFrom).
pub fn status_from(sys: &dyn System, cfg: &Config, st: &UndoState, now: DateTime<Local>) -> Status {
    let u = &cfg.undo;
    let p = policy_of(u);
    let mut s = Status {
        supported: sys.supported(),
        on: u.on,
        every_hours: policy::every_hours(u),
        keep_days: policy::keep_days(u),
        cap_percent: policy::cap_percent(u),
        copies: st.copies.len() as i64,
        held: st
            .copies
            .iter()
            .filter(|c| c.held.is_some_and(|h| h > now))
            .count() as i64,
        newest: st.copies.iter().filter_map(|c| c.created).max(),
        oldest: st.copies.iter().filter_map(|c| c.created).min(),
        disks: st.disks.clone(),
        last_try: st.last_try,
        last_error: st.last_error.clone(),
        last_skip: st.last_skip.clone(),
        vanished: st.vanished.clone(),
        choices: choices(),
        ..Default::default()
    };
    if !s.supported {
        s.why = UNAVAILABLE.into();
        return s;
    }
    if u.on {
        // guess: the service problem is only worth saying while it's on.
        s.problem = sys.service_problem();
        if s.copies == 0 {
            s.warn = if !s.last_error.is_empty() {
                format!("no copy yet: {}", s.last_error)
            } else if !s.last_skip.is_empty() {
                format!("no copy yet: {}", s.last_skip)
            } else {
                "it's on, but there's no copy yet".into()
            };
        } else if let Some(n) = s.newest
            && now - n > p.every * 2
        {
            // guess: "old" is twice the interval.
            let mut w = format!("the newest copy is {} old", ago(now - n));
            if !s.last_error.is_empty() {
                w = format!("{w}; the last copy failed: {}", s.last_error);
            } else if !s.last_skip.is_empty() {
                w = format!("{w}; the last copy was skipped: {}", s.last_skip);
            }
            s.warn = w;
        }
    }
    if !s.vanished.is_empty() {
        s.notes
            .push("some of ABA's copies were deleted by something else".into());
    }
    for r in &st.storage {
        if r.theirs {
            s.notes.push(format!(
                "Windows' shadow storage limit on {} was changed (to {}) after ABA set it: ABA leaves it as it is",
                sys.disk_name(&r.volume),
                limit_text(r.set)
            ));
        }
    }
    for d in &st.disks {
        let others = st.baselines.get(&d.volume).copied().unwrap_or(0);
        if d.total > 0 && others * 100 > p.cap * d.total {
            s.notes.push(format!(
                "System Restore and other programs' copies take {} on {}, more than ABA's limit: that limit counts only ABA's own copies",
                size(others),
                sys.disk_name(&d.volume)
            ));
        }
    }
    s
}

fn limit_text(n: i64) -> String {
    if n < 0 { "no limit".into() } else { size(n) }
}

#[cfg(test)]
mod tests;
