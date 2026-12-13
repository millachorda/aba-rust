//! Config and state fields that ABA 0.12.3 has and its public source doesn't
//! (DNS filter, ransomware undo, weekly summary, tray, waiting baits...). The
//! layout is read from the released binaries; see PORT-STATUS.md.

use std::collections::BTreeMap;

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use super::UserInfo;
use crate::gojson::{gotime, null_default};

/// `skip_serializing_if` for Go's `omitzero` on a `time.Time`.
pub fn no_time(t: &Option<DateTime<Local>>) -> bool {
    t.is_none()
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// NetShield: the DNS filter (package netshield).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShield {
    #[serde(rename = "on", skip_serializing_if = "is_false")]
    pub on: bool,
    /// List IDs switched on; empty is the recommended ones.
    #[serde(
        rename = "categories",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub categories: Vec<String>,
    /// Names let through even when a list has them.
    #[serde(
        rename = "allow",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub allow: Vec<String>,
    #[serde(
        rename = "pausedUntil",
        with = "gotime",
        skip_serializing_if = "no_time"
    )]
    pub paused_until: Option<DateTime<Local>>,
}

impl NetShield {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

/// Undo: copies of the files (shadow copies) to restore after ransomware.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Undo {
    #[serde(rename = "on", skip_serializing_if = "is_false")]
    pub on: bool,
    #[serde(rename = "everyHours", skip_serializing_if = "is_zero")]
    pub every_hours: i64,
    #[serde(rename = "keepDays", skip_serializing_if = "is_zero")]
    pub keep_days: i64,
    #[serde(rename = "capPercent", skip_serializing_if = "is_zero")]
    pub cap_percent: i64,
    #[serde(rename = "onSince", with = "gotime", skip_serializing_if = "no_time")]
    pub on_since: Option<DateTime<Local>>,
}

impl Undo {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientDir {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "sid", skip_serializing_if = "String::is_empty")]
    pub sid: String,
}

/// A bait that couldn't be planted yet (its user's profile wasn't there).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WaitingBait {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "owner", skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
    #[serde(rename = "tried", with = "gotime")]
    pub tried: Option<DateTime<Local>>,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WeeklyState {
    #[serde(rename = "sent", with = "gotime", skip_serializing_if = "no_time")]
    pub sent: Option<DateTime<Local>>,
    #[serde(rename = "tried", with = "gotime", skip_serializing_if = "no_time")]
    pub tried: Option<DateTime<Local>>,
    #[serde(rename = "tries", skip_serializing_if = "is_zero")]
    pub tries: i64,
}

impl WeeklyState {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoCopy {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "volume")]
    pub volume: String,
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device: String,
    #[serde(rename = "created", with = "gotime")]
    pub created: Option<DateTime<Local>>,
    /// Kept past its time because of a catch.
    #[serde(rename = "held", with = "gotime", skip_serializing_if = "no_time")]
    pub held: Option<DateTime<Local>>,
    /// The alert IDs holding it.
    #[serde(
        rename = "heldFor",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub held_for: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoStorage {
    #[serde(rename = "volume")]
    pub volume: String,
    /// Shadow storage limit before ABA changed it.
    #[serde(rename = "before")]
    pub before: i64,
    /// ABA created the storage association.
    #[serde(rename = "created", skip_serializing_if = "is_false")]
    pub created: bool,
    #[serde(rename = "set")]
    pub set: i64,
    /// Someone else changed it since: leave it alone.
    #[serde(rename = "theirs", skip_serializing_if = "is_false")]
    pub theirs: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoDisk {
    #[serde(rename = "volume")]
    pub volume: String,
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "free")]
    pub free: i64,
    #[serde(rename = "known", skip_serializing_if = "is_false")]
    pub known: bool,
    #[serde(rename = "used", skip_serializing_if = "is_zero")]
    pub used: i64,
    #[serde(rename = "max", skip_serializing_if = "is_zero")]
    pub max: i64,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoState {
    #[serde(
        rename = "copies",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub copies: Vec<UndoCopy>,
    #[serde(
        rename = "storage",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub storage: Vec<UndoStorage>,
    #[serde(rename = "lastTry", with = "gotime", skip_serializing_if = "no_time")]
    pub last_try: Option<DateTime<Local>>,
    #[serde(rename = "lastError", skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(rename = "lastSkip", skip_serializing_if = "String::is_empty")]
    pub last_skip: String,
    #[serde(
        rename = "lastCatchCopy",
        with = "gotime",
        skip_serializing_if = "no_time"
    )]
    pub last_catch_copy: Option<DateTime<Local>>,
    #[serde(
        rename = "vanished",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub vanished: Vec<UndoCopy>,
    #[serde(
        rename = "disks",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub disks: Vec<UndoDisk>,
    #[serde(rename = "wasOn", skip_serializing_if = "is_false")]
    pub was_on: bool,
    #[serde(
        rename = "baselines",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub baselines: BTreeMap<String, i64>,
}

/// The newest alert, as much of it as anyone may see.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublicAlert {
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "test", skip_serializing_if = "is_false")]
    pub test: bool,
    #[serde(rename = "open", skip_serializing_if = "is_false")]
    pub open: bool,
}

/// Who a bait was planted for, by bait ID (several users on one PC).
pub type BaitOwners = BTreeMap<String, UserInfo>;
