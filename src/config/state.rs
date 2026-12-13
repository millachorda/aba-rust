use std::collections::BTreeMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use super::{
    BaitOwners, ClientDir, UndoState, WaitingBait, WeeklyState, no_time, protect, write_json_atomic,
};
use crate::gojson::{gotime, null_default};
use crate::paths;

/// State is runtime state owned by the service, also updated by the elevated
/// CLI (release/kill/resume). Always modify it through `update_state`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(rename = "baits", deserialize_with = "null_default")]
    pub baits: BTreeMap<String, BaitState>,
    /// File System audit flags before install.
    #[serde(rename = "auditOriginal", skip_serializing_if = "Option::is_none")]
    pub audit_original: Option<u32>,
    /// Event log position.
    #[serde(rename = "bookmark", skip_serializing_if = "String::is_empty")]
    pub bookmark: String,
    #[serde(rename = "isolation", skip_serializing_if = "Option::is_none")]
    pub isolation: Option<Isolation>,
    #[serde(
        rename = "blocked",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub blocked: Vec<BlockedProgram>,
    #[serde(
        rename = "frozen",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub frozen: Vec<FrozenProcess>,
    #[serde(
        rename = "disabledAdapters",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub disabled_adapters: Vec<String>,
    /// Host -> IPs, for alerts while isolated.
    #[serde(
        rename = "dialCache",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub dial_cache: BTreeMap<String, Vec<String>>,
    #[serde(rename = "heartbeat", with = "gotime")]
    pub heartbeat: Option<DateTime<Local>>,
    #[serde(rename = "serviceVersion", skip_serializing_if = "String::is_empty")]
    pub service_version: String,
    #[serde(
        rename = "health",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub health: Vec<HealthItem>,
    /// Fake identity shared by all baits.
    #[serde(
        rename = "persona",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub persona: BTreeMap<String, String>,
    #[serde(rename = "update", skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateStatus>,
    /// LearningUntil we already announced the end of.
    #[serde(rename = "learningNotice", with = "gotime")]
    pub learning_notice: Option<DateTime<Local>>,
    /// RecorderDirs are the folders ABA put a flight recorder audit rule on
    /// (Windows only), so that it can take them off again whatever happens to
    /// the list of stores.
    #[serde(
        rename = "recorderDirs",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub recorder_dirs: Vec<String>,

    // ABA 0.12.3 fields its public source doesn't have (more.rs).
    #[serde(
        rename = "registryAuditOriginal",
        skip_serializing_if = "Option::is_none"
    )]
    pub registry_audit_original: Option<u32>,
    /// Frozen by instant freeze, waiting for the service to decide.
    #[serde(
        rename = "pending",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub pending: Vec<FrozenProcess>,
    #[serde(
        rename = "clientRules",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub client_dirs: Vec<ClientDir>,
    #[serde(
        rename = "baitOwners",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub bait_owners: BaitOwners,
    #[serde(
        rename = "formerFileIds",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub former_file_ids: BTreeMap<String, String>,
    #[serde(rename = "protected", skip_serializing_if = "String::is_empty")]
    pub protected: String,
    #[serde(rename = "appNews", skip_serializing_if = "String::is_empty")]
    pub app_news: String,
    #[serde(
        rename = "appNewsSince",
        with = "gotime",
        skip_serializing_if = "no_time"
    )]
    pub app_news_since: Option<DateTime<Local>>,
    #[serde(rename = "appRefreshed", skip_serializing_if = "String::is_empty")]
    pub app_refreshed: String,
    #[serde(rename = "whatsNewBase", skip_serializing_if = "String::is_empty")]
    pub whats_new_base: String,
    #[serde(rename = "weekly", skip_serializing_if = "WeeklyState::is_zero")]
    pub weekly: WeeklyState,
    #[serde(rename = "undo", skip_serializing_if = "Option::is_none")]
    pub undo: Option<UndoState>,
    #[serde(
        rename = "waiting",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub waiting: BTreeMap<String, WaitingBait>,
}

/// UpdateStatus records what the auto-updater last did.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateStatus {
    #[serde(rename = "lastCheck", with = "gotime")]
    pub last_check: Option<DateTime<Local>>,
    /// Newest release seen.
    #[serde(rename = "latest", skip_serializing_if = "String::is_empty")]
    pub latest: String,
    /// Human-readable outcome of the last check/apply.
    #[serde(rename = "lastResult", skip_serializing_if = "String::is_empty")]
    pub last_result: String,
    #[serde(rename = "updatedAt", with = "gotime")]
    pub updated_at: Option<DateTime<Local>>,
    #[serde(rename = "updatedTo", skip_serializing_if = "String::is_empty")]
    pub updated_to: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitState {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "name")]
    pub name: String,
    /// "file" | "decoy" | "canary"
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "files", deserialize_with = "null_default")]
    pub files: Vec<BaitFile>,
    /// Dirs ABA created (removed on uninstall/retire).
    #[serde(
        rename = "createdDirs",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub created_dirs: Vec<String>,
    /// ok | missing | retired | error
    #[serde(rename = "status")]
    pub status: String,
    #[serde(rename = "statusNote", skip_serializing_if = "String::is_empty")]
    pub status_note: String,
    #[serde(rename = "retiredAt", with = "gotime")]
    pub retired_at: Option<DateTime<Local>>,
    #[serde(rename = "createdAt", with = "gotime")]
    pub created_at: Option<DateTime<Local>>,
    #[serde(rename = "lastCheck", with = "gotime")]
    pub last_check: Option<DateTime<Local>>,
    /// The user (SID) it was planted for, on a PC with several.
    #[serde(rename = "owner", skip_serializing_if = "String::is_empty")]
    pub owner: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitFile {
    #[serde(rename = "path")]
    pub path: String,
    /// Has the read/delete audit rule.
    #[serde(rename = "audit")]
    pub audit: bool,
    /// Content for `bait show` (text baits only), so viewing never reads the file.
    #[serde(rename = "text", skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "modTime", with = "gotime")]
    pub mod_time: Option<DateTime<Local>>,
    /// ABA created it (vs adopted an existing file).
    #[serde(rename = "created")]
    pub created: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Isolation {
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
    #[serde(rename = "alertId")]
    pub alert_id: String,
    /// "wfp" | "adapters"
    #[serde(rename = "method")]
    pub method: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockedProgram {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "alertId")]
    pub alert_id: String,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrozenProcess {
    #[serde(rename = "pid")]
    pub pid: u32,
    /// FILETIME as int64; guards against PID reuse.
    #[serde(rename = "createTime")]
    pub create_time: i64,
    #[serde(rename = "image")]
    pub image: String,
    #[serde(rename = "alertId")]
    pub alert_id: String,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthItem {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "detail", skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Go's `NewState()`. (Go needed it for non-nil maps; here it equals `State::default()`.)
pub fn new_state() -> State {
    State::default()
}

/// LoadState reads state without locking (safe: writes are atomic renames).
pub fn load_state() -> anyhow::Result<State> {
    load_state_from(&paths::state_file())
}

fn load_state_from(path: &str) -> anyhow::Result<State> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).context("parse state"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(new_state()),
        Err(e) => Err(e.into()),
    }
}

/// SlowLock, if set, is told whenever the state lock is held for more than 2 s
/// (the service logs it), with the `file:line` that called `update_state`.
/// Long holds block `aba release` and friends.
#[allow(clippy::type_complexity)]
pub static SLOW_LOCK: RwLock<Option<Box<dyn Fn(Duration, &str) + Send + Sync>>> = RwLock::new(None);

/// UpdateState runs fn on the current state under a machine-wide lock (shared
/// by the service and the CLI: lock_state, in protect.rs) and saves the
/// result. Requires admin (the data dir is admin-write-only).
#[track_caller]
pub fn update_state(f: impl FnOnce(&mut State) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let caller = std::panic::Location::caller();
    let lock = protect::lock_state()?;
    let start = Instant::now();
    let res = (|| {
        let mut s = load_state()?;
        f(&mut s)?;
        write_json_atomic(&paths::state_file(), &s)
    })();
    drop(lock);
    let d = start.elapsed();
    if d > Duration::from_secs(2)
        && let Some(cb) = SLOW_LOCK.read().ok().as_deref().and_then(Option::as_ref)
    {
        let file = std::path::Path::new(caller.file())
            .file_name()
            .map_or_else(|| caller.file().into(), |f| f.to_string_lossy());
        cb(d, &format!("{file}:{}", caller.line()));
    }
    res
}

impl State {
    pub fn is_frozen(&self, alert_id: &str) -> bool {
        self.frozen.iter().any(|f| f.alert_id == alert_id)
    }

    pub fn is_blocked(&self, path: &str) -> bool {
        self.blocked.iter().any(|b| paths::same(&b.path, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_null_state_loads_empty() {
        let d = super::super::test_dir("state");
        let p = d.join("state.json");
        let ps = p.to_str().unwrap();
        assert_eq!(load_state_from(ps).unwrap(), new_state());
        std::fs::write(&p, r#"{"baits":null,"dialCache":null,"bookmark":"<B/>"}"#).unwrap();
        let s = load_state_from(ps).unwrap();
        assert!(s.baits.is_empty() && s.dial_cache.is_empty() && s.bookmark == "<B/>");
        let _ = std::fs::remove_dir_all(&d);
    }
}
