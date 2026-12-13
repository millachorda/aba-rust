// Generated from the field layout of upstream's aba-app.exe (tools/gentypes.py).
// The window's JSON contract: names and omitempty rules as Go writes them.

#![allow(clippy::struct_excessive_bools, clippy::doc_markdown)]

use std::collections::BTreeMap;

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use super::ser::*;

/// Go: `appapi.ActionOption`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionOption {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "says")]
    pub says: String,
}

/// Go: `activity.Day`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityDay {
    #[serde(rename = "date")]
    pub date: String,
    #[serde(rename = "quiet", skip_serializing_if = "is_zero_i64")]
    pub quiet: i64,
    #[serde(rename = "alerts", skip_serializing_if = "is_zero_i64")]
    pub alerts: i64,
    #[serde(rename = "blocked", skip_serializing_if = "is_zero_i64")]
    pub blocked: i64,
}

/// Go: `activity.Log`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityLog {
    #[serde(rename = "version")]
    pub version: i64,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
    #[serde(rename = "seeded", skip_serializing_if = "is_false")]
    pub seeded: bool,
    #[serde(rename = "days")]
    pub days: Vec<ActivityDay>,
}

/// Go: `appapi.Address`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Address {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "where")]
    pub r#where: String,
    #[serde(rename = "shareable")]
    pub shareable: bool,
    #[serde(rename = "n")]
    pub n: i64,
    #[serde(rename = "action", skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(rename = "takedown", skip_serializing_if = "Option::is_none")]
    pub takedown: Option<Takedown>,
}

/// Go: `appapi.Alert`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "shortId")]
    pub short_id: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "tier")]
    pub tier: String,
    #[serde(rename = "outcome")]
    pub outcome: String,
    #[serde(rename = "status")]
    pub status: String,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "summary", skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(rename = "test")]
    pub test: bool,
    #[serde(rename = "learning")]
    pub learning: bool,
    #[serde(rename = "notice", skip_serializing_if = "is_false")]
    pub notice: bool,
    #[serde(rename = "keptRunning", skip_serializing_if = "is_false")]
    pub kept_running: bool,
    #[serde(rename = "injectors", skip_serializing_if = "Vec::is_empty")]
    pub injectors: Vec<String>,
    #[serde(rename = "injectorStarters", skip_serializing_if = "Vec::is_empty")]
    pub injector_starters: Vec<String>,
    #[serde(rename = "otherAccess", skip_serializing_if = "Vec::is_empty")]
    pub other_access: Vec<String>,
    #[serde(rename = "browser", skip_serializing_if = "String::is_empty")]
    pub browser: String,
    #[serde(rename = "onScreen", skip_serializing_if = "is_false")]
    pub on_screen: bool,
    #[serde(rename = "startedBy", skip_serializing_if = "String::is_empty")]
    pub started_by: String,
    #[serde(rename = "startedWhere", skip_serializing_if = "String::is_empty")]
    pub started_where: String,
    #[serde(rename = "frozenNow")]
    pub frozen_now: bool,
    #[serde(
        rename = "frozenSince",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub frozen_since: Option<DateTime<Local>>,
    #[serde(rename = "cutOff")]
    pub cut_off: bool,
    #[serde(rename = "isolated")]
    pub isolated: bool,
    #[serde(rename = "instant")]
    pub instant: bool,
    #[serde(rename = "latencyMs")]
    pub latency_ms: i64,
    #[serde(rename = "program", skip_serializing_if = "Option::is_none")]
    pub program: Option<Program>,
    #[serde(rename = "baits")]
    pub baits: Vec<BaitHit>,
    #[serde(rename = "reasons")]
    pub reasons: Vec<String>,
    #[serde(rename = "did")]
    pub did: Vec<Done>,
    #[serde(rename = "buttons")]
    pub buttons: Vec<String>,
    #[serde(rename = "trustForGood")]
    pub trust_for_good: bool,
    #[serde(rename = "checklist")]
    pub checklist: Vec<String>,
    #[serde(rename = "todo", skip_serializing_if = "Option::is_none")]
    pub todo: Option<Todo>,
    #[serde(rename = "mine", skip_serializing_if = "Option::is_none")]
    pub mine: Option<Mine>,
    #[serde(rename = "clipper", skip_serializing_if = "Option::is_none")]
    pub clipper: Option<Clipper>,
    #[serde(rename = "report", skip_serializing_if = "Option::is_none")]
    pub report: Option<Report>,
    #[serde(rename = "undo", skip_serializing_if = "Option::is_none")]
    pub undo: Option<AlertUndo>,
    #[serde(rename = "absent")]
    pub absent: Vec<String>,
}

/// Go: `appapi.AlertRow`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRow {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "shortId")]
    pub short_id: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "tier")]
    pub tier: String,
    #[serde(rename = "outcome")]
    pub outcome: String,
    #[serde(rename = "program")]
    pub program: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "line")]
    pub line: String,
    #[serde(rename = "bait", skip_serializing_if = "String::is_empty")]
    pub bait: String,
    #[serde(rename = "access", skip_serializing_if = "String::is_empty")]
    pub access: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "test")]
    pub test: bool,
    #[serde(rename = "notice", skip_serializing_if = "is_false")]
    pub notice: bool,
}

/// Go: `appapi.AlertUndo`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertUndo {
    #[serde(rename = "ransomware")]
    pub ransomware: bool,
    #[serde(rename = "supported")]
    pub supported: bool,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "copies")]
    pub copies: i64,
    #[serde(
        rename = "restored",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub restored: Option<DateTime<Local>>,
}

/// Go: `appapi.Bait`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bait {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "description")]
    pub description: String,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "health")]
    pub health: String,
    #[serde(rename = "healthNote", skip_serializing_if = "String::is_empty")]
    pub health_note: String,
    #[serde(rename = "custom")]
    pub custom: bool,
    #[serde(
        rename = "createdAt",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub created_at: Option<DateTime<Local>>,
    #[serde(
        rename = "lastCheck",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_check: Option<DateTime<Local>>,
    #[serde(rename = "files")]
    pub files: Vec<BaitFile>,
    #[serde(rename = "hasText")]
    pub has_text: bool,
    #[serde(rename = "touchedBy")]
    pub touched_by: Vec<Touch>,
    #[serde(rename = "replant")]
    pub replant: bool,
    #[serde(rename = "replantWhy", skip_serializing_if = "String::is_empty")]
    pub replant_why: String,
}

/// Go: `appapi.BaitFile`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitFile {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "tripwire")]
    pub tripwire: bool,
    #[serde(rename = "size")]
    pub size: i64,
}

/// Go: `appapi.BaitHit`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitHit {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "access")]
    pub access: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

/// Go: `appapi.BaitRef`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitRef {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
}

/// Go: `appapi.BaitTag`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitTag {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "health")]
    pub health: String,
}

/// Go: `appapi.Baits`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Baits {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "healthy")]
    pub healthy: i64,
    #[serde(
        rename = "lastCheck",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_check: Option<DateTime<Local>>,
    #[serde(rename = "items")]
    pub items: Vec<Bait>,
    #[serde(rename = "checks")]
    pub checks: Vec<HealthItem>,
    #[serde(rename = "serviceRunning")]
    pub service_running: bool,
    #[serde(rename = "absent")]
    pub absent: Vec<String>,
}

/// Go: `appapi.BaitsSummary`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitsSummary {
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "healthy")]
    pub healthy: i64,
    #[serde(
        rename = "lastCheck",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_check: Option<DateTime<Local>>,
    #[serde(rename = "byKind")]
    pub by_kind: Vec<KindCount>,
    #[serde(rename = "tags")]
    pub tags: Vec<BaitTag>,
}

/// Go: `appapi.Canary`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Canary {
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "email", skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(rename = "tokens")]
    pub tokens: Vec<CanaryToken>,
}

/// Go: `appapi.CanaryToken`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryToken {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "bait")]
    pub bait: String,
    #[serde(rename = "label")]
    pub label: String,
}

/// Go: `appapi.Catalog`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Catalog {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "categories")]
    pub categories: Vec<String>,
    #[serde(rename = "items")]
    pub items: Vec<CatalogItem>,
}

/// Go: `appapi.CatalogItem`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CatalogItem {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "description")]
    pub description: String,
    #[serde(rename = "caveat", skip_serializing_if = "String::is_empty")]
    pub caveat: String,
    #[serde(rename = "synced", skip_serializing_if = "String::is_empty")]
    pub synced: String,
    #[serde(rename = "recommended")]
    pub recommended: bool,
    #[serde(rename = "planted")]
    pub planted: bool,
    #[serde(rename = "available")]
    pub available: bool,
    #[serde(rename = "reason", skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(rename = "health", skip_serializing_if = "String::is_empty")]
    pub health: String,
}

/// Go: `appapi.CategoryCount`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CategoryCount {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "count")]
    pub count: i64,
}

/// Go: `appapi.ChainStep`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainStep {
    #[serde(rename = "name", skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "pid", skip_serializing_if = "is_zero_u32")]
    pub pid: u32,
    #[serde(rename = "ended", skip_serializing_if = "is_false")]
    pub ended: bool,
}

/// Go: `appapi.Clipper`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Clipper {
    #[serde(rename = "wallet")]
    pub wallet: String,
    #[serde(rename = "note")]
    pub note: String,
}

/// Go: `appapi.Done`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Done {
    #[serde(rename = "action")]
    pub action: String,
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "words")]
    pub words: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

/// Go: `appapi.Event`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    #[serde(rename = "event")]
    pub event: String,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

/// Go: `appapi.Evidence`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    #[serde(rename = "saved")]
    pub saved: bool,
    #[serde(rename = "folder", skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(rename = "memoryImage")]
    pub memory_image: bool,
    #[serde(rename = "memoryScanned")]
    pub memory_scanned: i64,
}

/// Go: `appapi.FrozenItem`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FrozenItem {
    #[serde(rename = "alertId")]
    pub alert_id: String,
    #[serde(rename = "program")]
    pub program: String,
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "since", with = "gotime")]
    pub since: Option<DateTime<Local>>,
}

/// Go: `main.GuardStatus`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardStatus {
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "error", skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(rename = "navigationsBlocked")]
    pub navigations: i64,
    #[serde(rename = "frameNavigationsBlocked")]
    pub frames: i64,
    #[serde(rename = "newWindowsBlocked")]
    pub new_windows: i64,
    #[serde(rename = "downloadsBlocked")]
    pub downloads: i64,
    #[serde(rename = "ipcBlocked")]
    pub ipc: i64,
    #[serde(rename = "lastBlocked", skip_serializing_if = "String::is_empty")]
    pub last_blocked: String,
}

/// Go: `appapi.HealthItem`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthItem {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "detail", skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Go: `appapi.History`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct History {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "counts")]
    pub counts: HistoryCounts,
    #[serde(rename = "items")]
    pub items: Vec<AlertRow>,
    #[serde(rename = "absent")]
    pub absent: Vec<String>,
}

/// Go: `appapi.HistoryCounts`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryCounts {
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "caught")]
    pub caught: i64,
    #[serde(rename = "frozen")]
    pub frozen: i64,
    #[serde(rename = "killed")]
    pub killed: i64,
    #[serde(rename = "trusted")]
    pub trusted: i64,
    #[serde(rename = "quiet")]
    pub quiet: i64,
    #[serde(rename = "tests")]
    pub tests: i64,
}

/// Go: `appapi.IgnoreAdd`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IgnoreAdd {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "allowTricks", skip_serializing_if = "is_false")]
    pub allow_tricks: bool,
}

/// Go: `main.Info`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Info {
    #[serde(rename = "mode")]
    pub mode: String,
    #[serde(rename = "elevated")]
    pub elevated: bool,
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "alert", skip_serializing_if = "String::is_empty")]
    pub alert: String,
    #[serde(rename = "runtime")]
    pub runtime: String,
    #[serde(rename = "guard")]
    pub guard: GuardStatus,
    #[serde(rename = "selftest")]
    pub selftest: bool,
    #[serde(rename = "probe")]
    pub probe: bool,
    #[serde(rename = "welcome")]
    pub welcome: bool,
    #[serde(rename = "tour")]
    pub tour: Vec<String>,
    #[serde(rename = "whatsNew")]
    pub whats_new: Vec<WnItem>,
    #[serde(rename = "prefs")]
    pub prefs: Prefs,
    #[serde(rename = "lang")]
    pub lang: String,
    #[serde(rename = "systemTheme", skip_serializing_if = "String::is_empty")]
    pub system_theme: String,
}

/// Go: `appapi.KindCount`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KindCount {
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "healthy")]
    pub healthy: i64,
}

/// Go: `appapi.Learning`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Learning {
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(
        rename = "until",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub until: Option<DateTime<Local>>,
    #[serde(rename = "matters")]
    pub matters: bool,
}

/// Go: `appapi.LoadedModule`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadedModule {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "signed")]
    pub signed: bool,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "signature")]
    pub signature: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "skip", skip_serializing_if = "String::is_empty")]
    pub skip: String,
}

/// Go: `appapi.Locked`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Locked {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "mode")]
    pub mode: String,
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "headline")]
    pub headline: String,
    #[serde(rename = "somethingFrozen")]
    pub something_frozen: bool,
    #[serde(rename = "isolated")]
    pub isolated: bool,
    #[serde(rename = "baits")]
    pub baits: i64,
    #[serde(rename = "baitsHealthy")]
    pub baits_healthy: i64,
    #[serde(rename = "openAlerts")]
    pub open_alerts: i64,
    #[serde(
        rename = "heartbeat",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub heartbeat: Option<DateTime<Local>>,
    #[serde(rename = "health")]
    pub health: Vec<HealthItem>,
    #[serde(rename = "alert", skip_serializing_if = "String::is_empty")]
    pub alert: String,
}

/// Go: `appapi.Mine`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mine {
    #[serde(rename = "pool", skip_serializing_if = "String::is_empty")]
    pub pool: String,
    #[serde(rename = "wallet", skip_serializing_if = "String::is_empty")]
    pub wallet: String,
    #[serde(rename = "agent", skip_serializing_if = "String::is_empty")]
    pub agent: String,
}

/// Go: `appapi.NetShieldHit`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShieldHit {
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "listed", skip_serializing_if = "String::is_empty")]
    pub listed: String,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "count")]
    pub count: i64,
}

/// Go: `appapi.NetShieldList`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShieldList {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "says")]
    pub says: String,
    #[serde(rename = "caveat", skip_serializing_if = "String::is_empty")]
    pub caveat: String,
    #[serde(rename = "warn", skip_serializing_if = "String::is_empty")]
    pub warn: String,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "recommended")]
    pub recommended: bool,
    #[serde(rename = "names")]
    pub names: i64,
    #[serde(
        rename = "updated",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub updated: Option<DateTime<Local>>,
    #[serde(rename = "problem", skip_serializing_if = "String::is_empty")]
    pub problem: String,
    #[serde(rename = "blockedToday")]
    pub blocked_today: i64,
}

/// Go: `appapi.NetShieldSummary`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShieldSummary {
    #[serde(rename = "supported")]
    pub supported: bool,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "filtering")]
    pub filtering: bool,
    #[serde(rename = "paused")]
    pub paused: bool,
    #[serde(rename = "blockedToday")]
    pub blocked_today: i64,
    #[serde(rename = "byCategory")]
    pub by_category: Vec<CategoryCount>,
    #[serde(rename = "lists")]
    pub lists: i64,
}

/// Go: `appapi.NetShieldToday`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShieldToday {
    #[serde(rename = "blocked")]
    pub blocked: i64,
    #[serde(rename = "answered")]
    pub answered: i64,
    #[serde(rename = "avgMs")]
    pub avg_ms: f64,
}

/// Go: `appapi.NetShieldView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetShieldView {
    #[serde(rename = "supported")]
    pub supported: bool,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "filtering")]
    pub filtering: bool,
    #[serde(rename = "problem", skip_serializing_if = "String::is_empty")]
    pub problem: String,
    #[serde(
        rename = "pausedUntil",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub paused_until: Option<DateTime<Local>>,
    #[serde(rename = "names")]
    pub names: i64,
    #[serde(rename = "lists")]
    pub lists: Vec<NetShieldList>,
    #[serde(rename = "allow")]
    pub allow: Vec<String>,
    #[serde(rename = "today")]
    pub today: NetShieldToday,
    #[serde(rename = "recent")]
    pub recent: Vec<NetShieldHit>,
    #[serde(rename = "source")]
    pub source: String,
    #[serde(rename = "maxAllow")]
    pub max_allow: i64,
}

/// Go: `netshield.Block`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NsBlock {
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "listed", skip_serializing_if = "String::is_empty")]
    pub listed: String,
    #[serde(rename = "category")]
    pub category: String,
    #[serde(rename = "count")]
    pub count: i64,
}

/// Go: `netshield.Index`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NsIndex {
    #[serde(rename = "sources")]
    pub sources: BTreeMap<String, NsSourceState>,
}

/// Go: `netshield.SourceState`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NsSourceState {
    #[serde(rename = "count")]
    pub count: i64,
    #[serde(rename = "version", skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(rename = "fetched", with = "gotime")]
    pub fetched: Option<DateTime<Local>>,
    #[serde(rename = "from", skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "lastTry", with = "gotime")]
    pub last_try: Option<DateTime<Local>>,
    #[serde(rename = "lastError", skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(rename = "tlds", skip_serializing_if = "BTreeMap::is_empty")]
    pub tl_ds: BTreeMap<String, i64>,
    #[serde(rename = "tldOthers", skip_serializing_if = "is_zero_i64")]
    pub tld_others: i64,
}

/// Go: `netshield.StatsView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NsStatsView {
    #[serde(rename = "day")]
    pub day: String,
    #[serde(rename = "blocked")]
    pub blocked: BTreeMap<String, i64>,
    #[serde(rename = "blockedTotal")]
    pub blocked_total: i64,
    #[serde(rename = "answered")]
    pub answered: i64,
    #[serde(rename = "failed")]
    pub failed: i64,
    #[serde(rename = "upstreamAvgMs")]
    pub upstream_avg_ms: f64,
    #[serde(rename = "recent")]
    pub recent: Vec<NsBlock>,
}

/// Go: `appapi.OpenFile`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenFile {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
}

/// Go: `main.openRequest`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenRequest {
    #[serde(rename = "alert")]
    pub alert: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
}

/// Go: `appapi.Origin`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Origin {
    #[serde(rename = "url", skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(rename = "referrer", skip_serializing_if = "String::is_empty")]
    pub referrer: String,
    #[serde(rename = "via", skip_serializing_if = "String::is_empty")]
    pub via: String,
    #[serde(rename = "line")]
    pub line: String,
}

/// Go: `appapi.Payload`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Payload {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "line")]
    pub line: String,
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(rename = "entry", skip_serializing_if = "String::is_empty")]
    pub entry: String,
    #[serde(rename = "code", skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(rename = "clsid", skip_serializing_if = "String::is_empty")]
    pub clsid: String,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "linkedBefore", skip_serializing_if = "String::is_empty")]
    pub linked_before: String,
    #[serde(rename = "unchecked", skip_serializing_if = "is_false")]
    pub unchecked: bool,
    #[serde(rename = "signed")]
    pub signed: bool,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "signature", skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "origin", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

/// Go: `appapi.Phone`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Phone {
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "via", skip_serializing_if = "String::is_empty")]
    pub via: String,
    #[serde(rename = "describe", skip_serializing_if = "String::is_empty")]
    pub describe: String,
    #[serde(rename = "minTier")]
    pub min_tier: String,
    #[serde(rename = "ntfy", skip_serializing_if = "Option::is_none")]
    pub ntfy: Option<PhoneNtfy>,
    #[serde(rename = "discord", skip_serializing_if = "Option::is_none")]
    pub discord: Option<PhoneDiscord>,
    #[serde(rename = "pushover", skip_serializing_if = "Option::is_none")]
    pub pushover: Option<PhonePushover>,
    #[serde(rename = "email", skip_serializing_if = "Option::is_none")]
    pub email: Option<PhoneEmail>,
    #[serde(rename = "problem", skip_serializing_if = "String::is_empty")]
    pub problem: String,
    #[serde(rename = "weekly")]
    pub weekly: bool,
}

/// Go: `appapi.PhoneDiscord`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhoneDiscord {
    #[serde(rename = "host")]
    pub host: String,
}

/// Go: `appapi.PhoneEmail`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhoneEmail {
    #[serde(rename = "host")]
    pub host: String,
    #[serde(rename = "port")]
    pub port: i64,
    #[serde(rename = "implicitTls")]
    pub implicit_tls: bool,
    #[serde(rename = "username")]
    pub username: String,
    #[serde(rename = "hasPassword")]
    pub has_password: bool,
    #[serde(rename = "from", skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(rename = "to")]
    pub to: String,
}

/// Go: `appapi.PhoneNtfy`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhoneNtfy {
    #[serde(rename = "server")]
    pub server: String,
    #[serde(rename = "topic")]
    pub topic: String,
    #[serde(rename = "hasToken")]
    pub has_token: bool,
}

/// Go: `appapi.PhonePushover`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PhonePushover {
    #[serde(rename = "set")]
    pub set: bool,
}

/// Go: `main.Prefs`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    #[serde(rename = "theme")]
    pub theme: String,
    #[serde(rename = "lang")]
    pub lang: String,
    #[serde(rename = "zoom")]
    pub zoom: i64,
}

/// Go: `main.PrefsResult`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PrefsResult {
    #[serde(rename = "saved")]
    pub saved: bool,
    #[serde(rename = "lang")]
    pub lang: String,
}

/// Go: `appapi.PresetOption`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PresetOption {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "says")]
    pub says: String,
    #[serde(rename = "does")]
    pub does: Vec<String>,
}

/// Go: `appapi.PresetView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PresetView {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "says")]
    pub says: String,
}

/// Go: `main.ProbeCounts`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeCounts {
    #[serde(rename = "clicks")]
    pub clicks: i64,
    #[serde(rename = "keys")]
    pub keys: i64,
    #[serde(rename = "confirm", skip_serializing_if = "String::is_empty")]
    pub confirm: String,
}

/// Go: `appapi.Program`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Program {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "signed")]
    pub signed: bool,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "signature")]
    pub signature: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "folder", skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(rename = "startedBy", skip_serializing_if = "String::is_empty")]
    pub started_by: String,
    #[serde(rename = "commandLine", skip_serializing_if = "String::is_empty")]
    pub command_line: String,
    #[serde(rename = "user", skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(rename = "exited")]
    pub exited: bool,
    #[serde(rename = "origin", skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(rename = "startChain", skip_serializing_if = "String::is_empty")]
    pub start_chain: String,
    #[serde(rename = "startSteps", skip_serializing_if = "Vec::is_empty")]
    pub start_steps: Vec<ChainStep>,
    #[serde(rename = "payload", skip_serializing_if = "Option::is_none")]
    pub payload: Option<Payload>,
    #[serde(rename = "modules", skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<LoadedModule>,
    #[serde(rename = "modulesMore", skip_serializing_if = "is_zero_i64")]
    pub modules_more: i64,
    #[serde(rename = "modulesIncomplete", skip_serializing_if = "String::is_empty")]
    pub modules_incomplete: String,
    #[serde(rename = "security", skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<String>,
    #[serde(rename = "securityNotes", skip_serializing_if = "Vec::is_empty")]
    pub security_notes: Vec<SecurityNote>,
}

/// Go: `appapi.Progress`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Progress {
    #[serde(rename = "running")]
    pub running: bool,
    #[serde(rename = "kind", skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(rename = "events")]
    pub events: Vec<Event>,
}

/// Go: `appapi.Protection`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "headline")]
    pub headline: String,
    #[serde(rename = "problems")]
    pub problems: Vec<String>,
    #[serde(rename = "serviceRunning")]
    pub service_running: bool,
    #[serde(
        rename = "heartbeat",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub heartbeat: Option<DateTime<Local>>,
    #[serde(rename = "health")]
    pub health: Vec<HealthItem>,
    #[serde(
        rename = "isolatedSince",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub isolated_since: Option<DateTime<Local>>,
    #[serde(rename = "learning")]
    pub learning: bool,
    #[serde(
        rename = "learningUntil",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub learning_until: Option<DateTime<Local>>,
}

/// Go: `appapi.Read`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Read {
    #[serde(rename = "store")]
    pub store: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
    #[serde(rename = "offsetMs")]
    pub offset_ms: i64,
    #[serde(rename = "count")]
    pub count: i64,
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "image", skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(rename = "how")]
    pub how: String,
}

/// Go: `appapi.Report`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    #[serde(rename = "pending")]
    pub pending: bool,
    #[serde(rename = "started", with = "gotime")]
    pub started: Option<DateTime<Local>>,
    #[serde(
        rename = "finished",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub finished: Option<DateTime<Local>>,
    #[serde(rename = "answer")]
    pub answer: String,
    #[serde(rename = "tone")]
    pub tone: String,
    #[serde(rename = "headline")]
    pub headline: String,
    #[serde(rename = "summary")]
    pub summary: Vec<String>,
    #[serde(rename = "steps")]
    pub steps: Vec<String>,
    #[serde(rename = "stepsUrgent")]
    pub steps_urgent: bool,
    #[serde(rename = "unsure")]
    pub unsure: Vec<String>,
    #[serde(rename = "leads")]
    pub leads: Vec<String>,
    #[serde(rename = "dataLeft")]
    pub data_left: String,
    #[serde(rename = "dataLeftWhy")]
    pub data_left_why: Vec<String>,
    #[serde(
        rename = "baitAt",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub bait_at: Option<DateTime<Local>>,
    #[serde(
        rename = "processStart",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub process_start: Option<DateTime<Local>>,
    #[serde(
        rename = "frozenAt",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub frozen_at: Option<DateTime<Local>>,
    #[serde(rename = "timeline")]
    pub timeline: Vec<TimelineEvent>,
    #[serde(rename = "reads")]
    pub reads: Vec<Read>,
    #[serde(rename = "sends")]
    pub sends: Vec<Send>,
    #[serde(rename = "addresses")]
    pub addresses: Vec<Address>,
    #[serde(rename = "staged")]
    pub staged: Vec<Staged>,
    #[serde(rename = "unpacked")]
    pub unpacked: Vec<Unpacked>,
    #[serde(rename = "watched")]
    pub watched: Vec<Watched>,
    #[serde(rename = "openFiles")]
    pub open_files: Vec<OpenFile>,
    #[serde(rename = "left")]
    pub left: Vec<String>,
    #[serde(rename = "attackerWallet", skip_serializing_if = "String::is_empty")]
    pub attacker_wallet: String,
    #[serde(rename = "walletNote", skip_serializing_if = "String::is_empty")]
    pub wallet_note: String,
    #[serde(rename = "evidence")]
    pub evidence: Evidence,
    #[serde(rename = "notes")]
    pub notes: Vec<String>,
    #[serde(rename = "sections")]
    pub sections: Vec<Section>,
}

/// Go: `appapi.Responses`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Responses {
    #[serde(rename = "info")]
    pub info: Vec<String>,
    #[serde(rename = "warn")]
    pub warn: Vec<String>,
    #[serde(rename = "critical")]
    pub critical: Vec<String>,
}

/// Go: `appapi.ResponsesArg`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponsesArg {
    #[serde(rename = "warn")]
    pub warn: Vec<String>,
    #[serde(rename = "critical")]
    pub critical: Vec<String>,
}

/// Go: `appapi.Result`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Result {
    #[serde(rename = "ok")]
    pub ok: bool,
    #[serde(rename = "message")]
    pub message: String,
    #[serde(rename = "details")]
    pub details: serde_json::Value,
}

/// Go: `appapi.Section`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Section {
    #[serde(rename = "key")]
    pub key: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "lines")]
    pub lines: Vec<String>,
}

/// Go: `appapi.SecurityNote`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityNote {
    #[serde(rename = "of")]
    pub of: String,
    #[serde(rename = "noun", skip_serializing_if = "String::is_empty")]
    pub noun: String,
    #[serde(rename = "name", skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "signer")]
    pub signer: String,
    #[serde(rename = "vendor")]
    pub vendor: String,
}

/// Go: `appapi.Send`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Send {
    #[serde(rename = "to")]
    pub to: String,
    #[serde(rename = "host", skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(rename = "bytes")]
    pub bytes: i64,
    #[serde(rename = "bytesAfter")]
    pub bytes_after: i64,
    #[serde(rename = "after")]
    pub after: bool,
    #[serde(rename = "first", with = "gotime")]
    pub first: Option<DateTime<Local>>,
    #[serde(rename = "last", with = "gotime")]
    pub last: Option<DateTime<Local>>,
    #[serde(rename = "offsetMs")]
    pub offset_ms: i64,
    #[serde(rename = "conns")]
    pub conns: i64,
    #[serde(rename = "lan")]
    pub lan: bool,
    #[serde(rename = "udp")]
    pub udp: bool,
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "image", skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(rename = "via", skip_serializing_if = "String::is_empty")]
    pub via: String,
}

/// Go: `appapi.Settings`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "preset")]
    pub preset: String,
    #[serde(rename = "presets")]
    pub presets: Vec<PresetOption>,
    #[serde(rename = "instant")]
    pub instant: bool,
    #[serde(rename = "recorder")]
    pub recorder: bool,
    #[serde(rename = "agents")]
    pub agents: bool,
    #[serde(rename = "clipboard")]
    pub clipboard: Switchable,
    #[serde(rename = "miners")]
    pub miners: Switchable,
    #[serde(rename = "netshield")]
    pub net_shield: NetShieldView,
    #[serde(rename = "phone")]
    pub phone: Phone,
    #[serde(rename = "update")]
    pub update: UpdateView,
    #[serde(rename = "learning")]
    pub learning: bool,
    #[serde(rename = "absent")]
    pub absent: Vec<String>,
    #[serde(
        rename = "learningUntil",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub learning_until: Option<DateTime<Local>>,
    #[serde(rename = "learningMatters")]
    pub learning_matters: bool,
    #[serde(rename = "responses")]
    pub responses: Responses,
    #[serde(rename = "actions")]
    pub actions: Vec<ActionOption>,
    #[serde(rename = "cleanRecent")]
    pub clean_recent: bool,
    #[serde(rename = "canary")]
    pub canary: Canary,
    #[serde(rename = "undo")]
    pub undo: UndoStatus,
    #[serde(rename = "tray")]
    pub tray: TrayView,
}

/// Go: `appapi.Snapshot`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "mode")]
    pub mode: String,
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "now", with = "gotime")]
    pub now: Option<DateTime<Local>>,
    #[serde(rename = "protection")]
    pub protection: Protection,
    #[serde(rename = "baits")]
    pub baits: BaitsSummary,
    #[serde(rename = "quietDays")]
    pub quiet_days: i64,
    #[serde(
        rename = "lastCatch",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_catch: Option<DateTime<Local>>,
    #[serde(rename = "preset")]
    pub preset: PresetView,
    #[serde(rename = "traps")]
    pub traps: Traps,
    #[serde(rename = "update")]
    pub update: UpdateView,
    #[serde(rename = "waiting")]
    pub waiting: Vec<AlertRow>,
    #[serde(rename = "frozen")]
    pub frozen: Vec<FrozenItem>,
    #[serde(rename = "recentQuiet")]
    pub recent_quiet: Vec<AlertRow>,
    #[serde(rename = "touches", skip_serializing_if = "Option::is_none")]
    pub touches: Option<TouchChart>,
    #[serde(rename = "absent")]
    pub absent: Vec<String>,
}

/// Go: `appapi.Staged`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Staged {
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "folder")]
    pub folder: String,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "appeared", with = "gotime")]
    pub appeared: Option<DateTime<Local>>,
    #[serde(rename = "heldOpen")]
    pub held_open: bool,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
    #[serde(rename = "archive", skip_serializing_if = "String::is_empty")]
    pub archive: String,
    #[serde(rename = "entries")]
    pub entries: Vec<StagedEntry>,
    #[serde(rename = "more")]
    pub more: i64,
    #[serde(rename = "saved")]
    pub saved: bool,
    #[serde(rename = "baits")]
    pub baits: i64,
    #[serde(rename = "real")]
    pub real: i64,
}

/// Go: `appapi.StagedEntry`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StagedEntry {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "size")]
    pub size: i64,
    #[serde(rename = "tag")]
    pub tag: String,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
}

/// Go: `appapi.Switchable`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Switchable {
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "supported")]
    pub supported: bool,
}

/// Go: `appapi.Takedown`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Takedown {
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "words")]
    pub words: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(
        rename = "retryAt",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_at: Option<DateTime<Local>>,
}

/// Go: `appapi.TimelineEvent`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TimelineEvent {
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
    #[serde(rename = "offsetMs")]
    pub offset_ms: i64,
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "detail", skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(rename = "bad")]
    pub bad: bool,
    #[serde(rename = "what", skip_serializing_if = "String::is_empty")]
    pub what: String,
    #[serde(rename = "who", skip_serializing_if = "String::is_empty")]
    pub who: String,
    #[serde(rename = "bytes", skip_serializing_if = "is_zero_i64")]
    pub bytes: i64,
    #[serde(rename = "host", skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(rename = "bait", skip_serializing_if = "String::is_empty")]
    pub bait: String,
}

/// Go: `appapi.Todo`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Todo {
    #[serde(rename = "urgent")]
    pub urgent: bool,
    #[serde(rename = "steps")]
    pub steps: Vec<TodoStep>,
    #[serde(rename = "done")]
    pub done: i64,
}

/// Go: `appapi.TodoStep`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TodoStep {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "done")]
    pub done: bool,
}

/// Go: `appapi.Touch`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Touch {
    #[serde(rename = "alertId")]
    pub alert_id: String,
    #[serde(rename = "program")]
    pub program: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "outcome")]
    pub outcome: String,
    #[serde(rename = "access")]
    pub access: String,
}

/// Go: `appapi.TouchCatch`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TouchCatch {
    #[serde(rename = "alertId")]
    pub alert_id: String,
    #[serde(rename = "date")]
    pub date: String,
    #[serde(rename = "time", with = "gotime")]
    pub time: Option<DateTime<Local>>,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "icon")]
    pub icon: String,
}

/// Go: `appapi.TouchChart`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TouchChart {
    #[serde(rename = "days")]
    pub days: Vec<TouchDay>,
    #[serde(rename = "from", skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(rename = "catches")]
    pub catches: Vec<TouchCatch>,
    #[serde(rename = "total")]
    pub total: i64,
    #[serde(rename = "quiet")]
    pub quiet: i64,
}

/// Go: `appapi.TouchDay`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TouchDay {
    #[serde(rename = "date")]
    pub date: String,
    #[serde(rename = "quiet")]
    pub quiet: i64,
    #[serde(rename = "alerts")]
    pub alerts: i64,
}

/// Go: `appapi.Traps`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Traps {
    #[serde(rename = "baits")]
    pub baits: i64,
    #[serde(rename = "instant")]
    pub instant: bool,
    #[serde(rename = "recorder")]
    pub recorder: bool,
    #[serde(rename = "clipboard")]
    pub clipboard: Switchable,
    #[serde(rename = "miners")]
    pub miners: Switchable,
    #[serde(rename = "netshield")]
    pub net_shield: NetShieldSummary,
    #[serde(rename = "undo")]
    pub undo: Switchable,
}

/// Go: `appapi.TrayView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrayView {
    #[serde(rename = "supported")]
    pub supported: bool,
    #[serde(rename = "on")]
    pub on: bool,
    #[serde(rename = "openAtStartup")]
    pub open_at_startup: bool,
}

/// Go: `appapi.TrustRule`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustRule {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "commandLine", skip_serializing_if = "String::is_empty")]
    pub command_line: String,
    #[serde(rename = "dir", skip_serializing_if = "String::is_empty")]
    pub dir: String,
    #[serde(rename = "baits")]
    pub baits: Vec<BaitRef>,
    #[serde(rename = "tricks")]
    pub tricks: bool,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "says")]
    pub says: String,
}

/// Go: `appapi.TrustSuggestion`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustSuggestion {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "program")]
    pub program: String,
    #[serde(rename = "path")]
    pub path: String,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "tier")]
    pub tier: String,
    #[serde(rename = "count")]
    pub count: i64,
    #[serde(rename = "last", with = "gotime")]
    pub last: Option<DateTime<Local>>,
    #[serde(rename = "baits")]
    pub baits: Vec<BaitRef>,
    #[serde(rename = "says")]
    pub says: String,
    #[serde(rename = "recommended")]
    pub recommended: bool,
    #[serde(rename = "alerts")]
    pub alerts: Vec<String>,
}

/// Go: `appapi.Trusted`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Trusted {
    #[serde(rename = "schema")]
    pub schema: i64,
    #[serde(rename = "rules")]
    pub rules: Vec<TrustRule>,
    #[serde(rename = "suggestions")]
    pub suggestions: Vec<TrustSuggestion>,
    #[serde(rename = "learning")]
    pub learning: Learning,
    #[serde(rename = "builtin")]
    pub builtin: String,
}

/// Go: `undo.Choices`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoChoices {
    #[serde(rename = "everyHours")]
    pub every_hours: Vec<i64>,
    #[serde(rename = "keepDays")]
    pub keep_days: Vec<i64>,
    #[serde(rename = "capPercent")]
    pub cap_percent: Vec<i64>,
}

/// Go: `config.UndoCopy`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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
    #[serde(
        rename = "held",
        with = "gotime",
        skip_serializing_if = "Option::is_none"
    )]
    pub held: Option<DateTime<Local>>,
    #[serde(rename = "heldFor", skip_serializing_if = "Vec::is_empty")]
    pub held_for: Vec<String>,
}

/// Go: `config.UndoDisk`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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
    #[serde(rename = "used", skip_serializing_if = "is_zero_i64")]
    pub used: i64,
    #[serde(rename = "max", skip_serializing_if = "is_zero_i64")]
    pub max: i64,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
}

/// Go: `undo.Status`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoStatus {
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
    pub choices: UndoChoices,
}

/// Go: `appapi.Unpacked`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Unpacked {
    #[serde(rename = "dir")]
    pub dir: String,
    #[serde(rename = "files")]
    pub files: i64,
    #[serde(rename = "size")]
    pub size: i64,
}

/// Go: `appapi.UpdateView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateView {
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "latest", skip_serializing_if = "String::is_empty")]
    pub latest: String,
    #[serde(rename = "available")]
    pub available: bool,
    #[serde(rename = "auto")]
    pub auto: bool,
    #[serde(rename = "beta")]
    pub beta: bool,
    #[serde(rename = "updatable")]
    pub updatable: bool,
    #[serde(
        rename = "lastCheck",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_check: Option<DateTime<Local>>,
    #[serde(rename = "lastResult", skip_serializing_if = "String::is_empty")]
    pub last_result: String,
    #[serde(
        rename = "updatedAt",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub updated_at: Option<DateTime<Local>>,
}

/// Go: `appapi.Watched`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Watched {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "state")]
    pub state: String,
    #[serde(rename = "why", skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(
        rename = "since",
        with = "opt_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub since: Option<DateTime<Local>>,
}

/// Go: `whatsnew.Action`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnAction {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "arg")]
    pub arg: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "done")]
    pub done: String,
    #[serde(rename = "choices", skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<WnChoice>,
}

/// Go: `whatsnew.Choice`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnChoice {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "on")]
    pub on: bool,
}

/// Go: `whatsnew.Item`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnItem {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "since")]
    pub since: String,
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "color")]
    pub color: String,
    #[serde(rename = "kicker")]
    pub kicker: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(rename = "points", skip_serializing_if = "Vec::is_empty")]
    pub points: Vec<WnPoint>,
    #[serde(rename = "action", skip_serializing_if = "Option::is_none")]
    pub action: Option<WnAction>,
    #[serde(rename = "open", skip_serializing_if = "Option::is_none")]
    pub open: Option<WnPlace>,
}

/// Go: `whatsnew.Place`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnPlace {
    #[serde(rename = "screen")]
    pub screen: String,
    #[serde(rename = "tab", skip_serializing_if = "String::is_empty")]
    pub tab: String,
    #[serde(rename = "label")]
    pub label: String,
}

/// Go: `whatsnew.Point`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnPoint {
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "screen")]
    pub screen: String,
}

/// Go: `whatsnew.State`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WnState {
    #[serde(rename = "base", skip_serializing_if = "String::is_empty")]
    pub base: String,
    #[serde(rename = "seen")]
    pub seen: Vec<String>,
    #[serde(rename = "at", with = "gotime")]
    pub at: Option<DateTime<Local>>,
}
