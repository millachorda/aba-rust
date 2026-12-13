//! ABA's persistent configuration, runtime state and secrets, and how they are
//! read and written safely by the service (SYSTEM) and the elevated CLI at the
//! same time (Go: `internal/config`).

mod more;
mod protect;
mod public;
mod secrets;
mod state;

pub use more::*;
pub use protect::set_sddl;
pub use public::*;
pub use secrets::*;
pub use state::*;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use anyhow::{Context, bail};
use chrono::{DateTime, Local};
use serde::{Deserialize, Deserializer, Serialize};

use crate::gojson::{gotime, null_default};
use crate::{paths, platform};

/// Tier is how suspicious a reader is. A string in Go (`type Tier string`), so
/// any value read from JSON survives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Tier(pub Cow<'static, str>);

/// Known, signed software (Defender-like scanners, Copilot, Edge import…).
pub const TIER_INFO: Tier = Tier(Cow::Borrowed("info"));
/// Plausible but unusual (runtimes, signed apps in user folders, SMB).
pub const TIER_WARN: Tier = Tier(Cow::Borrowed("warn"));
/// Unsigned code from user-writable folders, script hosts, LOLBins.
pub const TIER_CRITICAL: Tier = Tier(Cow::Borrowed("critical"));

pub const TIERS: [Tier; 3] = [TIER_INFO, TIER_WARN, TIER_CRITICAL];

impl Tier {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn rank(&self) -> i32 {
        match self.as_str() {
            "info" => 1,
            "warn" => 2,
            "critical" => 3,
            _ => 0,
        }
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action is something the service does in response to a bait read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Action(pub Cow<'static, str>);

/// Suspend the reader + its children.
pub const ACTION_FREEZE: Action = Action(Cow::Borrowed("freeze"));
/// WFP block for that executable.
pub const ACTION_BLOCK_PROGRAM: Action = Action(Cow::Borrowed("block-program"));
/// Terminate the reader tree.
pub const ACTION_KILL: Action = Action(Cow::Borrowed("kill"));
/// WFP block everything (except ABA's own alerts).
pub const ACTION_ISOLATE: Action = Action(Cow::Borrowed("isolate"));
/// Fallback isolation: turn adapters off.
pub const ACTION_DISABLE_ADAPTERS: Action = Action(Cow::Borrowed("disable-adapters"));

pub const ALL_ACTIONS: [Action; 5] = [
    ACTION_FREEZE,
    ACTION_BLOCK_PROGRAM,
    ACTION_KILL,
    ACTION_ISOLATE,
    ACTION_DISABLE_ADAPTERS,
];

/// ActionLeftRunning isn't a response you choose: it's on record when ABA
/// would have frozen a program but didn't, because it's the browser you're
/// using (its internet is cut instead, where that's configured).
pub const ACTION_LEFT_RUNNING: Action = Action(Cow::Borrowed("left-running"));

/// StarterBlocked starts the detail of a block-program action that cut off
/// what started a browser a stealer ran its code in, not the browser itself.
pub const STARTER_BLOCKED: &str = "what started it: ";

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Action {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn describe(&self) -> String {
        match self.as_str() {
            "freeze" => "Freeze the process (and its children) so it can't upload".into(),
            "block-program" => "Block that program's internet access".into(),
            "kill" => "Kill the process tree".into(),
            "isolate" => format!(
                "Isolate the {} from the network (ABA alerts still get out)",
                platform::PC
            ),
            "disable-adapters" => "Disable network adapters (blunt fallback)".into(),
            "left-running" => "Left it running: it's the browser you're using".into(),
            s => s.into(),
        }
    }

    /// Verb is the bare action ("freeze it"), for "Couldn't …" messages.
    pub fn verb(&self) -> String {
        match self.as_str() {
            "freeze" => "freeze it".into(),
            "block-program" => "cut its internet".into(),
            "kill" => "kill it".into(),
            "isolate" => format!("isolate this {}", platform::PC),
            "disable-adapters" => "turn off the network adapters".into(),
            "left-running" => "leave it running".into(),
            s => s.into(),
        }
    }

    /// Done describes a completed action in plain words, e.g. "Froze it (2 processes)".
    pub fn done(&self, detail: &str) -> String {
        match self.as_str() {
            "freeze" => {
                const FROZEN: &str = " frozen: ";
                if let Some(i) = detail.find(FROZEN) {
                    // what exactly, in the engine's words
                    return format!("Froze {}", &detail[i + FROZEN.len()..]);
                }
                let n = scan_int(detail);
                if n > 1 {
                    return format!("Froze it and {} process(es) it started", n - 1);
                }
                "Froze it".into()
            }
            "block-program" => {
                if let Some(rest) = detail.strip_prefix(STARTER_BLOCKED) {
                    let names: Vec<&str> = rest
                        .split(", ")
                        .map(|p| p.rfind(['\\', '/']).map_or(p, |i| &p[i + 1..]))
                        .collect();
                    return format!("Cut the internet of what started it ({})", names.join(", "));
                }
                "Cut its internet".into()
            }
            "kill" => "Killed it".into(),
            "isolate" => format!(
                "Isolated this {} from the network (ABA's own alerts still get out)",
                platform::PC
            ),
            "disable-adapters" => {
                if !detail.is_empty() {
                    return format!("Turned off network adapters: {detail}");
                }
                "Turned off network adapters".into()
            }
            "left-running" => {
                if !detail.is_empty() {
                    return format!("Left it running: {detail}");
                }
                "Left it running: it's the browser you're using".into()
            }
            s => s.into(),
        }
    }
}

/// `fmt.Sscanf(s, "%d", &n)`: a leading decimal integer after spaces, else 0.
fn scan_int(s: &str) -> i64 {
    let s = s.trim_start();
    let digits_from = usize::from(s.starts_with(['+', '-']));
    let end = s[digits_from..]
        .find(|c: char| !c.is_ascii_digit())
        .map_or(s.len(), |i| i + digits_from);
    s[..end].parse().unwrap_or(0)
}

/// Responses per tier. Go's `map[Tier][]Action`; sorted like Go writes it.
pub type Responses = BTreeMap<Tier, Vec<Action>>;

/// Presets bundle per-tier responses. Every tier always notifies.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub responses: Responses,
}

pub static PRESETS: LazyLock<Vec<Preset>> = LazyLock::new(|| {
    vec![
        Preset {
            id: "alert".into(),
            name: "Alert only".into(),
            description: "Notify you, never touch processes or the network.".into(),
            responses: Responses::new(),
        },
        Preset {
            id: "balanced".into(),
            name: "Balanced (recommended)".into(),
            description:
                "Critical readers get frozen and cut off from the internet. Your internet stays on."
                    .into(),
            responses: BTreeMap::from([(TIER_CRITICAL, vec![ACTION_FREEZE, ACTION_BLOCK_PROGRAM])]),
        },
        Preset {
            id: "strict".into(),
            name: "Strict".into(),
            description: format!(
                "Critical readers get frozen and the whole {} is isolated. Suspicious ones get frozen.",
                platform::PC
            ),
            responses: BTreeMap::from([
                (TIER_WARN, vec![ACTION_FREEZE]),
                (
                    TIER_CRITICAL,
                    vec![ACTION_FREEZE, ACTION_BLOCK_PROGRAM, ACTION_ISOLATE],
                ),
            ]),
        },
    ]
});

pub fn preset_by_id(id: &str) -> Option<Preset> {
    PRESETS.iter().find(|p| p.id == id).cloned()
}

/// UserInfo is the protected user's identity and folders, resolved at install
/// time (the service runs as SYSTEM and can't ask the shell for them).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserInfo {
    #[serde(rename = "sid")]
    pub sid: String,
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "profile")]
    pub profile: String,
    #[serde(rename = "desktop")]
    pub desktop: String,
    #[serde(rename = "documents")]
    pub documents: String,
    #[serde(rename = "downloads")]
    pub downloads: String,
    #[serde(rename = "localAppData")]
    pub local_app_data: String,
    #[serde(rename = "roamingAppData")]
    pub roaming_app_data: String,
    /// Fake browser hosting MetaMask etc.
    #[serde(rename = "decoyBrowser", skip_serializing_if = "String::is_empty")]
    pub decoy_browser: String,
    /// Variant makes this install's bait file names its own (see package baits).
    /// Random, fixed at install time. Empty on installs from before it existed.
    #[serde(rename = "variant", skip_serializing_if = "String::is_empty")]
    pub variant: String,
    /// Embedded is where each bait that lives inside a real app's data was put
    /// (bait ID -> folder name, e.g. "Profile 23" inside Chrome's User Data).
    #[serde(
        rename = "embedded",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub embedded: BTreeMap<String, String>,
    /// Names are bait file names that aren't this install's usual pick, because
    /// a file of yours already had that name when the bait was planted (what
    /// the name is for -> the name; see baits.Settle).
    #[serde(
        rename = "names",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub names: BTreeMap<String, String>,
}

/// BaitConfig selects a bait from the catalog, or defines a custom file bait.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaitConfig {
    #[serde(rename = "id")]
    pub id: String,
    /// Custom baits only.
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
}

/// IgnoreRule suppresses alerts for a reader. All non-empty fields must match.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IgnoreRule {
    /// Glob on full image path, case-insensitive ('*' matches within a segment, '**' across).
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Substring of the Authenticode signer, case-insensitive.
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    /// SHA256 pins the exact file (used for unsigned programs, whose path alone
    /// could be reused by anything dropped there later).
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// CommandLine pins a script host / runtime to one exact command line, so
    /// trusting `python.exe my_tool.py` doesn't trust every Python script.
    #[serde(rename = "commandLine", skip_serializing_if = "String::is_empty")]
    pub command_line: String,
    /// Dir pins such a command to the folder it runs in (Linux, for a backup
    /// trusted with every bait: `tar czf b.tgz .` packs whatever folder it's
    /// run in).
    #[serde(rename = "dir", skip_serializing_if = "String::is_empty")]
    pub dir: String,
    /// Baits limits the rule to these bait IDs (empty: all baits). Trusting an
    /// app from an alert covers only what it was seen reading, so code injected
    /// into it that goes after other baits still gets caught.
    #[serde(
        rename = "baits",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub baits: Vec<String>,
    /// Tricks: the rule also covers reads that look like evasion (an open that
    /// refuses to be paused, a read through a hard link), for the rare backup or
    /// security tool that really works that way. Only an administrator's
    /// `aba ignore add --allow-tricks` sets it; trusting an alert never does.
    #[serde(rename = "tricks", skip_serializing_if = "is_false")]
    pub tricks: bool,
    #[serde(rename = "note", skip_serializing_if = "String::is_empty")]
    pub note: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Go's `strings.EqualFold`.
fn equal_fold(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

impl IgnoreRule {
    /// CoversBait reports whether the rule applies to bait id.
    pub fn covers_bait(&self, id: &str) -> bool {
        self.baits.is_empty() || self.baits.iter().any(|b| equal_fold(b, id))
    }

    /// SameProgram reports whether two rules describe the same program (they may
    /// cover different baits).
    pub fn same_program(&self, o: &IgnoreRule) -> bool {
        equal_fold(&self.path, &o.path)
            && equal_fold(&self.signer, &o.signer)
            && equal_fold(&self.sha256, &o.sha256)
            && equal_fold(&self.command_line, &o.command_line)
            && self.dir == o.dir
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default = "Config::load_base")]
pub struct Config {
    #[serde(rename = "version")]
    pub version: i64,
    #[serde(rename = "user", deserialize_with = "null_default")]
    pub user: UserInfo,
    #[serde(
        rename = "baits",
        deserialize_with = "null_default",
        serialize_with = "crate::gojson::nil_if_empty"
    )]
    pub baits: Vec<BaitConfig>,
    #[serde(rename = "preset")]
    pub preset: String,
    /// Read through `load_config_from`, which merges like Go (see there).
    #[serde(rename = "responses", deserialize_with = "responses_or_null")]
    pub responses: Responses,
    #[serde(rename = "learningUntil", with = "gotime")]
    pub learning_until: Option<DateTime<Local>>,
    #[serde(rename = "ignore", deserialize_with = "null_default")]
    pub ignore: Vec<IgnoreRule>,
    #[serde(rename = "phoneMinTier")]
    pub phone_min_tier: Tier,
    #[serde(rename = "cleanRecent")]
    pub clean_recent: bool,
    #[serde(rename = "canaryEnabled")]
    pub canary_enabled: bool,
    /// Freeze readers mid-open, before they read (oplocks).
    #[serde(rename = "instantFreeze")]
    pub instant_freeze: bool,
    /// Install signed releases automatically (config v2+).
    #[serde(rename = "autoUpdate")]
    pub auto_update: bool,
    #[serde(rename = "installedAt", with = "gotime")]
    pub installed_at: Option<DateTime<Local>>,
    #[serde(
        rename = "extra",
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "null_default"
    )]
    pub extra: BTreeMap<String, serde_json::Value>,

    /// ClipboardBait puts a fake wallet address on the clipboard now and then,
    /// while nobody is using the PC, to catch clippers (package clipbait).
    /// Off unless switched on: it touches the clipboard.
    #[serde(rename = "clipboardBait", skip_serializing_if = "is_false")]
    pub clipboard_bait: bool,
    /// MinerTrap points the names of public mining pools at a fake pool on
    /// this PC, and catches any program that logs in there to mine (package
    /// minertrap). Off unless switched on.
    #[serde(rename = "minerTrap", skip_serializing_if = "is_false")]
    pub miner_trap: bool,

    /// NoRecorder switches the flight recorder off (package recorder): ABA
    /// then doesn't note who opens your real passwords, cookies and keys, and
    /// after a catch can't say whether the program had been at them. On
    /// unless switched off.
    #[serde(rename = "noRecorder", skip_serializing_if = "is_false")]
    pub no_recorder: bool,
    /// NoMemoryImage leaves the copy of a caught program's memory out of its
    /// evidence folder (see package autopsy). It's taken unless switched off.
    #[serde(rename = "noMemoryImage", skip_serializing_if = "is_false")]
    pub no_memory_image: bool,

    // Fields of ABA 0.12.3's config that its public source doesn't have
    // (src/config/more.rs).
    /// "stable" or "beta".
    #[serde(rename = "updateChannel", skip_serializing_if = "String::is_empty")]
    pub update_channel: String,
    #[serde(rename = "netShield", skip_serializing_if = "NetShield::is_zero")]
    pub net_shield: NetShield,
    #[serde(rename = "undo", skip_serializing_if = "Undo::is_zero")]
    pub undo: Undo,
    /// A summary of the week by phone alert.
    #[serde(rename = "weeklySummary", skip_serializing_if = "is_false")]
    pub weekly_summary: bool,
    #[serde(
        rename = "weeklySince",
        with = "gotime",
        skip_serializing_if = "no_time"
    )]
    pub weekly_since: Option<DateTime<Local>>,
    /// No icon in the taskbar's corner.
    #[serde(rename = "trayOff", skip_serializing_if = "is_false")]
    pub tray_off: bool,
    /// Open the window at sign-in.
    #[serde(rename = "openAtStartup", skip_serializing_if = "is_false")]
    pub open_at_startup: bool,
    /// Don't trust AI coding agents going through files.
    #[serde(rename = "noAgentTrust", skip_serializing_if = "is_false")]
    pub no_agent_trust: bool,
}

/// `null` is Go's nil map; a nil slice inside it reads as empty too.
fn responses_or_null<'de, D: Deserializer<'de>>(d: D) -> Result<Responses, D::Error> {
    let m: Option<BTreeMap<Tier, Option<Vec<Action>>>> = Option::deserialize(d)?;
    Ok(m.unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

/// CurrentConfigVersion 2 added AutoUpdate. Configs written by v1 have no
/// opinion on updates, so they load with AutoUpdate=false and setup asks.
/// Version 3 added baits inside real browsers (see baits.Spec.Since): setup
/// offers those to installs that were configured before they existed.
/// Version 4 added the Firefox profile bait on Windows and macOS, and saved git
/// passwords on Windows.
/// Version 5 added the miner trap, and setup started asking about it and the
/// clipboard bait: a re-run of setup asks installs from before once.
pub const CURRENT_CONFIG_VERSION: i64 = 5;

/// TrapsAskedSince is the config version from which setup has asked about the
/// clipboard bait and the miner trap.
pub const TRAPS_ASKED_SINCE: i64 = 5;

/// Go's `Default()`: a new install's configuration. (`Config::default()` is
/// Go's zero `Config{}`.)
pub fn default() -> Config {
    let p = preset_by_id("balanced").expect("balanced preset");
    Config {
        version: CURRENT_CONFIG_VERSION,
        auto_update: true,
        preset: p.id,
        responses: p.responses,
        phone_min_tier: TIER_WARN,
        clean_recent: true,
        instant_freeze: true,
        ..Config::default()
    }
}

impl Config {
    /// What a loaded config starts from before the file's fields are applied.
    fn load_base() -> Config {
        Config {
            auto_update: false, // never switch updates on for a config that didn't choose them
            ..default()
        }
    }

    /// ApplyPreset replaces the responses with a preset's.
    pub fn apply_preset(&mut self, id: &str) -> anyhow::Result<()> {
        let Some(p) = preset_by_id(id) else {
            bail!("unknown preset {id:?}");
        };
        self.preset = p.id;
        self.responses = p.responses;
        Ok(())
    }

    /// Learning reports whether learning mode is active at t.
    pub fn learning(&self, t: DateTime<Local>) -> bool {
        self.learning_until.is_some_and(|u| t < u)
    }

    /// ActionsFor returns the configured actions for a tier at time t. Learning
    /// mode only holds back responses below critical: unsigned programs from user
    /// folders and script hosts are almost never legit, so they're stopped from
    /// minute one, and a mistake is one click to undo ("It's mine").
    pub fn actions_for(&self, t: &Tier, now: DateTime<Local>) -> &[Action] {
        if self.learning(now) && *t != TIER_CRITICAL {
            return &[];
        }
        self.responses.get(t).map_or(&[], Vec::as_slice)
    }

    /// LearningMatters reports whether learning mode changes anything with the
    /// current responses (only when non-critical readers have actions, e.g. Strict).
    pub fn learning_matters(&self) -> bool {
        self.responses
            .iter()
            .any(|(t, acts)| *t != TIER_CRITICAL && !acts.is_empty())
    }

    pub fn preset_name(&self) -> String {
        preset_by_id(&self.preset).map_or_else(|| "Custom".into(), |p| p.name)
    }

    /// SortedIgnore returns ignore rules in a stable order for display.
    pub fn sorted_ignore(&self) -> Vec<IgnoreRule> {
        let mut out = self.ignore.clone();
        out.sort_by_cached_key(|r| r.path.to_lowercase());
        out
    }
}

pub fn has(actions: &[Action], a: &Action) -> bool {
    actions.contains(a)
}

pub fn load_config() -> anyhow::Result<Config> {
    load_config_from(&paths::config_file())
}

fn load_config_from(path: &str) -> anyhow::Result<Config> {
    let b = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ErrNotInstalled.into()),
        Err(e) => return Err(e.into()),
    };
    let mut c: Config = serde_json::from_slice(&b).with_context(|| format!("parse {path}"))?;
    // Go decodes a JSON object into the existing (default) map, keeping its
    // entries: a file's "responses" adds to the defaults rather than replacing
    // them. Only `null` clears them.
    let v: serde_json::Value = serde_json::from_slice(&b)?;
    if v.get("responses").is_some_and(serde_json::Value::is_object) {
        for (t, acts) in Config::load_base().responses {
            c.responses.entry(t).or_insert(acts);
        }
    }
    Ok(c)
}

pub fn save_config(c: &Config) -> anyhow::Result<()> {
    write_json_atomic(&paths::config_file(), c)
}

/// ABA is not installed (Go's `ErrNotInstalled`; find it with `downcast_ref`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrNotInstalled;

impl std::fmt::Display for ErrNotInstalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ABA is not installed (run `aba install`)")
    }
}

impl std::error::Error for ErrNotInstalled {}

/// writeJSONAtomic writes v to path via a temp file + rename so readers never
/// see a half-written file.
fn write_json_atomic<T: Serialize>(path: &str, v: &T) -> anyhow::Result<()> {
    write_file_atomic(path, crate::gojson::marshal_indent(v)?.as_bytes())
}

fn write_file_atomic(path: &str, b: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);

    let p = std::path::Path::new(path);
    let dir = p.parent().unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    let base = p.file_name().unwrap_or_default().to_string_lossy();
    // os.CreateTemp: "."+base+".<random>.tmp", created exclusively.
    let (name, mut f) = loop {
        let n = format!(
            "{}{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed) ^ Local::now().timestamp_subsec_nanos()
        );
        let name = dir.join(format!(".{base}.{n}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&name)
        {
            Ok(f) => break (name, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let res = f.write_all(b).and_then(|()| {
        drop(f);
        std::fs::rename(&name, p)
    });
    if let Err(e) = res {
        let _ = std::fs::remove_file(&name);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_dir(name: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "aba-config-{name}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config from before setup asked about the traps: both stay off, and its
    /// version says setup hasn't asked yet.
    #[test]
    fn old_config_leaves_traps_off() {
        let d = test_dir("old");
        let p = d.join("config.json");
        let ps = p.to_str().unwrap();
        std::fs::write(
            &p,
            r#"{"version":4,"preset":"balanced","autoUpdate":true,"baits":[{"id":"aws"}]}"#,
        )
        .unwrap();
        let c = load_config_from(ps).unwrap();
        assert!(
            !(c.clipboard_bait || c.miner_trap || c.version >= TRAPS_ASKED_SINCE || !c.auto_update),
            "{c:?}"
        );
        assert!(
            !(default().miner_trap
                || default().clipboard_bait
                || default().version < TRAPS_ASKED_SINCE),
            "a new config switches no trap on by itself"
        );
        std::fs::write(&p, r#"{"version":5,"clipboardBait":true,"minerTrap":true}"#).unwrap();
        let c = load_config_from(ps).unwrap();
        assert!(c.clipboard_bait && c.miner_trap, "{c:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // Not in Go: pins the Go decoding rules the port has to reproduce.
    #[test]
    fn load_decodes_like_go() {
        let d = test_dir("decode");
        let p = d.join("config.json");
        let ps = p.to_str().unwrap();
        let missing = load_config_from(d.join("nope.json").to_str().unwrap()).unwrap_err();
        assert!(missing.downcast_ref::<ErrNotInstalled>().is_some());

        // No updates opinion: off. Nil slices: empty. Defaults kept.
        std::fs::write(
            &p,
            r#"{"baits":null,"ignore":null,"installedAt":"0001-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        let c = load_config_from(ps).unwrap();
        assert!(!c.auto_update && c.instant_freeze && c.clean_recent);
        assert_eq!(c.phone_min_tier, TIER_WARN);
        assert_eq!(c.installed_at, None);
        assert_eq!(c.responses, preset_by_id("balanced").unwrap().responses);

        // An object adds to the default responses (Go map decoding); null clears them.
        std::fs::write(&p, r#"{"responses":{"warn":["kill"]}}"#).unwrap();
        let c = load_config_from(ps).unwrap();
        assert_eq!(c.responses.len(), 2);
        assert_eq!(c.responses[&TIER_WARN], vec![ACTION_KILL]);
        std::fs::write(&p, r#"{"responses":null}"#).unwrap();
        assert!(load_config_from(ps).unwrap().responses.is_empty());

        // Round trip through the writer.
        let mut c = default();
        c.ignore.push(IgnoreRule {
            path: "<x>&".into(),
            ..Default::default()
        });
        write_json_atomic(ps, &c).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains(r#""path": "\u003cx\u003e\u0026""#), "{text}");
        assert!(
            text.contains(r#""learningUntil": "0001-01-01T00:00:00Z""#),
            "{text}"
        );
        assert!(
            !text.contains("clipboardBait") && !text.contains("extra"),
            "{text}"
        );
        assert_eq!(load_config_from(ps).unwrap(), c);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn action_words() {
        assert_eq!(
            ACTION_FREEZE.done("3"),
            "Froze it and 2 process(es) it started"
        );
        assert_eq!(ACTION_FREEZE.done(" 1 x"), "Froze it");
        assert_eq!(ACTION_FREEZE.done("2 frozen: a.exe"), "Froze a.exe");
        assert_eq!(
            ACTION_BLOCK_PROGRAM.done(r"what started it: C:\a\b.exe, /x/y"),
            "Cut the internet of what started it (b.exe, y)"
        );
        assert_eq!(Action("odd".into()).done(""), "odd");
        assert_eq!(TIER_CRITICAL.rank(), 3);
        assert_eq!(Tier("x".into()).rank(), 0);
    }
}
