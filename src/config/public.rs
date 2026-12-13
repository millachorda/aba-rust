//! What ABA knows is worth more to a stealer than to anyone else: state.json
//! lists every bait, config.json says which programs you trusted with which
//! bait, the alerts and the log name baits too. Anything running as you could
//! once read all of it, and simply walk around every tripwire.
//!
//! So the data folder is for SYSTEM and administrators only, and the little
//! that's safe to show without admin rights (is it running, is it healthy, is
//! something frozen) goes in a separate file anyone may read: Public.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use super::{BaitState, BlockedProgram, FrozenProcess, HealthItem, Isolation, State, UpdateStatus};
use super::{Config, PublicAlert, protect, write_json_atomic};
use crate::gojson::{gotime, null_default};
use crate::paths;

/// Public is what the dashboard shows without admin rights. No paths, no bait
/// names, no program names, no alert contents. And not how ABA is set to
/// respond: "alerts only" or "still learning" tells a stealer it can read
/// what it likes and will only be reported, not stopped.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Public {
    #[serde(rename = "version")]
    pub version: String,
    #[serde(rename = "heartbeat", with = "gotime")]
    pub heartbeat: Option<DateTime<Local>>,
    #[serde(
        rename = "health",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub health: Vec<HealthItem>,
    /// Active.
    #[serde(rename = "baits")]
    pub baits: usize,
    /// Of those, healthy.
    #[serde(rename = "baitsHealthy")]
    pub baits_healthy: usize,
    #[serde(rename = "autoUpdate")]
    pub auto_update: bool,
    #[serde(rename = "update", skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateStatus>,
    #[serde(
        rename = "isolatedSince",
        skip_serializing_if = "Option::is_none",
        with = "gotime"
    )]
    pub isolated_since: Option<DateTime<Local>>,
    #[serde(rename = "frozen")]
    pub frozen: usize,
    #[serde(rename = "blocked")]
    pub blocked: usize,
    /// In history.
    #[serde(rename = "alerts")]
    pub alerts: usize,
    /// Not yet answered.
    #[serde(rename = "openAlerts")]
    pub open_alerts: usize,

    // ABA 0.12.3 fields its public source doesn't have.
    #[serde(rename = "updateChannel", skip_serializing_if = "String::is_empty")]
    pub update_channel: String,
    /// Programs cut off from the internet, when known.
    #[serde(rename = "cutOff", skip_serializing_if = "Option::is_none")]
    pub cut_off: Option<usize>,
    /// Baits waiting to be planted, when known.
    #[serde(rename = "waiting", skip_serializing_if = "Option::is_none")]
    pub waiting: Option<usize>,
    #[serde(rename = "latest", skip_serializing_if = "Option::is_none")]
    pub latest: Option<PublicAlert>,
    #[serde(rename = "trayOff", skip_serializing_if = "std::ops::Not::not")]
    pub tray_off: bool,
}

/// MakePublic boils config and state down to what's safe to show.
pub fn make_public(
    cfg: &Config,
    st: Option<&State>,
    version: &str,
    alerts: usize,
    open: usize,
) -> Public {
    let mut p = Public {
        version: version.into(),
        auto_update: cfg.auto_update,
        alerts,
        open_alerts: open,
        ..Default::default()
    };
    let Some(st) = st else {
        return p;
    };
    p.heartbeat = st.heartbeat;
    p.health = st.health.clone();
    p.update = st.update.clone();
    p.frozen = st.frozen.len();
    p.blocked = st.blocked.len();
    // shortcut: Go keeps a non-nil pointer to a zero Since; here a zero Since is no isolation. Isolation always has a real time.
    p.isolated_since = st.isolation.as_ref().and_then(|i| i.since);
    for b in st.baits.values() {
        if b.status == "retired" {
            continue;
        }
        p.baits += 1;
        if b.status == "ok" {
            p.baits_healthy += 1;
        }
    }
    p
}

impl Public {
    /// View turns Public back into the shapes the dashboard draws from. Counts
    /// survive; everything that was left out stays out (entries are blank).
    pub fn view(&self) -> (Config, State) {
        let cfg = Config {
            auto_update: self.auto_update,
            ..Default::default()
        };
        let mut st = State {
            heartbeat: self.heartbeat,
            health: self.health.clone(),
            update: self.update.clone(),
            service_version: self.version.clone(),
            frozen: vec![FrozenProcess::default(); self.frozen],
            blocked: vec![BlockedProgram::default(); self.blocked],
            ..Default::default()
        };
        if self.isolated_since.is_some() {
            st.isolation = Some(Isolation {
                since: self.isolated_since,
                ..Default::default()
            });
        }
        for i in 0..self.baits {
            let status = if i >= self.baits_healthy {
                "error"
            } else {
                "ok"
            };
            let id = format!(
                "{}{}",
                char::from(b'a' + (i % 26) as u8),
                char::from_u32('0' as u32 + (i / 26) as u32).unwrap_or('?')
            );
            st.baits.insert(
                id,
                BaitState {
                    status: status.into(),
                    ..Default::default()
                },
            );
        }
        (cfg, st)
    }
}

/// SavePublic writes the status file anyone may read. Where a new file isn't
/// readable by everyone just because of the folder it's in, readable_by_all
/// (protect.rs) opens it up.
pub fn save_public(p: &Public) -> anyhow::Result<()> {
    write_json_atomic(&paths::public_status_file(), p)?;
    protect::readable_by_all(&paths::public_status_file())
}

pub fn load_public() -> anyhow::Result<Public> {
    let b = std::fs::read(paths::public_status_file())?;
    Ok(serde_json::from_slice(&b)?)
}

/// LockDataDir creates the data folder if need be and restricts it (see
/// above). Installs made by older versions, where Users could read all of it,
/// are tightened the first time the new service starts.
pub fn lock_data_dir() -> anyhow::Result<()> {
    std::fs::create_dir_all(paths::alerts_dir())?;
    protect::lock_dir(&paths::data_dir(), &paths::public_dir())
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use std::collections::BTreeMap;

    /// The summary anyone may read must not give away where the baits are, what
    /// they're called, which programs were trusted or what touched what.
    #[test]
    fn public_status_gives_nothing_away() {
        let mut cfg = default();
        cfg.user = UserInfo {
            name: r"PC\bob".into(),
            profile: r"C:\Users\bob".into(),
            variant: "c0ffee".into(),
            ..Default::default()
        };
        cfg.baits = vec![
            BaitConfig {
                id: "discord".into(),
                ..Default::default()
            },
            BaitConfig {
                id: "custom-1a2b".into(),
                path: r"C:\Users\bob\Documents\bank logins.txt".into(),
            },
        ];
        cfg.ignore = vec![IgnoreRule {
            path: r"C:\Users\bob\AppData\Local\Programs\MyTool\tool.exe".into(),
            signer: "MyTool Inc".into(),
            baits: vec!["discord".into()],
            ..Default::default()
        }];
        let mut st = new_state();
        st.baits.insert(
            "discord".into(),
            BaitState {
                id: "discord".into(),
                name: "Discord token store".into(),
                status: "ok".into(),
                files: vec![BaitFile {
                    path: r"C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000041.ldb"
                        .into(),
                    text: "secret bait text".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        st.baits.insert(
            "custom-1a2b".into(),
            BaitState {
                id: "custom-1a2b".into(),
                name: "bank logins.txt (custom)".into(),
                status: "error".into(),
                status_note: r"C:\Users\bob\Documents\bank logins.txt: denied".into(),
                ..Default::default()
            },
        );
        st.baits.insert(
            "opera".into(),
            BaitState {
                id: "opera".into(),
                status: "retired".into(),
                ..Default::default()
            },
        );
        st.persona = BTreeMap::from([("email".into(), "jordan.marsh1987@outlook.com".into())]);
        st.frozen = vec![FrozenProcess {
            pid: 4242,
            image: r"C:\Users\bob\Downloads\crack.exe".into(),
            alert_id: "20260101-000000-abcd".into(),
            ..Default::default()
        }];
        st.blocked = vec![BlockedProgram {
            path: r"C:\Users\bob\Downloads\crack.exe".into(),
            ..Default::default()
        }];
        st.isolation = Some(Isolation {
            since: Some(Local::now()),
            alert_id: "20260101-000000-abcd".into(),
            ..Default::default()
        });
        st.health = vec![HealthItem {
            name: "Baits".into(),
            ok: false,
            detail: "1 of 2 healthy".into(),
        }];
        st.bookmark = "<BookmarkList/>".into();

        cfg.learning_until = Some(Local::now() + chrono::Duration::hours(48));
        let p = make_public(&cfg, Some(&st), "v9.9.9", 7, 2);
        let b = crate::gojson::marshal(&p).unwrap();
        // Nor how ABA would respond: "alerts only" or "learning" would tell a
        // stealer that nothing stops it.
        for secret in [
            "bob",
            "discord",
            "Discord",
            "ldb",
            "leveldb",
            "bank",
            "custom",
            "MyTool",
            "tool.exe",
            "crack",
            "4242",
            "jordan",
            "secret bait text",
            "c0ffee",
            "abcd",
            "Bookmark",
            "opera",
            "balanced",
            "preset",
            "freeze",
            "block_program",
            "learning",
            "responses",
        ] {
            assert!(
                !b.contains(secret),
                "the public status mentions {secret:?}: {b}"
            );
        }
        assert!(
            p.baits == 2
                && p.baits_healthy == 1
                && p.frozen == 1
                && p.blocked == 1
                && p.isolated_since.is_some()
                && p.alerts == 7
                && p.open_alerts == 2,
            "counts: {p:?}"
        );
        // And the dashboard can still be drawn from it.
        let (c2, s2) = p.view();
        let healthy = s2.baits.values().filter(|b| b.status == "ok").count();
        assert!(
            c2.preset.is_empty()
                && c2.responses.is_empty()
                && c2.learning_until.is_none()
                && s2.baits.len() == 2
                && healthy == 1
                && s2.frozen.len() == 1
                && s2.isolation.is_some()
                && s2.service_version == "v9.9.9",
            "view: {c2:?} {s2:?}"
        );
    }
}
