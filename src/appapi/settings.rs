//! The `Settings` view (Go: appapi.(*Source).Settings, presetView,
//! moreSettings, updateView, parseVersion and Newer).

use super::Source;
use super::types::{
    ActionOption, Canary, CanaryToken, PresetOption, PresetView, Responses, Settings, Switchable,
    TrayView, UpdateView,
};
use crate::config;

/// The presets as Settings offers them: (id, name, says, does).
const PRESETS: &[(&str, &str, &str, &[&str])] = &[
    (
        "alert",
        "Alert only",
        "Tells you. Stops nothing.",
        &["alert"],
    ),
    (
        "balanced",
        "Balanced",
        "Freezes it and cuts its internet.",
        &["alert", "freeze", "cut"],
    ),
    (
        "strict",
        "Strict",
        "Also takes the whole PC offline.",
        &["alert", "freeze", "cut", "offline"],
    ),
];

/// Go: appapi.presetView: the preset in use, in one line ("custom" when the
/// responses were set by hand). (Go swaps "PC" for "Mac"/"computer" on other
/// systems; on Windows the words stay.)
pub fn preset_view(cfg: &config::Config) -> PresetView {
    let (id, name, says) = match cfg.preset.as_str() {
        "alert" => ("alert", "Alert only", "On a catch: tell you, stop nothing"),
        "balanced" => (
            "balanced",
            "Balanced",
            "On a catch: freeze it, cut its internet",
        ),
        "strict" => (
            "strict",
            "Strict",
            "On a catch: freeze it, take the PC offline",
        ),
        _ => (
            "custom",
            "Custom",
            "Your own responses (set with aba configure)",
        ),
    };
    PresetView {
        id: id.into(),
        name: name.into(),
        says: says.into(),
    }
}

/// What an action does, in Settings' words (Go: inlined in moreSettings).
fn action_says(a: &str) -> String {
    match a {
        "kill" => "Kill the process tree",
        "freeze" => "Freeze the process (and its children) so it can't upload",
        "isolate" => "Isolate the PC from the network (ABA alerts still get out)",
        "put-back" => "Put back what it changed",
        "left-running" => "Left it running: it's the browser you're using",
        "block-program" => "Block that program's internet access",
        "disable-adapters" => "Disable network adapters (blunt fallback)",
        other => other,
    }
    .into()
}

fn canary_label(kind: &str) -> String {
    match kind {
        "aws_keys" => "Fake AWS keys".into(),
        "web" => "A link in the password list".into(),
        _ => kind.into(),
    }
}

/// Go: appapi.parseVersion: `vX.Y.Z` or `vX.Y.Z-beta.N` as
/// [major, minor, patch, pre], pre being 1<<30 for a release.
pub fn parse_version(s: &str) -> Option<[i64; 4]> {
    fn num(s: &str) -> Option<i64> {
        let ok = !s.is_empty()
            && s.len() <= 6
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'));
        if ok { s.parse().ok() } else { None }
    }
    let s = s.trim().strip_prefix('v')?;
    let mut v = [0i64, 0, 0, 1 << 30];
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    if let Some(pre) = pre {
        let n = num(pre.strip_prefix("beta.")?)?;
        if n == 0 {
            return None;
        }
        v[3] = n;
    }
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        v[i] = num(p)?;
    }
    Some(v)
}

/// Go: appapi.Newer: latest is a later version than current.
pub fn newer(current: &str, latest: &str) -> bool {
    match (parse_version(current), parse_version(latest)) {
        (Some(a), Some(b)) => b > a,
        _ => false,
    }
}

impl Source {
    /// Go: Source.Updatable (set by appapi.Load): a release build can update itself.
    // guess: Load sets it from parseVersion(version)'s ok; a "dev" build can't.
    pub fn updatable(&self) -> bool {
        parse_version(&self.version).is_some()
    }

    /// Go: appapi.(*Source).updateView.
    pub fn update_view(&self) -> UpdateView {
        let cfg = &self.cfg;
        let beta = cfg.update_channel.trim().eq_ignore_ascii_case("beta");
        let mut v = UpdateView {
            version: self.version.clone(),
            auto: cfg.auto_update,
            beta,
            updatable: self.updatable(),
            ..Default::default()
        };
        if let Some(u) = &self.state.update {
            v.latest = u.latest.clone();
            v.last_result = u.last_result.clone();
            v.last_check = u.last_check;
            v.updated_at = u.updated_at;
        }
        if !v.latest.is_empty() && v.updatable {
            // the stable channel is never offered a beta
            let ok = beta || !parse_version(&v.latest).is_some_and(|p| p[3] < 1 << 30);
            if ok {
                v.available = newer(&self.version, &v.latest);
            }
        }
        v
    }

    /// The `Settings` view (Go: appapi.(*Source).Settings).
    pub fn settings_view(&self) -> Settings {
        let cfg = &self.cfg;
        let learning = cfg.learning_until.is_some_and(|t| self.now < t);
        let mut out = Settings {
            schema: super::SCHEMA,
            preset: preset_view(cfg).id,
            presets: PRESETS
                .iter()
                .map(|(id, name, says, does)| PresetOption {
                    id: (*id).into(),
                    name: (*name).into(),
                    says: (*says).into(),
                    does: does.iter().map(|d| (*d).into()).collect(),
                })
                .collect(),
            instant: cfg.instant_freeze,
            recorder: !cfg.no_recorder,
            agents: !cfg.no_agent_trust,
            // Go: Source.ClipboardSupported / MinersSupported, true on Windows.
            clipboard: Switchable {
                on: cfg.clipboard_bait,
                supported: true,
            },
            miners: Switchable {
                on: cfg.miner_trap,
                supported: true,
            },
            update: self.update_view(),
            learning,
            net_shield: self.net_shield_view(),
            ..Default::default()
        };
        self.more_settings(&mut out);
        out
    }

    /// Go: appapi.(*Source).moreSettings.
    fn more_settings(&self, out: &mut Settings) {
        let cfg = &self.cfg;
        if let Some(t) = cfg.learning_until
            && self.now < t
        {
            out.learning_until = Some(t);
        }
        out.learning_matters = cfg
            .responses
            .iter()
            .any(|(tier, acts)| tier.as_str() != "critical" && !acts.is_empty());
        let names = |t: &str| -> Vec<String> {
            cfg.responses
                .iter()
                .filter(|(tier, _)| tier.as_str() == t)
                .flat_map(|(_, acts)| acts.iter().map(|a| a.as_str().to_string()))
                .collect()
        };
        out.responses = Responses {
            info: names("info"),
            warn: names("warn"),
            critical: names("critical"),
        };
        out.actions = config::ALL_ACTIONS
            .iter()
            .map(|a| ActionOption {
                id: a.as_str().into(),
                says: action_says(a.as_str()),
            })
            .collect();
        out.clean_recent = cfg.clean_recent;
        out.phone = self.phone_view();

        let mut cv = Canary::default();
        if let Some(sec) = &self.secrets {
            cv.email = sec.canary.email.clone();
            cv.tokens = sec
                .canary
                .tokens
                .iter()
                .map(|t| CanaryToken {
                    kind: t.kind.clone(),
                    bait: t.bait_id.clone(),
                    label: canary_label(&t.kind),
                })
                .collect();
            cv.on = !cv.tokens.is_empty();
        }
        out.canary = cv;
        out.undo = self.undo_status();
        out.tray = TrayView {
            supported: true, // Go: Source.TraySupported, true on Windows
            on: !cfg.tray_off,
            open_at_startup: cfg.open_at_startup,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some([1, 2, 3, 1 << 30]));
        assert_eq!(parse_version("v1.2.3-beta.2"), Some([1, 2, 3, 2]));
        assert_eq!(parse_version("1.2.3"), None);
        assert_eq!(parse_version("v1.2.3-beta.0"), None);
        assert_eq!(parse_version("v01.2.3"), None);
        assert!(newer("v1.2.3", "v1.2.4"));
        assert!(newer("v1.2.3-beta.2", "v1.2.3"));
        assert!(!newer("v1.2.3", "v1.2.4-rc.1"));
        assert!(!newer("dev", "v9.9.9"));
    }

    #[test]
    fn presets_and_custom() {
        let mut c = config::default();
        c.preset = "strict".into();
        assert_eq!(
            preset_view(&c).says,
            "On a catch: freeze it, take the PC offline"
        );
        c.preset = "mine".into();
        assert_eq!(preset_view(&c).id, "custom");
    }

    #[test]
    fn settings_shape() {
        let s = Source {
            version: "v0.12.3".into(),
            now: chrono::Local::now(),
            cfg: config::default(),
            state: config::State::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        };
        let v = s.settings_view();
        assert_eq!(v.presets.len(), 3);
        assert_eq!(v.actions.len(), 5);
        assert_eq!(v.actions[0].id, "freeze");
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["absent"], serde_json::json!([]));
        assert_eq!(j["canary"]["tokens"], serde_json::json!([]));
        assert_eq!(j["phone"]["minTier"], "warn");
    }
}
