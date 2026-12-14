//! One alert, with its report (Go: appapi.(*Source).Alert, LoadAlert,
//! AlertExists, and the private helpers they share with the history view:
//! row, outcome, buttons, baitInfo).
// dedupe: category/outcome/buttons/bait_info are also needed by the history
// and snapshot views; share them from here once those are ported.

use std::sync::LazyLock;

use anyhow::{Context, anyhow};
use regex::Regex;

use crate::alerts::{self, Alert as EngineAlert};
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_ISOLATE, ACTION_KILL, TIER_CRITICAL,
};
use crate::paths;

use super::Source;
use super::alert_program::{injector_names, injector_starters, other_access, program};
use super::alert_todo::{checklist, todo};
use super::report::report;
use super::types::{Alert, AlertUndo, BaitHit, Clipper, Done, Mine};

static ALERT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$").unwrap());

/// ValidAlertID: id is a whole alert ID (not a prefix, not a path).
pub fn valid_alert_id(id: &str) -> bool {
    ALERT_ID.is_match(id)
}

/// AlertExists: an alert file with that ID is there.
pub fn alert_exists(id: &str) -> bool {
    alert_exists_in(&paths::alerts_dir(), id)
}

pub fn alert_exists_in(dir: &str, id: &str) -> bool {
    valid_alert_id(id)
        && std::fs::symlink_metadata(paths::join(&[dir, &format!("{id}.json")]))
            .is_ok_and(|m| m.file_type().is_file())
}

/// LoadAlert: the alert with exactly that ID.
pub fn load_alert(id: &str) -> anyhow::Result<EngineAlert> {
    load_alert_in(&paths::alerts_dir(), id)
}

pub fn load_alert_in(dir: &str, id: &str) -> anyhow::Result<EngineAlert> {
    if !valid_alert_id(id) {
        return Err(anyhow!("not an alert: {id:?}"));
    }
    if !alert_exists_in(dir, id) {
        return Err(anyhow!("no alert {id}"));
    }
    let b = std::fs::read(paths::join(&[dir, &format!("{id}.json")]))?;
    serde_json::from_slice(&b).with_context(|| format!("alert {id}"))
}

/// The alert's category (Go: part of appapi.row).
pub fn category(a: &EngineAlert) -> &'static str {
    match a.kind.as_str() {
        _ if a.test => "test",
        alerts::KIND_MINER => "miner",
        alerts::KIND_CLIPPER => "clipper",
        alerts::KIND_TAMPER => "tamper",
        "defender" => "defender",
        "read" | "write" | "delete" | "password" | "elevate" if a.process.is_some() => "stealer",
        _ => "bait",
    }
}

/// Notice: something ABA saw happen to itself, no program to blame.
pub fn notice(a: &EngineAlert) -> bool {
    !a.test && a.process.is_none() && a.kind != alerts::KIND_MINER && a.kind != alerts::KIND_CLIPPER
}

/// outcome: how the alert ended, in one word.
pub fn outcome(a: &EngineAlert, st: &config::State) -> &'static str {
    let note = a.note.to_lowercase();
    if a.status == alerts::STATUS_NOTED {
        "noted"
    } else if a.did(&ACTION_KILL) || note == "killed" {
        "killed"
    } else if note.contains("trusted this program") {
        "trusted"
    } else if a.status == "resolved"
        && (note.starts_with("let run again")
            || note.starts_with("you gave")
            || note.contains("said it was yours"))
    {
        "resumed"
    } else if st.frozen.iter().any(|f| f.alert_id == a.id) {
        "frozen"
    } else if a.status == "open" && st.blocked.iter().any(|b| b.alert_id == a.id) {
        "cut-off"
    } else if a.did(&ACTION_FREEZE) || a.did(&ACTION_BLOCK_PROGRAM) || a.did(&ACTION_ISOLATE) {
        "stopped"
    } else if a.status == "resolved" {
        "answered"
    } else {
        "alerted"
    }
}

/// buttons: the answers the alert still waits for (Go: alerts.Answers plus
/// release).
pub fn buttons(a: &EngineAlert, st: &config::State) -> Vec<String> {
    if a.status != "open" || a.test || a.process.is_none() {
        return Vec::new();
    }
    let frozen = st.frozen.iter().any(|f| f.alert_id == a.id);
    let held = frozen || st.blocked.iter().any(|b| b.alert_id == a.id);
    let mut out: Vec<&str> = if a.verdict.keep_running {
        let mut v = Vec::new();
        if frozen {
            v.push("kill");
        }
        if held {
            v.push("resume");
        }
        v
    } else if a.verdict.host || matches!(a.kind.as_str(), "miner" | "password" | "elevate") {
        if held { vec!["kill", "resume"] } else { vec![] }
    } else if matches!(a.kind.as_str(), "read" | "clipper" | "write" | "delete")
        || (a.kind == "defender" && a.process.as_ref().is_some_and(|p| !p.image.is_empty()))
    {
        if held {
            vec!["kill", "resume", "trust"]
        } else {
            vec!["trust"]
        }
    } else {
        vec![]
    };
    if st.isolation.as_ref().is_some_and(|i| i.alert_id == a.id) {
        out.push("release");
    }
    out.into_iter().map(str::to_string).collect()
}

/// baitInfo: a bait's label, icon, category and what it is.
pub fn bait_info(id: &str, name: &str) -> (String, &'static str, &'static str, &'static str) {
    const BAITS: [(&str, &str, &str, &str, &str); 26] = [
        (
            "discord",
            "Discord login",
            "discord",
            "Apps",
            "Fake token, next to the real one",
        ),
        (
            "chrome-profile",
            "Chrome passwords",
            "chrome",
            "Browsers",
            "A fake profile inside your Chrome",
        ),
        (
            "metamask",
            "MetaMask wallet",
            "wallet",
            "Wallets",
            "The wallet stealers want most, in a fake browser",
        ),
        (
            "ssh-backup",
            "SSH keys",
            "key",
            "Credentials",
            "An old key backup in your .ssh folder",
        ),
        (
            "ssh-key",
            "SSH keys",
            "key",
            "Credentials",
            "A key in your .ssh folder",
        ),
        (
            "telegram",
            "Telegram session",
            "telegram",
            "Apps",
            "A logged-in session, as stealers want it",
        ),
        (
            "desktop-passwords",
            "Password list",
            "doc",
            "Files",
            "A password list on your Desktop",
        ),
        (
            "edge-profile",
            "Edge profile",
            "globe",
            "Browsers",
            "A fake profile inside your Edge",
        ),
        (
            "exodus",
            "Exodus wallet",
            "wallet",
            "Wallets",
            "A fake Exodus wallet",
        ),
        (
            "aws",
            "AWS keys",
            "cloud",
            "Credentials",
            "Cloud keys that tell on whoever uses them",
        ),
        (
            "seed-phrase",
            "Recovery phrase",
            "grid",
            "Files",
            "A wallet recovery phrase in Documents",
        ),
        (
            "brave",
            "Brave profile",
            "globe",
            "Browsers",
            "Fake saved passwords and cookies",
        ),
        (
            "electrum",
            "Electrum wallet",
            "wallet",
            "Wallets",
            "A fake Electrum wallet",
        ),
        (
            "backup-codes",
            "2FA backup codes",
            "hashi",
            "Files",
            "Backup codes in Documents",
        ),
        (
            "opera",
            "Opera profile",
            "globe",
            "Browsers",
            "Fake saved passwords and cookies",
        ),
        (
            "documents-passwords",
            "Passwords in Documents",
            "doc",
            "Files",
            "A password list in Documents",
        ),
        (
            "home-passwords",
            "Passwords in your folder",
            "doc",
            "Files",
            "A password list in your home folder",
        ),
        (
            "keepass",
            "KeePass database",
            "vault",
            "Files",
            "A password database stealers crack offline",
        ),
        (
            "atomic",
            "Atomic wallet",
            "wallet",
            "Wallets",
            "A fake Atomic wallet",
        ),
        (
            "vivaldi",
            "Vivaldi profile",
            "globe",
            "Browsers",
            "Fake saved passwords and cookies",
        ),
        (
            "yandex",
            "Yandex profile",
            "globe",
            "Browsers",
            "Fake saved passwords",
        ),
        (
            "firefox",
            "Firefox profile",
            "firefox",
            "Browsers",
            "Fake saved logins",
        ),
        (
            "filezilla",
            "FileZilla servers",
            "server",
            "Apps",
            "Fake saved server logins",
        ),
        (
            "git-credentials",
            "Git passwords",
            "git",
            "Credentials",
            "Saved git passwords",
        ),
        (
            "gcloud",
            "Google Cloud keys",
            "cloud",
            "Credentials",
            "Fake cloud credentials",
        ),
        (
            "client-code",
            "Discord app",
            "discord",
            "Apps",
            "The file Discord starts from, which stealers rewrite",
        ),
    ];
    if let Some(b) = BAITS.iter().find(|b| b.0 == id) {
        return (b.1.to_string(), b.2, b.3, b.4);
    }
    if id.starts_with("custom-") {
        let label = name.strip_suffix(" (custom)").unwrap_or(name);
        let label = if label.is_empty() { "Your bait" } else { label };
        return (label.to_string(), "doc", "Custom", "A file you made a bait");
    }
    // guess: an unknown bait shows its name (or id), capitalised, as a file.
    let s = if name.is_empty() { id } else { name };
    let mut c = s.chars();
    let label = c
        .next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default();
    (label, "doc", "Files", "")
}

fn done_words(r: &alerts::ActionResult) -> String {
    if r.ok {
        return r.action.done(&r.detail);
    }
    let verb = match r.action.as_str() {
        "put-back" => "put back what it changed".to_string(),
        _ => r.action.verb(),
    };
    format!("Couldn't {verb}: {}", r.detail)
}

impl Source {
    /// Alert: the alert page's view of one alert (Go: (*Source).Alert).
    pub fn alert_view(&self, id: &str) -> anyhow::Result<Alert> {
        let a = load_alert(id)?;
        Ok(self.alert_of(&a))
    }

    pub fn alert_of(&self, a: &EngineAlert) -> Alert {
        let st = &self.state;
        let critical = a.tier == TIER_CRITICAL;
        let mine_frozen: Vec<_> = st.frozen.iter().filter(|f| f.alert_id == a.id).collect();
        let undo = (!a.test
            && critical
            && a.process.is_some()
            && matches!(a.kind.as_str(), "read" | "write" | "delete"))
        .then(|| AlertUndo {
            ransomware: matches!(a.kind.as_str(), "write" | "delete"),
            // guess: undo.StatusFrom isn't ported and the Rust engine can't
            // restore yet: unsupported hides the restore panel.
            supported: false,
            on: self.cfg.undo.on,
            copies: st.undo.as_ref().map_or(0, |u| u.copies.len() as i64),
            restored: a.undone,
        });
        Alert {
            schema: super::SCHEMA,
            id: a.id.clone(),
            short_id: alerts::short_id(&a.id).to_string(),
            time: a.time,
            category: category(a).into(),
            tier: a.tier.as_str().into(),
            outcome: outcome(a, st).into(),
            status: a.status.clone(),
            note: a.note.clone(),
            title: a.title.clone(),
            summary: a.summary.clone(),
            test: a.test,
            learning: a.learning,
            notice: notice(a),
            kept_running: a.verdict.keep_running,
            injectors: injector_names(a),
            injector_starters: injector_starters(a),
            other_access: other_access(a),
            browser: if a.verdict.host {
                alerts::browser_name(&a.exe_name())
            } else {
                String::new()
            },
            // guess: Verdict.onScreen/startedBy/startedWhere aren't in the
            // Rust classify yet: left empty.
            on_screen: false,
            started_by: String::new(),
            started_where: String::new(),
            frozen_now: !mine_frozen.is_empty(),
            frozen_since: mine_frozen.iter().filter_map(|f| f.since).min(),
            cut_off: st.blocked.iter().any(|b| b.alert_id == a.id),
            isolated: st.isolation.as_ref().is_some_and(|i| i.alert_id == a.id),
            instant: a.instant,
            latency_ms: a.latency_ms,
            program: a.process.as_ref().map(|p| program(a, p)),
            baits: a
                .baits
                .iter()
                .map(|b| {
                    let (label, icon, _, _) = bait_info(&b.id, &b.name);
                    BaitHit {
                        id: b.id.clone(),
                        label,
                        icon: icon.into(),
                        name: b.name.clone(),
                        path: b.path.clone(),
                        access: b.access.clone(),
                        time: b.time,
                    }
                })
                .collect(),
            reasons: a.verdict.reasons.clone(),
            did: a
                .actions
                .iter()
                .map(|r| Done {
                    action: r.action.as_str().into(),
                    ok: r.ok,
                    words: done_words(r),
                    time: r.time,
                })
                .collect(),
            buttons: buttons(a, st),
            // guess: trust.ForGood needs trust.rules (classify.Env), not in
            // the Rust engine. Decoded: false when the rules refuse, when
            // the file is too big, unknown or "not checked"; approximated as
            // "has a fingerprint to trust".
            trust_for_good: a
                .process
                .as_ref()
                .is_some_and(|p| !p.sha256.is_empty() && !p.too_big),
            checklist: if critical && !a.test && a.process.is_some() {
                checklist(a)
            } else {
                Vec::new()
            },
            todo: todo(a),
            mine: a.mine.as_ref().map(|m| Mine {
                pool: m.pool.clone(),
                wallet: m.wallet.clone(),
                agent: m.agent.clone(),
            }),
            clipper: a
                .autopsy
                .as_ref()
                .filter(|ap| a.kind == alerts::KIND_CLIPPER && !ap.attacker_wallet.is_empty())
                .map(|ap| Clipper {
                    wallet: ap.attacker_wallet.clone(),
                    note: if ap.wallet_note.is_empty() {
                        "what it swapped in for yours".into()
                    } else {
                        ap.wallet_note.clone()
                    },
                }),
            report: report(a, st),
            undo,
            absent: vec!["blockedSends".into(), "programSize".into()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Process;
    use crate::config::{BlockedProgram, FrozenProcess};

    fn open_read() -> EngineAlert {
        EngineAlert {
            id: "20260101-120000-abcd".into(),
            kind: "read".into(),
            status: "open".into(),
            process: Some(Process::default()),
            ..Default::default()
        }
    }

    #[test]
    fn ids() {
        assert!(valid_alert_id("20260101-120000-abcd"));
        assert!(!valid_alert_id("abcd"));
        assert!(!valid_alert_id("../20260101-120000-abcd"));
    }

    #[test]
    fn exists_and_loads() {
        let dir = std::env::temp_dir().join(format!("aba-alert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy().to_string();
        let a = open_read();
        std::fs::write(
            dir.join("20260101-120000-abcd.json"),
            serde_json::to_vec(&a).unwrap(),
        )
        .unwrap();
        assert!(alert_exists_in(&d, "20260101-120000-abcd"));
        assert!(!alert_exists_in(&d, "20260101-120000-beef"));
        assert_eq!(load_alert_in(&d, "20260101-120000-abcd").unwrap().id, a.id);
        assert!(
            load_alert_in(&d, "abcd")
                .unwrap_err()
                .to_string()
                .starts_with("not an alert")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn outcomes_and_buttons() {
        let mut st = config::State::default();
        let mut a = open_read();
        assert_eq!(outcome(&a, &st), "alerted");
        assert_eq!(buttons(&a, &st), ["trust"]);
        st.blocked.push(BlockedProgram {
            alert_id: a.id.clone(),
            ..Default::default()
        });
        assert_eq!(outcome(&a, &st), "cut-off");
        assert_eq!(buttons(&a, &st), ["kill", "resume", "trust"]);
        st.frozen.push(FrozenProcess {
            alert_id: a.id.clone(),
            ..Default::default()
        });
        assert_eq!(outcome(&a, &st), "frozen");
        a.note = "Killed".into();
        assert_eq!(outcome(&a, &st), "killed");
        a.status = "resolved".into();
        assert!(buttons(&a, &st).is_empty());
    }

    #[test]
    fn baits() {
        assert_eq!(bait_info("discord", "").0, "Discord login");
        assert_eq!(bait_info("custom-1", "notes (custom)").0, "notes");
        assert_eq!(bait_info("custom-1", "").0, "Your bait");
        assert_eq!(bait_info("zzz", "thing").0, "Thing");
    }
}
