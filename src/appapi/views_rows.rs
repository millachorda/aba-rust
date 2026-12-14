//! An alert as one line of the window (Go: appapi.row, rowLine, outcome,
//! exeName, baitInfo, and alerts.Answers, which the window uses to know if an
//! alert still waits for an answer). Shared by Snapshot, History and the touch
//! chart.

use super::Source;
use super::types::AlertRow;
use crate::alerts::{self, Alert};
use crate::config::State;

/// What the window knows about a bait (Go: appapi.baitInfo's result).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BaitInfo {
    pub label: String,
    pub icon: String,
    pub group: String,
    pub says: String,
    pub rank: i64,
}

/// The window's own words for each bait in the catalog (Go: appapi's map
/// literal, map.init.0): id, label, icon, group, says, rank.
const BAITS: &[(&str, &str, &str, &str, &str, i64)] = &[
    (
        "discord",
        "Discord login",
        "discord",
        "Apps",
        "Fake token, next to the real one",
        0,
    ),
    (
        "chrome-profile",
        "Chrome passwords",
        "chrome",
        "Browsers",
        "A fake profile inside your Chrome",
        1,
    ),
    (
        "metamask",
        "MetaMask wallet",
        "wallet",
        "Wallets",
        "The wallet stealers want most, in a fake browser",
        2,
    ),
    (
        "ssh-backup",
        "SSH keys",
        "key",
        "Credentials",
        "An old key backup in your .ssh folder",
        3,
    ),
    (
        "ssh-key",
        "SSH keys",
        "key",
        "Credentials",
        "A key in your .ssh folder",
        3,
    ),
    (
        "telegram",
        "Telegram session",
        "telegram",
        "Apps",
        "A logged-in session, as stealers want it",
        4,
    ),
    (
        "desktop-passwords",
        "Password list",
        "doc",
        "Files",
        "A password list on your Desktop",
        5,
    ),
    (
        "edge-profile",
        "Edge profile",
        "globe",
        "Browsers",
        "A fake profile inside your Edge",
        6,
    ),
    (
        "exodus",
        "Exodus wallet",
        "wallet",
        "Wallets",
        "A fake Exodus wallet",
        7,
    ),
    (
        "aws",
        "AWS keys",
        "cloud",
        "Credentials",
        "Cloud keys that tell on whoever uses them",
        8,
    ),
    (
        "seed-phrase",
        "Recovery phrase",
        "grid",
        "Files",
        "A wallet recovery phrase in Documents",
        9,
    ),
    (
        "brave",
        "Brave profile",
        "globe",
        "Browsers",
        "Fake saved passwords and cookies",
        10,
    ),
    (
        "electrum",
        "Electrum wallet",
        "wallet",
        "Wallets",
        "A fake Electrum wallet",
        11,
    ),
    (
        "backup-codes",
        "2FA backup codes",
        "hashi",
        "Files",
        "Backup codes in Documents",
        12,
    ),
    (
        "opera",
        "Opera profile",
        "globe",
        "Browsers",
        "Fake saved passwords and cookies",
        13,
    ),
    (
        "documents-passwords",
        "Passwords in Documents",
        "doc",
        "Files",
        "A password list in Documents",
        14,
    ),
    (
        "home-passwords",
        "Passwords in your folder",
        "doc",
        "Files",
        "A password list in your home folder",
        15,
    ),
    (
        "keepass",
        "KeePass database",
        "vault",
        "Files",
        "A password database stealers crack offline",
        16,
    ),
    (
        "atomic",
        "Atomic wallet",
        "wallet",
        "Wallets",
        "A fake Atomic wallet",
        17,
    ),
    (
        "vivaldi",
        "Vivaldi profile",
        "globe",
        "Browsers",
        "Fake saved passwords and cookies",
        18,
    ),
    (
        "yandex",
        "Yandex profile",
        "globe",
        "Browsers",
        "Fake saved passwords",
        19,
    ),
    (
        "firefox",
        "Firefox profile",
        "firefox",
        "Browsers",
        "Fake saved logins",
        20,
    ),
    (
        "filezilla",
        "FileZilla servers",
        "server",
        "Apps",
        "Fake saved server logins",
        21,
    ),
    (
        "git-credentials",
        "Git passwords",
        "git",
        "Credentials",
        "Saved git passwords",
        22,
    ),
    (
        "gcloud",
        "Google Cloud keys",
        "cloud",
        "Credentials",
        "Fake cloud credentials",
        23,
    ),
    (
        "client-code",
        "Discord app",
        "discord",
        "Apps",
        "The file Discord starts from, which stealers rewrite",
        24,
    ),
];

fn info(label: String, icon: &str, group: &str, says: &str, rank: i64) -> BaitInfo {
    BaitInfo {
        label,
        icon: icon.into(),
        group: group.into(),
        says: says.into(),
        rank,
    }
}

/// Go's `strings.ToUpper(s[:1]) + s[1:]`.
fn capitalize(s: &str) -> String {
    let Some(&b) = s.as_bytes().first() else {
        return String::new();
    };
    format!("{}{}", (b as char).to_ascii_uppercase(), &s[1..])
}

/// baitInfo: how the window names bait `id` (its `name` is what the alert or
/// state called it).
pub(crate) fn bait_info(id: &str, name: &str) -> BaitInfo {
    if let Some(&(_, label, icon, group, says, rank)) = BAITS.iter().find(|b| b.0 == id) {
        return info(label.into(), icon, group, says, rank);
    }
    if id.starts_with("custom-") {
        let label = name.strip_suffix(" (custom)").unwrap_or(name);
        let label = if label.is_empty() { "Your bait" } else { label };
        return info(label.into(), "doc", "Custom", "A file you made a bait", 100);
    }
    if let Some(spec) = crate::baits::by_id(id) {
        return info(
            capitalize(&spec.name),
            "doc",
            &spec.category,
            &spec.description,
            90,
        );
    }
    let label = if name.is_empty() { id } else { name };
    info(capitalize(label), "doc", "Files", "", 95)
}

/// Go's `s[strings.LastIndexAny(s, `\/`)+1:]`.
pub(crate) fn after_slash(s: &str) -> &str {
    match s.rfind(['\\', '/']) {
        Some(i) => &s[i + 1..],
        None => s,
    }
}

/// exeName: the program's file name, or what alerts calls it when there's none.
pub(crate) fn exe_name(a: &Alert) -> String {
    match &a.process {
        Some(p) if !p.image.is_empty() => after_slash(&p.image).to_string(),
        _ => a.exe_name(),
    }
}

fn did_ok(a: &Alert, action: &str) -> bool {
    a.actions
        .iter()
        .any(|r| r.action.as_str() == action && r.ok)
}

/// caught: whether an outcome counts as a catch (Snapshot's last catch,
/// History's caught count, the touch chart's catches).
pub(crate) fn caught(outcome: &str, tier: &str) -> bool {
    match outcome {
        "frozen" | "killed" | "cut-off" | "stopped" => true,
        "noted" | "trusted" => false,
        _ => tier == "critical",
    }
}

impl Source {
    /// outcome: what came of an alert, in one word.
    pub(crate) fn outcome(&self, a: &Alert) -> String {
        let st = &self.state;
        let note = a.note.to_lowercase();
        let word = if a.status == alerts::STATUS_NOTED {
            "noted"
        } else if did_ok(a, "kill") || note == "killed" {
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
        } else if did_ok(a, "freeze") || did_ok(a, "block-program") || did_ok(a, "isolate") {
            "stopped"
        } else if a.status == "resolved" {
            "answered"
        } else {
            "alerted"
        };
        word.to_string()
    }

    /// row: an alert as a line of the history (and of the home screen).
    pub(crate) fn row(&self, a: &Alert) -> AlertRow {
        let short_id = match a.id.rfind('-') {
            Some(i) if i > 0 => &a.id[i + 1..],
            _ => a.id.as_str(),
        };
        let kind = a.kind.as_str();
        let category = if a.test {
            "test"
        } else {
            match kind {
                "miner" | "clipper" | "tamper" | "defender" => kind,
                "read" | "write" | "delete" | "password" | "elevate" if a.process.is_some() => {
                    "stealer"
                }
                _ => "bait",
            }
        };
        let notice = !a.test && a.process.is_none() && kind != "miner" && kind != "clipper";
        let mut r = AlertRow {
            id: a.id.clone(),
            short_id: short_id.to_string(),
            time: a.time,
            category: category.into(),
            tier: a.tier.as_str().into(),
            outcome: self.outcome(a),
            title: a.title.clone(),
            test: a.test,
            notice,
            ..Default::default()
        };
        if a.process.is_some() {
            r.program = exe_name(a);
        }
        if let Some(b) = a.baits.first() {
            r.bait = bait_info(&b.id, &b.name).label;
            r.access = b.access.clone();
        }
        r.line = row_line(a, &r);
        r.icon = if a.test {
            "test"
        } else if r.outcome == "trusted" {
            "trusted"
        } else if r.outcome == "noted" {
            "quiet"
        } else {
            match r.category.as_str() {
                "miner" | "clipper" | "stealer" => category,
                "defender" if a.process.is_some() => "stealer",
                _ => "system",
            }
        }
        .into();
        r
    }
}

/// rowLine: the row's sentence under the program's name.
pub(crate) fn row_line(a: &Alert, r: &AlertRow) -> String {
    if a.test {
        return "The safe test. Everything worked.".into();
    }
    let (cat, out) = (r.category.as_str(), r.outcome.as_str());
    match cat {
        "miner" => return "Hidden miner. Walked into the fake pool.".into(),
        "clipper" => return "Clipper. Swapped an address you copied.".into(),
        "defender" if out != "trusted" && out != "noted" => {
            return if did_ok(a, "put-back") {
                "Blinded Defender. Put back.".into()
            } else {
                "Changed Defender's or a browser's protection.".into()
            };
        }
        _ => {}
    }
    if out == "noted" {
        return "Looked legitimate. Noted quietly.".into();
    }
    if out == "trusted" {
        return if r.bait.is_empty() {
            "Yours.".into()
        } else {
            format!("Yours. It read the {} bait.", r.bait)
        };
    }
    if cat == "stealer" {
        let verb = match a.baits.first().map(|b| b.access.as_str()) {
            Some("write") => "Changed",
            Some("delete") => "Deleted",
            _ => "Opened",
        };
        let what = if r.bait.is_empty() {
            "a bait".to_string()
        } else {
            format!("the {} bait", r.bait)
        };
        return if a.tier.as_str() == "critical" {
            format!("Stealer. {verb} {what}.")
        } else {
            format!("{verb} {what}.")
        };
    }
    if a.summary.is_empty() {
        a.title.clone()
    } else {
        a.summary.clone()
    }
}

/// alerts.Answers: the answers an open alert still waits for ("kill",
/// "resume", "trust", "release"). None means nothing waits.
pub(crate) fn answers(a: &Alert, st: &State) -> Vec<&'static str> {
    let Some(p) = a.process.as_ref().filter(|_| a.status == "open" && !a.test) else {
        return Vec::new();
    };
    let frozen = st.frozen.iter().any(|f| f.alert_id == a.id);
    let held = frozen || st.blocked.iter().any(|b| b.alert_id == a.id);
    let isolated = st.isolation.as_ref().is_some_and(|i| i.alert_id == a.id);
    let mut out = Vec::new();
    if a.verdict.keep_running {
        if frozen {
            out.push("kill");
        }
        if held {
            out.push("resume");
        }
    } else if a.verdict.host || matches!(a.kind.as_str(), "miner" | "password" | "elevate") {
        if held {
            out.extend(["kill", "resume"]);
        }
    } else if matches!(
        a.kind.as_str(),
        "read" | "clipper" | "write" | "delete" | "defender"
    ) && !p.image.is_empty()
    {
        if held {
            out.extend(["kill", "resume"]);
        }
        out.push("trust");
    }
    if isolated {
        out.push("release");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bait_info_falls_back() {
        assert_eq!(bait_info("discord", "x").label, "Discord login");
        assert_eq!(
            bait_info("custom-1a", "notes.txt (custom)").label,
            "notes.txt"
        );
        assert_eq!(bait_info("custom-1a", "").label, "Your bait");
        let i = bait_info("nope", "zz top");
        assert_eq!(
            (i.label.as_str(), i.group.as_str(), i.rank),
            ("Zz top", "Files", 95)
        );
    }

    #[test]
    fn caught_words() {
        assert!(caught("frozen", "info"));
        assert!(!caught("trusted", "critical"));
        assert!(caught("alerted", "critical"));
        assert!(!caught("alerted", "warn"));
    }
}
