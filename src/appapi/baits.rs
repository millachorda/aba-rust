//! The `Baits` view (Go: appapi.(*Source).Baits, baitsSummary, baitInfo,
//! baitIDs, BaitExists, InCatalog, CustomBaitPath, and baits.Replantable, which
//! the public engine source doesn't have). Read from aba-app.exe 0.12.3.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use chrono::{DateTime, Local};
use regex::Regex;

use super::Source;
use super::types::{Bait, BaitFile, BaitTag, Baits, BaitsSummary, HealthItem, KindCount, Touch};
use crate::{alerts, baits, config};

/// What the window shows for a bait: its label, icon, category and one line
/// (Go: the map built by appapi's map.init.0). `order` sorts the baits.
#[derive(Clone, Debug, PartialEq)]
pub struct BaitMeta {
    pub label: String,
    pub icon: String,
    pub category: String,
    pub description: String,
    pub order: i64,
}

/// (id, label, icon, category, description, order), as aba-app.exe has them.
const BAIT_METAS: &[(&str, &str, &str, &str, &str, i64)] = &[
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

/// The order of BaitsSummary.ByKind (an unknown category goes last).
const KIND_ORDER: &[&str] = &[
    "Files",
    "Browsers",
    "Wallets",
    "Apps",
    "Credentials",
    "Custom",
];

/// Why a bait isn't planted yet (Go: picked by OS from a map[bool]string; this is Windows').
pub const WAITING_REASON: &str = "Windows hasn't let ABA make it yet. ABA plants it by itself once it may: the health check says why";

const CUSTOM_PREFIX: &str = "custom-";

fn cap_first(s: &str) -> String {
    // Byte-wise like Go's strings.ToUpper(s[:1]) + s[1:].
    match s.as_bytes().first() {
        None => String::new(),
        Some(b) if b.is_ascii() => format!("{}{}", (*b as char).to_ascii_uppercase(), &s[1..]),
        Some(_) => s.to_string(),
    }
}

/// baitInfo: the window's words for a bait, by ID (and its name in state).
pub fn bait_info(id: &str, name: &str) -> BaitMeta {
    if let Some(m) = BAIT_METAS.iter().find(|m| m.0 == id) {
        return BaitMeta {
            label: m.1.into(),
            icon: m.2.into(),
            category: m.3.into(),
            description: m.4.into(),
            order: m.5,
        };
    }
    if id.starts_with(CUSTOM_PREFIX) {
        let label = name.strip_suffix(" (custom)").unwrap_or(name);
        return BaitMeta {
            label: if label.is_empty() {
                "Your bait".into()
            } else {
                label.into()
            },
            icon: "doc".into(),
            category: "Custom".into(),
            description: "A file you made a bait".into(),
            order: 100,
        };
    }
    if let Some(sp) = baits::by_id(id) {
        return BaitMeta {
            label: cap_first(&sp.name),
            icon: "doc".into(),
            category: sp.category,
            description: sp.description,
            order: 90,
        };
    }
    BaitMeta {
        label: cap_first(if name.is_empty() { id } else { name }),
        icon: "doc".into(),
        category: "Files".into(),
        description: String::new(),
        order: 95,
    }
}

/// A bait's health as the window says it: ok, missing or error.
pub(crate) fn health_of(status: &str) -> &'static str {
    match status {
        "ok" => "ok",
        "missing" => "missing",
        _ => "error",
    }
}

impl Source {
    /// The `Baits` view (Go: appapi.(*Source).Baits).
    pub fn baits_view(&self) -> Baits {
        let st = &self.state;
        let sum = self.baits_summary();
        let mut out = Baits {
            schema: super::SCHEMA,
            total: sum.total,
            healthy: sum.healthy,
            last_check: sum.last_check,
            items: Vec::new(),
            checks: st
                .health
                .iter()
                .map(|h| HealthItem {
                    name: h.name.clone(),
                    ok: h.ok,
                    detail: h.detail.clone(),
                })
                .collect(),
            service_running: self.service_running,
            absent: vec!["heartbeatTrace".into()],
        };

        let planted: std::collections::HashSet<&str> =
            self.cfg.baits.iter().map(|b| b.id.as_str()).collect();

        let mut touches: HashMap<String, Vec<Touch>> = HashMap::new();
        for a in &self.alerts {
            let mut seen = std::collections::HashSet::new();
            for h in &a.baits {
                if !seen.insert(h.id.as_str()) {
                    continue;
                }
                touches.entry(h.id.clone()).or_default().push(Touch {
                    alert_id: a.id.clone(),
                    program: exe_name(a),
                    time: h.time,
                    outcome: self.touch_outcome(a),
                    access: h.access.clone(),
                });
            }
        }

        for id in self.bait_ids() {
            let bs = &st.baits[&id];
            let info = bait_info(&id, &bs.name);
            let mut b = Bait {
                id: id.clone(),
                label: info.label,
                icon: info.icon,
                name: bs.name.clone(),
                description: info.description,
                category: info.category,
                kind: bs.kind.clone(),
                health: health_of(&bs.status).into(),
                health_note: bs.status_note.clone(),
                custom: id.starts_with(CUSTOM_PREFIX),
                created_at: bs.created_at,
                last_check: bs.last_check,
                touched_by: touches.remove(&id).unwrap_or_default(),
                ..Default::default()
            };
            for f in &bs.files {
                b.files.push(BaitFile {
                    path: f.path.clone(),
                    tripwire: f.audit,
                    size: f.size,
                });
                b.has_text = b.has_text || !f.text.is_empty();
            }
            let why = replantable(Some(bs));
            if planted.contains(id.as_str()) {
                if why.is_empty() {
                    b.replant = true;
                } else {
                    b.replant_why = why;
                }
            } else {
                b.replant_why = "it's being taken away".into();
            }
            out.items.push(b);
        }
        out
    }

    /// Go: appapi.(*Source).baitsSummary (the home screen's bait counts).
    pub fn baits_summary(&self) -> BaitsSummary {
        let st = &self.state;
        let mut sum = BaitsSummary::default();
        let mut by_cat: BTreeMap<String, KindCount> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for id in self.bait_ids() {
            let bs = &st.baits[&id];
            let info = bait_info(&id, &bs.name);
            let health = health_of(&bs.status);
            sum.total += 1;
            let k = by_cat.entry(info.category.clone()).or_insert_with(|| {
                order.push(info.category.clone());
                KindCount {
                    category: info.category.clone(),
                    ..Default::default()
                }
            });
            k.total += 1;
            if health == "ok" {
                sum.healthy += 1;
                k.healthy += 1;
            }
            if bs.last_check.is_some()
                && (sum.last_check.is_none() || bs.last_check > sum.last_check)
            {
                sum.last_check = bs.last_check;
            }
            sum.tags.push(BaitTag {
                id: id.clone(),
                label: info.label,
                icon: info.icon,
                health: health.into(),
            });
        }
        let rank = |c: &str| {
            KIND_ORDER
                .iter()
                .position(|k| *k == c)
                .unwrap_or(KIND_ORDER.len())
        };
        order.sort_by_key(|c| rank(c)); // stable, like sort.SliceStable
        sum.by_kind = order.iter().filter_map(|c| by_cat.remove(c)).collect();
        sum
    }

    /// Go: appapi.(*Source).baitIDs: the baits not retired, in the window's order.
    pub fn bait_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .state
            .baits
            .iter()
            .filter(|(_, bs)| bs.status != "retired")
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort_by(|a, b| {
            let (x, y) = (bait_info(a, "").order, bait_info(b, "").order);
            x.cmp(&y).then_with(|| a.cmp(b))
        });
        ids
    }

    /// Go: appapi.(*Source).outcome, as Baits uses it for "touched by".
    // guess: the History/Alert views have the same function; kept private here
    // so the two ports don't clash. Merge into one when both land.
    fn touch_outcome(&self, a: &alerts::Alert) -> String {
        let st = &self.state;
        let note = a.note.to_lowercase();
        if a.status == "noted" {
            return "noted".into();
        }
        let did = |act: &str| a.actions.iter().any(|r| r.action.as_str() == act && r.ok);
        if did("kill") || note == "killed" {
            return "killed".into();
        }
        if note.contains("trusted this program") {
            return "trusted".into();
        }
        if a.status == "resolved"
            && (note.starts_with("let run again")
                || note.starts_with("you gave")
                || note.contains("said it was yours"))
        {
            return "resumed".into();
        }
        if st.frozen.iter().any(|f| f.alert_id == a.id) {
            return "frozen".into();
        }
        if a.status == "open" && st.blocked.iter().any(|b| b.alert_id == a.id) {
            return "cut-off".into();
        }
        if did("freeze") || did("block-program") || did("isolate") {
            return "stopped".into();
        }
        if a.status == "resolved" {
            return "answered".into();
        }
        "alerted".into()
    }
}

/// Go: appapi.exeName: the reader's file name.
fn exe_name(a: &alerts::Alert) -> String {
    if let Some(p) = &a.process
        && !p.image.is_empty()
    {
        return match p.image.rfind(['\\', '/']) {
            Some(i) => p.image[i + 1..].to_string(),
            None => p.image.clone(),
        };
    }
    a.exe_name()
}

/// Go: baits.Replantable: "" when a bait can be planted again with fresh
/// content, else why not (only files ABA made, as ABA left them).
pub fn replantable(b: Option<&config::BaitState>) -> String {
    let Some(b) = b else {
        return "it isn't planted".into();
    };
    if b.status == "retired" {
        return "the real app is installed where it was, so it isn't a bait any more".into();
    }
    if b.files.is_empty() {
        return "it has no files ABA made".into();
    }
    for f in &b.files {
        if !f.created {
            return format!(
                "{} is a file of yours (you made it a bait): ABA never writes over it",
                f.path
            );
        }
        let fi = match std::fs::symlink_metadata(&f.path) {
            Ok(fi) => fi,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return format!("ABA can't look at {} ({e})", f.path),
        };
        let mtime: Option<DateTime<Local>> = fi.modified().ok().map(DateTime::from);
        if !fi.file_type().is_file() || fi.len() as i64 != f.size || mtime != f.mod_time {
            return format!(
                "{} changed after ABA made it (something else may use it now): ABA leaves it as it is",
                f.path
            );
        }
    }
    String::new()
}

static BAIT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[a-z0-9][a-z0-9-]{0,63}$").expect("regex"));

/// What a bait ID looks like. (Go has no such function: BaitExists and
/// InCatalog match the regex inline.)
pub fn valid_bait_id(id: &str) -> bool {
    BAIT_ID_RE.is_match(id)
}

/// Go: appapi.BaitExists: a planted (not retired) bait with that ID.
pub fn bait_exists(id: &str) -> bool {
    if !valid_bait_id(id) {
        return false;
    }
    let Ok(st) = config::load_state() else {
        return false;
    };
    st.baits.get(id).is_some_and(|b| b.status != "retired")
}

/// Go: appapi.InCatalog.
pub fn in_catalog(id: &str) -> bool {
    baits::by_id(id).is_some() && valid_bait_id(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BaitState, State};

    fn src(st: State) -> Source {
        Source {
            version: "v0.12.3".into(),
            now: Local::now(),
            cfg: config::default(),
            state: st,
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        }
    }

    fn bait(status: &str) -> BaitState {
        BaitState {
            status: status.into(),
            ..Default::default()
        }
    }

    #[test]
    fn info_of_catalog_custom_and_unknown() {
        assert_eq!(bait_info("aws", "x").label, "AWS keys");
        let c = bait_info("custom-ab12", "notes.txt (custom)");
        assert_eq!(
            (c.label.as_str(), c.category.as_str(), c.order),
            ("notes.txt", "Custom", 100)
        );
        assert_eq!(bait_info("custom-ab12", "").label, "Your bait");
        let u = bait_info("zzz", "");
        assert_eq!(
            (u.label.as_str(), u.category.as_str(), u.order),
            ("Zzz", "Files", 95)
        );
    }

    #[test]
    fn ids_sorted_by_order_then_id_retired_dropped() {
        let mut st = State::default();
        for (id, s) in [
            ("aws", "ok"),
            ("discord", "ok"),
            ("custom-1", "ok"),
            ("exodus", "retired"),
        ] {
            st.baits.insert(id.into(), bait(s));
        }
        assert_eq!(src(st).bait_ids(), vec!["discord", "aws", "custom-1"]);
    }

    #[test]
    fn summary_groups_by_kind_order() {
        let mut st = State::default();
        st.baits.insert("aws".into(), bait("ok"));
        st.baits.insert("desktop-passwords".into(), bait("missing"));
        st.baits.insert("discord".into(), bait("ok"));
        let s = src(st).baits_summary();
        assert_eq!((s.total, s.healthy), (3, 2));
        let cats: Vec<_> = s.by_kind.iter().map(|k| k.category.as_str()).collect();
        assert_eq!(cats, vec!["Files", "Apps", "Credentials"]);
        assert_eq!(s.tags[0].id, "discord");
    }

    #[test]
    fn baits_view_replant_and_absent() {
        let mut st = State::default();
        st.baits.insert("aws".into(), bait("ok"));
        let v = src(st).baits_view();
        assert_eq!(v.items.len(), 1);
        // not in config.baits: being taken away
        assert_eq!(v.items[0].replant_why, "it's being taken away");
        assert_eq!(v.absent, vec!["heartbeatTrace"]);
        let j = serde_json::to_value(&v).unwrap();
        assert!(j["items"][0]["touchedBy"].as_array().unwrap().is_empty());
    }

    #[test]
    fn replantable_reasons() {
        assert_eq!(replantable(None), "it isn't planted");
        assert_eq!(replantable(Some(&bait("ok"))), "it has no files ABA made");
        let mut b = bait("ok");
        b.files.push(config::BaitFile {
            path: r"C:\nowhere-aba-test\x.txt".into(),
            created: true,
            ..Default::default()
        });
        assert_eq!(replantable(Some(&b)), "");
        b.files[0].created = false;
        assert!(replantable(Some(&b)).contains("is a file of yours"));
    }

    #[test]
    fn id_checks() {
        assert!(valid_bait_id("custom-1a2b"));
        assert!(!valid_bait_id("-x") && !valid_bait_id("A"));
        assert!(in_catalog("aws") && !in_catalog("nope"));
    }
}
