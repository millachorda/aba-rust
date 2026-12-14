//! Go: closed package `internal/whatsnew` (re-implemented from ABA 0.12.3's
//! aba.exe and aba-app.exe; this module is the union of both copies).
//!
//! The cards the window shows once after an update: what's new since the
//! version the user had. aba.exe marks a fresh install (`MarkFresh`: every
//! card counts as seen, the version is the base); aba-app picks the cards due
//! (`CardFor`) and records the ones the user saw (`MarkSeen`).

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

/// The biggest state file LoadAt reads.
const MAX: u64 = 0x4000;

/// Go: `whatsnew.Point`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Point {
    #[serde(rename = "icon")]
    pub icon: String,
    #[serde(rename = "title")]
    pub title: String,
    #[serde(rename = "text")]
    pub text: String,
    #[serde(rename = "screen")]
    pub screen: String,
}

/// Go: `whatsnew.Choice`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Choice {
    #[serde(rename = "id")]
    pub id: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "on")]
    pub on: bool,
}

/// Go: `whatsnew.Action`: what the card's button does.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Action {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "arg")]
    pub arg: String,
    #[serde(rename = "label")]
    pub label: String,
    #[serde(rename = "done")]
    pub done: String,
    #[serde(rename = "choices", skip_serializing_if = "Vec::is_empty", default)]
    pub choices: Vec<Choice>,
    /// The list IDs offered as choices (resolved against what's available).
    #[serde(skip)]
    choose: Vec<String>,
}

/// Go: `whatsnew.Place`: a screen of the window the card opens.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Place {
    #[serde(rename = "screen")]
    pub screen: String,
    #[serde(rename = "tab", skip_serializing_if = "String::is_empty", default)]
    pub tab: String,
    #[serde(rename = "label")]
    pub label: String,
}

/// Go: `whatsnew.Item`: one card.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Item {
    #[serde(rename = "id")]
    pub id: String,
    /// The version that brought it.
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
    #[serde(rename = "note", skip_serializing_if = "String::is_empty", default)]
    pub note: String,
    #[serde(rename = "points", skip_serializing_if = "Vec::is_empty", default)]
    pub points: Vec<Point>,
    #[serde(rename = "action", skip_serializing_if = "Option::is_none", default)]
    pub action: Option<Action>,
    #[serde(rename = "open", skip_serializing_if = "Option::is_none", default)]
    pub open: Option<Place>,
    /// When it shows: "" always, "netshield-off" / "undo-off" only while
    /// that feature is available and off.
    #[serde(skip)]
    pub when: String,
}

/// Go: `whatsnew.State`: the file (`whats-new.json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// The version installed when the file was started: cards older than
    /// it are not news.
    #[serde(rename = "base", skip_serializing_if = "String::is_empty", default)]
    pub base: String,
    #[serde(
        rename = "seen",
        default,
        deserialize_with = "crate::gojson::null_default",
        serialize_with = "crate::gojson::nil_if_empty"
    )]
    pub seen: Vec<String>,
    #[serde(rename = "at", default, with = "crate::gojson::gotime")]
    pub at: Option<DateTime<Local>>,
}

/// Go: `whatsnew.NetShieldFacts`.
#[derive(Clone, Debug, Default)]
pub struct NetShieldFacts {
    pub supported: bool,
    pub on: bool,
    pub lists: Vec<Choice>,
}

/// Go: `whatsnew.UndoFacts`.
#[derive(Clone, Debug, Default)]
pub struct UndoFacts {
    pub supported: bool,
    pub on: bool,
}

fn s(v: &str) -> String {
    v.to_string()
}

fn point(icon: &str, title: &str, text: &str, screen: &str) -> Point {
    Point {
        icon: s(icon),
        title: s(title),
        text: s(text),
        screen: s(screen),
    }
}

/// Every card, oldest first (Go: a package-level `[]Item`, the same in
/// aba.exe and aba-app.exe).
pub fn items() -> Vec<Item> {
    vec![
        Item {
            id: s("app"),
            since: s("v0.10.3"),
            icon: s("shield"),
            color: s("green"),
            kicker: s("New"),
            title: s("ABA has an app now"),
            text: s(
                "Everything ABA does, in one window: what it caught and why, your baits, and every setting. The terminal still works as before, and your settings came along.",
            ),
            points: vec![
                point(
                    "home",
                    "Home",
                    "Are you protected? The safe test is one click away.",
                    "home",
                ),
                point(
                    "history",
                    "History",
                    "Every catch, with its full report.",
                    "history",
                ),
                point(
                    "hook",
                    "Baits",
                    "The fakes ABA planted for stealers.",
                    "baits",
                ),
                point(
                    "sliders",
                    "Settings",
                    "Every setting the terminal has, and more.",
                    "settings",
                ),
            ],
            ..Default::default()
        },
        Item {
            id: s("netshield"),
            since: s("v0.10.3"),
            icon: s("netshield"),
            color: s("green"),
            kicker: s("New: NetShield"),
            title: s("Block bad sites"),
            text: s(
                "NetShield keeps every app on this PC away from sites on public block lists. If ABA ever stops, your internet works as before. It stays off unless you turn it on.",
            ),
            note: s(
                "More lists, such as telemetry, adult sites and gambling, are in Settings \u{203a} NetShield.",
            ),
            action: Some(Action {
                kind: s("netshield-list"),
                arg: s("on"),
                label: s("Turn on"),
                done: s("NetShield is on."),
                choices: Vec::new(),
                choose: vec![s("malware"), s("ads")],
            }),
            when: s("netshield-off"),
            ..Default::default()
        },
        Item {
            id: s("undo"),
            since: s("v0.10.3"),
            icon: s("history"),
            color: s("ice"),
            kicker: s("New: ransomware undo"),
            title: s("Get your files back after ransomware"),
            text: s(
                "If you turn it on, ABA has the system keep a copy of your disk every few hours. If ABA ever stops ransomware, it shows which of your files the attack changed and puts them back as they were. It's off: it uses disk space, so turn it on in Settings \u{203a} Undo if you want it.",
            ),
            note: s("Windows: at most 3% of the disk; Mac: copies kept a day."),
            open: Some(Place {
                screen: s("settings"),
                tab: s("undo"),
                label: s("Open Settings \u{203a} Undo"),
            }),
            when: s("undo-off"),
            ..Default::default()
        },
    ]
}

/// Every card's ID (Go: `whatsnew.IDs`; inlined in the binaries).
pub fn ids() -> Vec<String> {
    items().into_iter().map(|i| i.id).collect()
}

/// Go: `paths.WhatsNewFile`. shortcut: belongs in paths.rs (out of this port's scope).
pub fn whats_new_file() -> String {
    crate::paths::join(&[&crate::paths::data_dir(), "whats-new.json"])
}

/// Load reads the state (Go: `whatsnew.Load`).
pub fn load() -> State {
    load_at(&whats_new_file())
}

/// LoadAt reads the state at `path`. No file means ABA was there before
/// whats-new existed, or it's a fresh install: every card counts as seen.
/// A file that isn't plain, is too big or doesn't parse is an empty state.
/// Seen IDs of cards that no longer exist are dropped (Go: `whatsnew.LoadAt`).
pub fn load_at(path: &str) -> State {
    let m = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return State {
                seen: ids(),
                ..Default::default()
            };
        }
        Err(_) => return State::default(),
        Ok(m) => m,
    };
    if !m.is_file() || m.len() > MAX {
        return State::default();
    }
    let Ok(b) = std::fs::read(crate::paths::clean(path)) else {
        return State::default();
    };
    let Ok(mut st) = serde_json::from_slice::<State>(&b) else {
        return State::default();
    };
    st.seen = known(&st.seen);
    st
}

/// The card IDs in `ids`, in the cards' order.
fn known(ids: &[String]) -> Vec<String> {
    items()
        .into_iter()
        .map(|i| i.id)
        .filter(|id| ids.contains(id))
        .collect()
}

/// MarkFresh records a fresh install of `version` (Go: `whatsnew.MarkFresh`).
pub fn mark_fresh(version: &str) -> anyhow::Result<()> {
    mark_fresh_at(&whats_new_file(), version, Local::now())
}

/// MarkFreshAt writes a state where every card is seen and the base is
/// `version` (none if it isn't a version) (Go: `whatsnew.MarkFreshAt`).
pub fn mark_fresh_at(path: &str, version: &str, now: DateTime<Local>) -> anyhow::Result<()> {
    let base = if parse(version).is_some() {
        version.to_string()
    } else {
        String::new()
    };
    let st = State {
        base,
        seen: ids(),
        at: None,
    };
    write_at(path, st, now)
}

/// MarkSeen records that the user saw the cards `ids` (Go: `whatsnew.MarkSeen`).
pub fn mark_seen(ids: &[String]) -> anyhow::Result<()> {
    mark_seen_at(&whats_new_file(), ids, Local::now())
}

/// MarkSeenAt adds the known IDs of `ids` to the state at `path`; nothing
/// is written when nothing changes (Go: `whatsnew.MarkSeenAt`).
pub fn mark_seen_at(path: &str, ids: &[String], now: DateTime<Local>) -> anyhow::Result<()> {
    let ids = known(ids);
    if ids.is_empty() {
        return Ok(());
    }
    let mut st = load_at(path);
    let before = st.seen.len();
    for id in ids {
        if !st.seen.contains(&id) {
            st.seen.push(id);
        }
    }
    if st.seen.len() == before {
        return Ok(());
    }
    write_at(path, st, now)
}

/// Seen-all for the welcome tour's end: every card counts as seen.
pub fn seen_all() -> anyhow::Result<()> {
    mark_seen(&ids())
}

/// writeAt: compact JSON plus a newline, through a new temporary file that
/// is renamed over `path` (Go: `whatsnew.writeAt`).
fn write_at(path: &str, mut st: State, now: DateTime<Local>) -> anyhow::Result<()> {
    use std::io::Write;
    st.at = Some(now);
    let mut b = crate::gojson::marshal(&st)?.into_bytes();
    b.push(b'\n');
    let tmp = format!("{path}.tmp");
    let _ = std::fs::remove_file(&tmp);
    let res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&b));
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// CardFor is the cards the window shows now (Go: `whatsnew.CardFor`).
/// None while the welcome tour is pending.
pub fn card_for(
    version: &str,
    welcome: bool,
    ns: Option<&NetShieldFacts>,
    undo: Option<&UndoFacts>,
) -> Vec<Item> {
    card_at(&whats_new_file(), version, welcome, ns, undo, Local::now())
}

/// cardAt: the due cards; the ones that won't ever show (their feature is
/// already on, or unavailable) are marked seen right away.
fn card_at(
    path: &str,
    version: &str,
    welcome: bool,
    ns: Option<&NetShieldFacts>,
    undo: Option<&UndoFacts>,
    now: DateTime<Local>,
) -> Vec<Item> {
    if welcome {
        return Vec::new();
    }
    let st = load_at(path);
    let (due, skip) = due(version, ns, undo, &st);
    // Go ignores this error.
    let _ = mark_seen_at(path, &skip, now);
    due
}

/// Due splits the cards not yet seen that are new to this user (brought by
/// `version` or before it, and after the base version) into the ones to show
/// and the IDs of the ones that won't show (Go: `whatsnew.Due`).
pub fn due(
    version: &str,
    ns: Option<&NetShieldFacts>,
    undo: Option<&UndoFacts>,
    st: &State,
) -> (Vec<Item>, Vec<String>) {
    let mut show = Vec::new();
    let mut skip = Vec::new();
    for it in items() {
        if st.seen.contains(&it.id)
            || !reached(version, &it.since)
            || had_at_start(&st.base, &it.since)
        {
            continue;
        }
        let shows = match it.when.as_str() {
            "" => true,
            "undo-off" => undo.is_some_and(|u| u.supported && !u.on),
            "netshield-off" => ns.is_some_and(|n| n.supported && !n.on),
            // guess: an unknown condition hides the card without marking it.
            _ => continue,
        };
        if shows {
            show.push(resolve(it, ns));
        } else {
            skip.push(it.id);
        }
    }
    (show, skip)
}

/// resolve fills a card's NetShield choices with the lists this PC has, each
/// ticked (Go: `whatsnew.resolve`).
fn resolve(mut it: Item, ns: Option<&NetShieldFacts>) -> Item {
    if let Some(a) = &it.action {
        let mut a = a.clone();
        a.choices = Vec::new();
        if a.kind == "netshield-list"
            && let Some(ns) = ns
        {
            for c in &a.choose {
                if let Some(l) = ns.lists.iter().find(|l| &l.id == c) {
                    a.choices.push(Choice {
                        id: c.clone(),
                        label: l.label.clone(),
                        on: true,
                    });
                }
            }
        }
        it.action = Some(a);
    }
    it
}

/// reached: `version` is `since` or later, by numbers (a version that
/// doesn't parse counts as reached) (Go: `whatsnew.reached`).
fn reached(version: &str, since: &str) -> bool {
    match (parse(version), parse(since)) {
        (Some(v), Some(s)) => v >= s,
        _ => true,
    }
}

/// hadAtStart: the base version already had what came in `since`; a release
/// is after its prereleases (Go: `whatsnew.hadAtStart`).
fn had_at_start(base: &str, since: &str) -> bool {
    let (Some(b), Some(s)) = (parse(base), parse(since)) else {
        return false;
    };
    if b != s {
        return b > s;
    }
    let (pb, ps) = (pre_tag(base), pre_tag(since));
    if pb.is_empty() {
        return true;
    }
    if ps.is_empty() {
        return false;
    }
    pre_cmp(pb, ps) >= 0
}

/// preTag: the prerelease part of a version ("rc2" of "v1.2.3-rc2+x").
fn pre_tag(v: &str) -> &str {
    let v = v.trim();
    let v = v.split_once('+').map_or(v, |(a, _)| a);
    v.split_once('-').map_or("", |(_, t)| t)
}

/// preCmp compares prerelease tags: the same word with a number ("rc2",
/// "rc10") by the number, anything else as text.
fn pre_cmp(a: &str, b: &str) -> i32 {
    fn split(s: &str) -> (&str, Result<i64, std::num::ParseIntError>) {
        let i = s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        (&s[..i], s[i..].parse::<i64>())
    }
    let ((wa, na), (wb, nb)) = (split(a), split(b));
    if let (Ok(na), Ok(nb)) = (na, nb)
        && wa == wb
    {
        return na.cmp(&nb) as i32;
    }
    a.cmp(b) as i32
}

/// parse reads "v1.2.3" (the "v", a prerelease and build part are optional)
/// (Go: `whatsnew.parse`).
fn parse(v: &str) -> Option<[i64; 3]> {
    let v = v.trim();
    let v = v.strip_prefix('v').unwrap_or(v);
    let v = v.find(['-', '+']).map_or(v, |i| &v[..i]);
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0; 3];
    for (o, p) in out.iter_mut().zip(parts) {
        // Go's strconv.Atoi: optional sign, decimal digits.
        *o = p.parse::<i64>().ok().filter(|n| *n >= 0)?;
    }
    Some(out)
}

/// The cards for the window, as its view types: what aba-app's `Info` shows
/// (Go: main.(*API).Info builds the facts from the Settings view and calls
/// CardFor).
pub fn card(src: &crate::appapi::Source, welcome: bool) -> Vec<crate::appapi::types::WnItem> {
    let set = src.settings_view();
    let ns = NetShieldFacts {
        supported: set.net_shield.supported,
        on: set.net_shield.on,
        lists: set
            .net_shield
            .lists
            .iter()
            .map(|l| Choice {
                id: l.id.clone(),
                label: l.label.clone(),
                on: l.on,
            })
            .collect(),
    };
    let undo = UndoFacts {
        supported: set.undo.supported,
        on: set.undo.on,
    };
    card_for(&src.version, welcome, Some(&ns), Some(&undo))
        .into_iter()
        .filter_map(|i| serde_json::from_value(serde_json::to_value(i).ok()?).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse(" v0.12.3-rc1+b "), Some([0, 12, 3]));
        assert_eq!(parse("0.12"), None);
        assert_eq!(parse("v1.x.3"), None);
        assert!(reached("v0.12.3", "v0.10.3"));
        assert!(!reached("v0.10.2", "v0.10.3"));
        assert!(reached("dev", "v0.10.3"));
        assert!(had_at_start("v0.10.3", "v0.10.3"));
        assert!(!had_at_start("v0.10.3-rc1", "v0.10.3"));
        assert!(had_at_start("v0.10.3", "v0.10.3-rc1"));
        assert!(had_at_start("v0.10.3-rc10", "v0.10.3-rc2"));
        assert!(!had_at_start("v0.10.3-rc2", "v0.10.3-rc10"));
        assert!(!had_at_start("", "v0.10.3"));
        assert!(!had_at_start("v0.10.2", "v0.10.3"));
        assert_eq!(pre_tag("1.2.3-beta.1+sha"), "beta.1");
    }

    #[test]
    fn due_and_marks() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("whats-new.json");
        let p = p.to_str().unwrap();
        // No file: everything counts as seen.
        assert_eq!(load_at(p).seen, ids());
        std::fs::write(
            p,
            r#"{"base":"v0.10.2","seen":["gone"],"at":"0001-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(load_at(p).seen.is_empty());
        let ns = NetShieldFacts {
            supported: true,
            on: false,
            lists: vec![Choice {
                id: s("ads"),
                label: s("Ads"),
                on: false,
            }],
        };
        let undo = UndoFacts {
            supported: true,
            on: true,
        };
        let got = card_at(p, "v0.12.3", false, Some(&ns), Some(&undo), Local::now());
        let got_ids: Vec<_> = got.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(got_ids, ["app", "netshield"]);
        let a = got[1].action.as_ref().unwrap();
        assert_eq!(
            a.choices,
            vec![Choice {
                id: s("ads"),
                label: s("Ads"),
                on: true
            }]
        );
        // undo is on: never shown, marked seen.
        assert_eq!(load_at(p).seen, ["undo"]);
        mark_seen_at(p, &[s("netshield"), s("bogus")], Local::now()).unwrap();
        assert_eq!(load_at(p).seen, ["netshield", "undo"]);
        let text = std::fs::read_to_string(p).unwrap();
        assert!(text.starts_with(r#"{"base":"v0.10.2","seen":["undo","netshield"],"at":""#));
        assert!(text.ends_with("}\n"));
        assert!(card_at(p, "v0.12.3", true, None, None, Local::now()).is_empty());
    }

    #[test]
    fn fresh_install_sees_nothing() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("w.json");
        let p = p.to_str().unwrap();
        mark_fresh_at(p, "v0.12.3", Local::now()).unwrap();
        let st = load_at(p);
        assert_eq!((st.base.as_str(), st.seen), ("v0.12.3", ids()));
        mark_fresh_at(p, "dev", Local::now()).unwrap();
        assert_eq!(load_at(p).base, "");
        let (due, _) = due("v0.12.3", None, None, &load_at(p));
        assert!(due.is_empty());
    }
}
