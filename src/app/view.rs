//! What the window's screens say, worked out from the backend's data and
//! nothing else: the home line, a catch ("Frozen."), its full report (the
//! seconds that mattered, what to do, where it was sending), the history
//! rows and the protection level. Kept apart from the drawing so it can be
//! tested.

use chrono::{DateTime, Local};

use super::{choices, is_waiting, outcome};
use crate::alerts::{self, Alert, Process};
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE, ACTION_KILL,
    Config, State, TIER_CRITICAL,
};

/// quiet_days: whole days since the last alert that wasn't noted quietly (or
/// a test), else since ABA was installed; None when neither is known.
pub fn quiet_days(
    list: &[Alert],
    installed: Option<DateTime<Local>>,
    now: DateTime<Local>,
) -> Option<i64> {
    let last = list
        .iter()
        .filter(|a| a.status != alerts::STATUS_NOTED && !a.test)
        .filter_map(|a| a.time)
        .max()
        .or(installed)?;
    Some((now - last).num_days().max(0))
}

/// home_line: "14 baits armed. Quiet for 8 days." (the quiet part only when
/// it's known and at least a day).
pub fn home_line(armed: usize, quiet: Option<i64>) -> String {
    let baits = if armed == 1 { "bait" } else { "baits" };
    match quiet {
        Some(1) => format!("{armed} {baits} armed. Quiet for 1 day."),
        Some(d) if d > 1 => format!("{armed} {baits} armed. Quiet for {d} days."),
        _ => format!("{armed} {baits} armed."),
    }
}

/// program_line: who vouches for a program and where it ran from, in a
/// sentence or two ("Unsigned. Ran from your Downloads folder.").
pub fn program_line(p: &Process) -> String {
    let sig = &p.signature;
    let who = if sig.valid && !sig.signer.is_empty() {
        format!("Signed by {}.", sig.signer)
    } else if sig.signed && !sig.valid {
        "Its signature doesn't check out.".to_string()
    } else {
        "Unsigned.".to_string()
    };
    let img = p.image.to_lowercase().replace('/', "\\");
    let place = [
        ("\\downloads\\", "your Downloads folder"),
        ("\\appdata\\local\\temp\\", "your Temp folder"),
        ("\\desktop\\", "your Desktop"),
        ("\\documents\\", "your Documents"),
        ("\\appdata\\", "your AppData folder"),
        ("\\program files", "Program Files"),
        ("\\windows\\", "Windows' own folder"),
    ]
    .iter()
    .find(|(k, _)| img.contains(k))
    .map(|(_, v)| *v);
    match place {
        Some(w) => format!("{who} Ran from {w}."),
        None => who,
    }
}

/// held_now: what holds an alert's program right now, from what ABA did and
/// what the state says still stands (frozen, internet cut).
pub fn held_now(a: &Alert, st: Option<&State>) -> (bool, bool) {
    let frozen = match st {
        Some(s) => s.frozen.iter().any(|f| f.alert_id == a.id),
        None => a.did(&ACTION_FREEZE),
    } && !a.did(&ACTION_KILL);
    let cut = match st {
        Some(s) => s.blocked.iter().any(|b| b.alert_id == a.id),
        None => a.did(&ACTION_BLOCK_PROGRAM),
    };
    (frozen, cut)
}

/// The catch screen's headline and its two lines, in parts the window
/// emphasises (the program's name, the time it took).
#[derive(Debug, Clone, PartialEq)]
pub struct CatchText {
    pub headline: &'static str,
    pub exe: String,
    /// " opened your Discord login bait."
    pub opened: String,
    /// "ABA froze it ", "0.12 s", " later and cut its internet." (the time
    /// empty when it isn't known).
    pub how: [String; 3],
}

impl CatchText {
    pub fn plain(&self) -> String {
        format!("{}{} {}", self.exe, self.opened, self.how.concat())
    }
}

/// catch_text says what happened to a waiting alert's program, only what's
/// true: frozen, cut off, both or neither.
pub fn catch_text(a: &Alert, frozen: bool, cut: bool) -> CatchText {
    let exe = match a.exe_name() {
        e if e.is_empty() => "A program".to_string(),
        e => e,
    };
    let opened = match a.baits.first() {
        Some(b) => format!(" opened your {} bait.", b.name),
        None => format!(": {}.", a.title.trim_end_matches('.')),
    };
    let secs = if a.latency_ms > 0 {
        secs(a.latency_ms as f64 / 1000.0)
    } else {
        String::new()
    };
    let later = |s: &str| {
        if secs.is_empty() {
            s.trim_start_matches(" later").to_string()
        } else {
            s.to_string()
        }
    };
    let (headline, how) = match (frozen, cut) {
        (true, true) => (
            "Frozen.",
            [
                "ABA froze it ".into(),
                secs.clone(),
                later(" later and cut its internet."),
            ],
        ),
        (true, false) => (
            "Frozen.",
            ["ABA froze it ".into(), secs.clone(), later(" later.")],
        ),
        (false, true) => (
            "Cut off.",
            [
                "ABA cut its internet ".into(),
                secs.clone(),
                later(" later. It's still running."),
            ],
        ),
        (false, false) => (
            "Caught.",
            [
                "It's still running: ABA only alerts at this protection level.".into(),
                String::new(),
                String::new(),
            ],
        ),
    };
    let mut how = how;
    if how[1].is_empty() {
        // "ABA froze it " + "" + "." reads "ABA froze it."
        how[0] = how[0].trim_end().to_string();
    }
    CatchText {
        headline,
        exe,
        opened,
        how,
    }
}

/// secs: "0.12 s", "1.8 s", "12 s".
pub fn secs(s: f64) -> String {
    let a = s.abs();
    let n = if a < 1.0 {
        format!("{a:.2}")
    } else if a < 10.0 {
        format!("{a:.1}")
    } else {
        format!("{a:.0}")
    };
    let n = if n.contains('.') {
        n.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        n
    };
    format!("{n} s")
}

/// offset: a moment relative to the bait: "-1.8 s", "0", "+0.12 s".
pub fn offset(s: f64) -> String {
    if s.abs() < 0.005 {
        return "0".into();
    }
    format!("{}{}", if s < 0.0 { "-" } else { "+" }, secs(s))
}

/// One answer on the catch screen: what it's called, the elevated `aba`
/// command it runs, and whether it's the recommended one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub label: &'static str,
    pub hint: String,
    pub args: Vec<String>,
    pub primary: bool,
}

/// answers: the popup's answers in the window's words. A frozen program
/// always gets "Unfreeze once" (`aba resume`); "It's mine" (`aba trust`)
/// only when a safe permanent rule exists for it.
/// `mine`: `trust::rule(a)` found a safe permanent rule (for an unsigned
/// program, one pinned to its exact file), so "It's mine" can be offered.
pub fn answers(a: &Alert, mine: bool) -> Vec<Answer> {
    let cs = choices(a);
    let host = a.verdict.host || a.verdict.keep_running;
    let mut out: Vec<Answer> = cs
        .into_iter()
        .map(|c| {
            let label = match (c.args[0].as_str(), c.label) {
                ("kill", _) if host => "Kill them",
                ("kill", _) => "Kill it",
                ("resume", "Unfreeze them") => "Unfreeze once",
                ("resume", "Let it run this time") => "Unfreeze once",
                ("trust", "Always trust this program") => "It's mine",
                ("release", _) => "Restore the internet",
                (_, l) => l,
            };
            Answer {
                label,
                hint: c.hint,
                args: c.args,
                primary: c.primary,
            }
        })
        .collect();
    let frozen = a.did(&ACTION_FREEZE) && !a.did(&ACTION_KILL);
    let has = |v: &str, o: &[Answer]| o.iter().any(|x| x.args[0] == v);
    if frozen && !host && has("trust", &out) && !has("resume", &out) {
        let resume = Answer {
            label: "Unfreeze once",
            hint: "Unfreeze it and give its internet back, this time only.".into(),
            args: vec!["resume".into(), a.id.clone()],
            primary: false,
        };
        let at = out.iter().position(|x| x.args[0] == "trust").unwrap_or(0);
        out.insert(at, resume);
    }
    // The popup offers it only for signed programs; `aba trust` itself pins
    // an unsigned one to its fingerprint or command line, as upstream's app.
    if frozen && !host && mine && !out.is_empty() && !has("trust", &out) {
        out.push(Answer {
            label: "It's mine",
            hint: match a.process.as_ref() {
                Some(p) if crate::classify::script_host(&p.image) => {
                    "Unfreeze it and trust it from now on: only this exact command line."
                }
                Some(p) if !p.signature.valid => {
                    "Unfreeze it and trust it from now on: only this exact file, by its fingerprint."
                }
                _ => "Unfreeze it and trust it from now on, as signed by its publisher.",
            }
            .into(),
            args: vec!["trust".into(), a.id.clone()],
            primary: false,
        });
    }
    out
}

/// answers_hint: the line under the answers, naming only those offered.
pub fn answers_hint(list: &[Answer]) -> &'static str {
    let once = list.iter().any(|x| x.label == "Unfreeze once");
    let mine = list.iter().any(|x| x.label == "It's mine");
    match (once, mine) {
        (true, true) => {
            "\u{201c}Unfreeze once\u{201d} lets it run this one time. \u{201c}It's mine\u{201d} trusts it from now on."
        }
        (true, false) => {
            "\u{201c}Unfreeze once\u{201d} lets it run this one time. Nothing gets trusted."
        }
        (false, true) => "\u{201c}It's mine\u{201d} trusts it from now on.",
        _ => "",
    }
}

/// What kind of moment a timeline mark is (the window picks its colour and
/// icon from it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Start,
    Read,
    Sent,
    Bait,
    Frozen,
}

/// One moment of a catch, `offset` seconds from the bait being opened.
#[derive(Debug, Clone, PartialEq)]
pub struct Moment {
    pub mark: Mark,
    pub offset: f64,
    pub at: Option<DateTime<Local>>,
    pub title: String,
    pub sub: String,
}

/// What a real store's file is, in a word or two, by its name.
fn store_thing(path: &str) -> &'static str {
    let f = path.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    match f.as_str() {
        "cookies" | "cookies.sqlite" => "cookies",
        "login data" | "login data for account" | "logins.json" | "ya passman data" => {
            "saved passwords"
        }
        "local state" | "key4.db" => "password key",
        "web data" => "saved cards",
        _ => "files",
    }
}

/// How many moments between the start and the bait a timeline keeps.
const MAX_BEFORE: usize = 3;

/// timeline: the moments that mattered, oldest first: when it started (with
/// `start`), the real data it read and what it sent before the bait, the bait,
/// and the freeze. Only moments with a time; None without a bait time.
pub fn timeline(a: &Alert, start: bool) -> Vec<Moment> {
    let ap = a.autopsy.as_ref();
    let t0 = ap
        .and_then(|x| x.bait_at)
        .or_else(|| a.baits.first().and_then(|b| b.time))
        .or(a.time);
    let Some(t0) = t0 else { return Vec::new() };
    let off = |t: DateTime<Local>| (t - t0).num_milliseconds() as f64 / 1000.0;
    let mut before = Vec::new();
    if let Some(ap) = ap {
        for r in &ap.reads {
            let Some(t) = r.at else { continue };
            let name = match r.name.strip_prefix("your ") {
                Some(n) => format!("your real {n}"),
                None if r.name.is_empty() => "your real".to_string(),
                None => r.name.clone(),
            };
            before.push(Moment {
                mark: Mark::Read,
                offset: off(t),
                at: Some(t),
                title: format!("Read {name} {}", store_thing(&r.path)),
                sub: capital(store_thing(&r.path)),
            });
        }
        for s in &ap.sends {
            let Some(t) = s.first else { continue };
            let host = if !s.name.is_empty() {
                s.name.clone()
            } else if !s.to.is_empty() {
                s.to.clone()
            } else {
                "several addresses".into()
            };
            before.push(Moment {
                mark: Mark::Sent,
                offset: off(t),
                at: Some(t),
                title: format!("Sent {} to {host}", amount(s.bytes)),
                sub: s.to.clone(),
            });
        }
    }
    before.retain(|m| m.offset < 0.0);
    before.sort_by(|x, y| x.offset.total_cmp(&y.offset));
    let skip = before.len().saturating_sub(MAX_BEFORE);
    let mut out = Vec::new();
    if start
        && let Some(t) = ap.and_then(|x| x.process_start)
        && off(t) < 0.0
    {
        out.push(Moment {
            mark: Mark::Start,
            offset: off(t),
            at: Some(t),
            title: "It started".into(),
            sub: a.exe_name(),
        });
    }
    out.extend(before.into_iter().skip(skip));
    let bait = a
        .baits
        .first()
        .map_or_else(|| "a".to_string(), |b| format!("the {}", b.name));
    out.push(Moment {
        mark: Mark::Bait,
        offset: 0.0,
        at: Some(t0),
        title: format!("Opened {bait} bait"),
        sub: String::new(),
    });
    if a.did(&ACTION_FREEZE) {
        let s = a.latency_ms.max(0) as f64 / 1000.0;
        out.push(Moment {
            mark: Mark::Frozen,
            offset: s,
            at: Some(t0 + chrono::Duration::milliseconds(a.latency_ms.max(0))),
            title: "Frozen".into(),
            sub: if a.did(&ACTION_BLOCK_PROGRAM) {
                "Internet cut".into()
            } else {
                String::new()
            },
        });
    }
    out
}

/// ran_free: whole seconds from the first moment to the bait (at least 1),
/// None when nothing came before it.
pub fn ran_free(tl: &[Moment]) -> Option<i64> {
    let first = tl.first().filter(|m| m.offset < 0.0)?;
    Some((-first.offset).round().max(1.0) as i64)
}

/// span_words: "The 2 seconds that mattered".
pub fn span_title(tl: &[Moment]) -> String {
    let (Some(a), Some(b)) = (tl.first(), tl.last()) else {
        return "What happened".into();
    };
    match (b.offset - a.offset).round().max(1.0) as i64 {
        1 => "The second that mattered".into(),
        n => format!("The {n} seconds that mattered"),
    }
}

/// amount: "310 bytes", "4.2 KB", "1.3 MB".
pub fn amount(b: i64) -> String {
    match b {
        0..1000 => format!("{b} bytes"),
        1000..1_000_000 => format!("{:.1} KB", b as f64 / 1000.0),
        _ => format!("{:.1} MB", b as f64 / 1_000_000.0),
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// One thing to do after a catch: a short title, the why under it, and
/// whether it's the kill (which gets its own button).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Todo {
    pub title: String,
    pub sub: String,
    pub kill: bool,
}

/// todo: what to do now, in order: kill it while it's frozen, then the
/// autopsy's steps (or, without them, the checklist for a critical catch).
pub fn todo(a: &Alert, frozen: bool) -> Vec<Todo> {
    let mut out = Vec::new();
    if frozen && is_waiting(a) && choices(a).iter().any(|c| c.args[0] == "kill") {
        out.push(Todo {
            title: format!("Kill {}", a.exe_name()),
            sub: "It's still frozen. Killing it ends it for good and keeps the evidence.".into(),
            kill: true,
        });
    }
    let steps = match &a.autopsy {
        Some(ap) if !ap.steps.is_empty() => ap.steps.clone(),
        _ if a.tier == TIER_CRITICAL => alerts::checklist(a),
        _ => Vec::new(),
    };
    for s in steps {
        let (title, sub) = split_step(&s);
        out.push(Todo {
            title,
            sub,
            kill: false,
        });
    }
    out
}

/// split_step: a step's first sentence (or what comes before its colon) as
/// the title, the rest under it.
pub fn split_step(s: &str) -> (String, String) {
    let cut = [". ", ": "]
        .iter()
        .filter_map(|sep| s.find(sep).map(|i| (i, sep.len())))
        .min_by_key(|(i, _)| *i);
    match cut {
        Some((i, n)) if i <= 80 => {
            let title = s[..i].trim_end_matches('.').to_string();
            let rest = s[i + n..].trim();
            (title, capital(rest))
        }
        _ => (s.trim_end_matches('.').to_string(), String::new()),
    }
}

/// count_line: "Three things to do now." (or the one thing).
pub fn count_line(n: usize) -> String {
    const W: [&str; 9] = [
        "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine",
    ];
    match n {
        0 => String::new(),
        1 => "One thing to do now.".into(),
        n if n <= 9 => format!("{} things to do now.", W[n - 1]),
        n => format!("{n} things to do now."),
    }
}

/// Somewhere a caught program was sending, for the report's card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dest {
    pub title: String,
    pub sub: String,
    pub value: String,
    pub found: String,
}

/// sending: where it was sending (its webhook, bot, addresses), else the
/// addresses it was seen sending to.
pub fn sending(a: &Alert) -> Vec<Dest> {
    let Some(ap) = &a.autopsy else {
        return Vec::new();
    };
    let mut out: Vec<Dest> = ap
        .addresses
        .iter()
        .map(|x| {
            let (title, sub) = match x.kind.as_str() {
                "discord-webhook" => ("A Discord webhook", "The thief reads what arrives here."),
                "telegram-bot" => ("A Telegram bot", "The thief reads what arrives here."),
                "url" => ("A web address", "It may send what it takes here."),
                _ => ("A server", "It connected here while it ran."),
            };
            let found = match x.r#where.as_str() {
                "memory" => "Found in its memory",
                "file" => "Found in its file",
                "memory+file" => "Found in its file and memory",
                _ => "Seen on the network",
            };
            Dest {
                title: title.into(),
                sub: sub.into(),
                value: x.value.clone(),
                found: found.into(),
            }
        })
        .collect();
    if out.is_empty() {
        out = ap
            .sends
            .iter()
            .filter(|s| !s.to.is_empty() || !s.name.is_empty())
            .map(|s| Dest {
                title: if s.name.is_empty() {
                    "A server".into()
                } else {
                    s.name.clone()
                },
                sub: format!("It sent {} here.", amount(s.bytes)),
                value: if s.to.is_empty() {
                    s.name.clone()
                } else {
                    s.to.clone()
                },
                found: "Seen on the network".into(),
            })
            .collect();
    }
    out
}

/// The protection levels, left to right on the dial.
pub const LEVELS: [(&str, &str); 3] = [
    ("alert", "Alert only"),
    ("balanced", "Balanced"),
    ("strict", "Strict"),
];

/// level: where the dial points (None for a custom set of responses), the
/// level's name and what happens on a catch.
pub fn level(cfg: &Config) -> (Option<usize>, &'static str, String) {
    let i = LEVELS.iter().position(|(id, _)| *id == cfg.preset);
    let name = i.map_or("Custom", |i| LEVELS[i].1);
    let acts = cfg
        .responses
        .get(&TIER_CRITICAL)
        .cloned()
        .unwrap_or_default();
    let words: Vec<String> = acts
        .iter()
        .filter_map(|x| match x {
            x if *x == ACTION_FREEZE => Some("freeze it".to_string()),
            x if *x == ACTION_BLOCK_PROGRAM => Some("cut its internet".to_string()),
            x if *x == ACTION_KILL => Some("kill it".to_string()),
            x if *x == ACTION_ISOLATE => Some(format!("isolate the {}", crate::platform::PC)),
            x if *x == ACTION_DISABLE_ADAPTERS => Some("turn off the network".to_string()),
            _ => None,
        })
        .collect();
    let sub = if words.is_empty() {
        "On a catch: tell you, touch nothing".to_string()
    } else {
        format!("On a catch: {}", words.join(", "))
    };
    (i, name, sub)
}

/// history_line: an alert in the history, after the program's name:
/// "Password list. Looked legitimate. Noted quietly."
pub fn history_line(a: &Alert, frozen: bool) -> String {
    let what = a.baits.first().map_or_else(
        || a.title.trim_end_matches('.').to_string(),
        |b| b.name.clone(),
    );
    let how = if a.test {
        "The safe test. Nothing to do.".to_string()
    } else if a.status == alerts::STATUS_NOTED {
        "Looked legitimate. Noted quietly.".to_string()
    } else if is_waiting(a) && frozen {
        "Frozen, waiting for you.".to_string()
    } else if is_waiting(a) {
        "Waiting for you.".to_string()
    } else {
        format!("{}.", outcome(a))
    };
    format!("{what}. {how}")
}

#[cfg(test)]
#[path = "view_test.rs"]
mod tests;
