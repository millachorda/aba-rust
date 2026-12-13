//! Port-only (no Go package): what aba-app.exe, ABA's window and tray icon
//! (src/bin/aba-app), decides, kept apart from the drawing so it can be
//! tested: the one-word status, which alerts are new since the last look, the
//! `--demo` data, and where `aba.exe` is.
//!
//! Upstream ships its own closed aba-app.exe; this one is written from scratch
//! and only reads what any user may read (see `ui::load_status`).

use std::collections::HashSet;

use chrono::{DateTime, Duration, Local};

use crate::alerts::{ActionResult, Alert, Autopsy, BaitHit, Process};
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE, ACTION_KILL,
    BaitState, BlockedProgram, FrozenProcess, HealthItem, State, TIER_CRITICAL, TIER_INFO,
    UpdateStatus,
};
use crate::ui::StatusData;
use crate::{config, gofs, paths, svcctl};

mod shield;
pub use shield::{SHIELD_GREEN, shield_rgba};
pub mod view;

/// Badge is the one-word answer at the top of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Badge {
    Protected,
    /// An alert waits for the user's answer; critical turns it red.
    Review {
        critical: bool,
    },
    Attention,
    NotRunning,
    NotInstalled,
}

impl Badge {
    pub fn label(self) -> &'static str {
        match self {
            Badge::Protected => "Protected",
            Badge::Review { .. } => "Needs your decision",
            Badge::Attention => "Needs attention",
            Badge::NotRunning => "Not running",
            Badge::NotInstalled => "Not installed",
        }
    }

    /// Green, amber, red, grey.
    pub fn rgb(self) -> [u8; 3] {
        match self {
            Badge::Protected => SHIELD_GREEN,
            Badge::Review { critical: true } => [210, 60, 60],
            Badge::Review { critical: false } => [222, 150, 30],
            Badge::Attention => [222, 150, 30],
            Badge::NotRunning => [210, 60, 60],
            Badge::NotInstalled => [130, 130, 130],
        }
    }
}

/// bait_counts is (healthy, total) of the baits not retired, as the terminal
/// dashboard counts them.
pub fn bait_counts(st: Option<&State>) -> (usize, usize) {
    let Some(st) = st else { return (0, 0) };
    let live = st.baits.values().filter(|b| b.status != "retired");
    let total = live.clone().count();
    (live.filter(|b| b.status == "ok").count(), total)
}

/// incident: ABA is holding something right now (the network cut, a frozen
/// process, a program blocked).
pub fn incident(st: Option<&State>) -> bool {
    st.is_some_and(|st| st.isolation.is_some() || !st.frozen.is_empty() || !st.blocked.is_empty())
}

/// badge picks the status and the line under it, in the order the terminal
/// dashboard (`ui::render_status`) judges: a response under way, then the
/// service, then a quiet heartbeat, then the baits.
pub fn badge(d: &StatusData, now: DateTime<Local>) -> (Badge, String) {
    let svc = d.service;
    let not_installed = svc == svcctl::State::NotInstalled
        || d.err
            .as_ref()
            .is_some_and(|e| e.downcast_ref::<config::ErrNotInstalled>().is_some());
    if let Some(e) = &d.err {
        if svc == svcctl::State::Running {
            return (Badge::Attention, format!("{e:#}"));
        }
        if not_installed {
            return (
                Badge::NotInstalled,
                "ABA isn't set up on this PC yet.".into(),
            );
        }
        return (Badge::NotRunning, format!("{e:#}"));
    }
    // An alert waiting for an answer comes first: the hold it causes (a frozen
    // program) is that same alert, and the answer is what ends it.
    let (n, newest) = waiting(d);
    if n > 0 {
        // The public summary has no tiers: there, a program held frozen or
        // cut off means a serious one.
        let critical = if d.limited {
            incident(d.state.as_ref())
        } else {
            d.alerts
                .iter()
                .any(|a| is_waiting(a) && a.tier == TIER_CRITICAL)
        };
        let st = d.state.as_ref();
        let why = match newest {
            Some(a) if n == 1 => hero_line(a, st),
            Some(a) => format!("Newest: {}", hero_line(a, st)),
            None => {
                let held = match (
                    st.is_some_and(|s| !s.frozen.is_empty()),
                    st.is_some_and(|s| !s.blocked.is_empty()),
                ) {
                    (true, true) => "We froze a program and cut its internet. ",
                    (true, false) => "We froze a program. ",
                    (false, true) => "We cut a program's internet. ",
                    (false, false) => "",
                };
                format!("{held}Restart with administrator rights to see which one.")
            }
        };
        return (Badge::Review { critical }, why);
    }
    let st = d.state.as_ref();
    if incident(st) {
        return (
            Badge::Attention,
            "Responding to a threat: see what it holds below.".into(),
        );
    }
    if svc != svcctl::State::Running {
        if svc == svcctl::State::NotInstalled {
            return (
                Badge::NotInstalled,
                "The ABA service isn't installed.".into(),
            );
        }
        return (
            Badge::NotRunning,
            format!("The ABA service is {}.", svc.as_str()),
        );
    }
    if let Some(hb) = st.and_then(|s| s.heartbeat)
        && now - hb > Duration::minutes(3)
    {
        return (
            Badge::Attention,
            format!("The service is running, but quiet since {}.", ago(hb, now)),
        );
    }
    let (healthy, total) = bait_counts(st);
    if total == 0 || healthy < total {
        return (
            Badge::Attention,
            format!("{healthy} of {total} decoys in place: some are missing or changed."),
        );
    }
    (
        Badge::Protected,
        format!("{total} decoy files in place. Nothing needs your attention."),
    )
}

/// is_waiting: an alert that still needs the user's answer.
pub fn is_waiting(a: &Alert) -> bool {
    a.status == "open" && !a.test
}

/// waiting is how many alerts need an answer, and the newest of them (None
/// in limited mode, which only has the count).
pub fn waiting(d: &StatusData) -> (usize, Option<&Alert>) {
    if d.limited {
        return (d.open_count, None);
    }
    let w = d.alerts.iter().filter(|a| is_waiting(a));
    let newest = w.clone().next();
    (w.count(), newest)
}

/// review_title: the hero's headline while alerts wait (the same without
/// administrator rights: the button under it says how to decide).
pub fn review_title(n: usize) -> String {
    if n == 1 {
        "1 alert needs your decision".to_string()
    } else {
        format!("{n} alerts need your decision")
    }
}

/// outcome: what became of an alert, as far as its data says: the answer
/// given, or the plain status when it doesn't say.
pub fn outcome(a: &Alert) -> &'static str {
    if a.status != "resolved" {
        return state_word(&a.status);
    }
    match a.note.as_str() {
        "killed" => "You ended it",
        n if n.contains("internet back") => "You gave its internet back",
        n if n.contains("nothing trusted") => "You let it run once",
        "trusted" | "you trusted this program" => "Always trusted",
        _ => "Resolved",
    }
}

/// decoy_outcome: what became of a decoy an alert's program opened, in a few
/// words for the decoy's chip; only what the alert's data says.
pub fn decoy_outcome(a: &Alert) -> &'static str {
    let windows = a
        .process
        .as_ref()
        .is_some_and(|p| p.signature.valid && p.signature.signer == "Microsoft Windows");
    match a.status.as_str() {
        "open" => "opened, waiting",
        crate::alerts::STATUS_NOTED if windows => "Windows, harmless",
        crate::alerts::STATUS_NOTED => "harmless",
        _ => match outcome(a) {
            "You ended it" => "program ended",
            "You gave its internet back" | "You let it run once" => "let run once",
            "Always trusted" => "program trusted",
            _ => "resolved",
        },
    }
}

/// limited_lines: the alerts card without administrator rights, from the
/// public counts only (all alerts, and those waiting): a headline that
/// accounts for every alert the badge counts, and the line under it.
pub fn limited_lines(total: usize, open: usize) -> (String, String) {
    let it = if open == 1 { "it" } else { "them" };
    let restart = format!("Restart as administrator to see {it}.");
    let head = match (total, open) {
        (1, 0) => "Your 1 alert is answered.".to_string(),
        (t, 0) => format!("All {t} alerts are answered."),
        (1, _) => "1 alert needs your decision.".to_string(),
        (t, o) if o >= t => format!("All {t} alerts need your decision."),
        (t, 1) => format!("1 of {t} alerts needs your decision."),
        (t, o) => format!("{o} of {t} alerts need your decision."),
    };
    let other = total.saturating_sub(open);
    let sub = match (open, other) {
        (0, _) => "Restart as administrator to see them.".to_string(),
        (_, 0) => restart,
        (_, 1) => format!("{restart}\nThe other one needs nothing from you."),
        (_, n) => format!("{restart}\nThe other {n} need nothing from you."),
    };
    (head, sub)
}

/// state_word: an alert's status as the window says it.
pub fn state_word(status: &str) -> &'static str {
    match status {
        "open" => "Needs your decision",
        crate::alerts::STATUS_NOTED => "No action needed",
        _ => "Resolved",
    }
}

/// One answer the window offers for an open alert: the elevated `aba`
/// command it runs, the same one the alert popup (`notify::show_popup`) runs
/// for that answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub label: &'static str,
    pub hint: String,
    pub args: Vec<String>,
    pub primary: bool,
}

/// choices are the answers for an alert, in the popup's order; none once
/// it's answered, for a test, or when there's nothing to decide.
pub fn choices(a: &Alert) -> Vec<Choice> {
    if !is_waiting(a) {
        return vec![];
    }
    let c = |label, hint: &str, verb: &str, primary| Choice {
        label,
        hint: hint.into(),
        args: if verb == "release" {
            vec![verb.into()]
        } else {
            vec![verb.into(), a.id.clone()]
        },
        primary,
    };
    let frozen = a.did(&ACTION_FREEZE) && !a.did(&ACTION_KILL);
    let isolated = a.did(&ACTION_ISOLATE) || a.did(&ACTION_DISABLE_ADAPTERS);
    let no_program = a.process.as_ref().is_none_or(|p| p.image.is_empty());
    // `aba kill` saves the evidence and ends what's frozen; a block on the
    // program stays. `aba resume` unfreezes and unblocks, trusting nothing.
    // `aba trust` does that and adds a rule so these decoys don't alert about
    // it again (or, when no safe rule exists, only answers the alert).
    let cut = a.did(&ACTION_BLOCK_PROGRAM);
    if a.verdict.host || a.verdict.keep_running {
        // A browser going through a fake profile: never "trust it".
        if frozen {
            return vec![
                c(
                    "End them",
                    "Saves the evidence, then closes them.",
                    "kill",
                    true,
                ),
                c(
                    "Unfreeze them",
                    "Unfreeze them and give their internet back, this time only. Nothing gets trusted.",
                    "resume",
                    false,
                ),
            ];
        }
        if a.verdict.keep_running && cut {
            return vec![c(
                "Give it its internet back",
                "This time only, once you've checked its extensions. Nothing gets trusted.",
                "resume",
                false,
            )];
        }
        return vec![];
    }
    if frozen {
        let end = if cut {
            "Saves the evidence, then closes it. Its internet stays cut."
        } else {
            "Saves the evidence, then closes it."
        };
        let mine = if crate::trust::one_click(a) {
            c(
                "Always trust this program",
                "Unfreeze it, give its internet back, and stop alerting when it opens these decoys, from now on.",
                "trust",
                false,
            )
        } else {
            c(
                "Let it run this time",
                "Unfreeze it and give its internet back, this time only.",
                "resume",
                false,
            )
        };
        return vec![c("End it", end, "kill", true), mine];
    }
    if isolated {
        return vec![c(
            "Restore the internet",
            "Only if you're sure the threat is gone.",
            "release",
            false,
        )];
    }
    if a.kind == crate::alerts::KIND_DECOY_RETIRED || no_program {
        return vec![];
    }
    let (_, why) = crate::trust::rule(a);
    if why.is_empty() {
        let hint = "Stop alerting when it opens these decoys, from now on.";
        vec![c("Always trust this program", hint, "trust", false)]
    } else {
        let hint = format!("Marks this alert answered, this time only: {why}.");
        vec![c("Let it run this time", &hint, "trust", false)]
    }
}

/// reassurance: what the alert means for the real secrets, each line with
/// whether it's good news. Every bait is a fake, so what it opened is worth
/// nothing; whether it also read the real ones is the autopsy's answer, said
/// only as far as ABA knows it.
pub fn reassurance(a: &Alert) -> Vec<(bool, String)> {
    let mut v = Vec::new();
    if !a.baits.is_empty() {
        let what = if a.baits.len() == 1 {
            "What it opened is a decoy, not your real passwords."
        } else {
            "What it opened are decoys, not your real passwords."
        };
        v.push((true, what.to_string()));
    }
    let line = match a.autopsy.as_ref().map(|x| x.answer.as_str()) {
        // Real stores were watched while it ran, and it read none of them.
        Some(crate::alerts::ANSWER_NO_SIGN) => {
            (true, "No sign it opened your real ones either.".into())
        }
        Some(crate::alerts::ANSWER_READ) => (
            false,
            "It also read your real files: change the passwords the full report lists.".into(),
        ),
        _ if a.baits.is_empty() => return v,
        _ => (
            false,
            "ABA can't tell whether it also read your real passwords. If unsure, change them."
                .into(),
        ),
    };
    v.push(line);
    v
}

/// hero_line: the hero's one sentence about a waiting alert: who, what, and
/// how it's held right now (only what's still true).
pub fn hero_line(a: &Alert, st: Option<&State>) -> String {
    let who = a.exe_name();
    let who = if who.is_empty() {
        "A program".to_string()
    } else {
        who
    };
    let what = match a.baits.first() {
        Some(b) => format!("{who} opened {}, a decoy.", b.name),
        None => format!("{who}: {}.", a.title.trim_end_matches('.')),
    };
    let frozen = st.is_some_and(|s| s.frozen.iter().any(|f| f.alert_id == a.id));
    let offline = st.is_some_and(|s| s.blocked.iter().any(|b| b.alert_id == a.id));
    format!("{what}{}", held(frozen, offline))
}

/// held: " We froze it and cut its internet." or the part of it that's true.
pub fn held(frozen: bool, offline: bool) -> &'static str {
    match (frozen, offline) {
        (true, true) => " We froze it and cut its internet.",
        (true, false) => " We froze it.",
        (false, true) => " We cut its internet.",
        (false, false) => "",
    }
}

/// ago says how long ago t was, to the second while it's recent ("3 s ago").
pub fn ago(t: DateTime<Local>, now: DateTime<Local>) -> String {
    let s = (now - t).num_seconds().max(0);
    match s {
        0..10 => "Just now".into(),
        10..60 => format!("{s} sec ago"),
        60..3600 => format!("{} min ago", s / 60),
        3600..172_800 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86_400),
    }
}

/// Seen remembers what the last refresh showed, to tell which alerts are new.
#[derive(Debug, Default)]
pub struct Seen {
    primed: bool,
    limited: bool,
    ids: HashSet<String>,
    count: usize,
}

/// A notification: title and body.
pub type Note = (String, String);

impl Seen {
    /// update takes a fresh status and returns the notification for alerts that
    /// weren't there last time (None on the first look, which only sets what
    /// counts as seen). Limited (no administrator rights) only has counts.
    pub fn update(&mut self, d: &StatusData) -> Option<Note> {
        if d.err.is_some() {
            return None; // nothing read: keep the last picture
        }
        let first = !self.primed || self.limited != d.limited;
        let note = if first {
            None
        } else if d.limited {
            let n = d.alert_count.saturating_sub(self.count);
            (n > 0).then(|| {
                (
                    "ABA: new alert".to_string(),
                    format!(
                        "{} opened a decoy. Open A Better Antivirus to see what.",
                        if n == 1 {
                            "Something".to_string()
                        } else {
                            format!("{n} programs")
                        }
                    ),
                )
            })
        } else {
            let new: Vec<&Alert> = d
                .alerts
                .iter()
                .filter(|a| !self.ids.contains(&a.id))
                .collect();
            match new.as_slice() {
                [] => None,
                [a] => Some((format!("ABA: {}", a.title), one_line(a))),
                [a, ..] => Some((
                    format!("ABA: {} new alerts", new.len()),
                    format!("Newest: {}", one_line(a)),
                )),
            }
        };
        self.primed = true;
        self.limited = d.limited;
        self.ids = d.alerts.iter().map(|a| a.id.clone()).collect();
        self.count = d.alert_count;
        note
    }
}

/// one_line: "<program> read <bait>".
pub fn one_line(a: &Alert) -> String {
    match a.baits.first() {
        Some(b) => format!("{} touched {}", a.exe_name(), b.name),
        None => a.summary.clone(),
    }
}

/// find_aba is the `aba.exe` the app runs for anything that needs it: the one
/// next to the app, else the installed one, else None.
pub fn find_aba(app_dir: &str, installed: &str) -> Option<String> {
    let next = gofs::j(&[app_dir, paths::CLI_EXE]);
    [next, installed.to_string()]
        .into_iter()
        .find(|p| !p.is_empty() && std::fs::metadata(p).is_ok_and(|m| m.is_file()))
}

/// demo is what `aba-app --demo` shows, made up after the screenshots the
/// window follows: 14 baits, two quiet notes from Windows' own programs and
/// (unless `quiet`) a catch less than a minute old, frozen and cut off, with
/// its full report. `quiet` has that catch eight days back, answered. Limited
/// is the same PC as a non-administrator sees it. Nothing is read.
pub fn demo(limited: bool, quiet: bool, now: DateTime<Local>) -> StatusData {
    let ago_s = |s: i64| Some(now - Duration::seconds(s));
    let mut st = State {
        heartbeat: ago_s(3),
        service_version: "v0.1.0".into(),
        update: Some(UpdateStatus {
            last_check: ago_s(3600),
            latest: "v0.1.0".into(),
            ..Default::default()
        }),
        health: vec![
            item("Event log", true, "file auditing on, events arriving"),
            item("Instant freeze", true, "watching 14 baits"),
            item("Network guard", true, "ready"),
        ],
        ..Default::default()
    };
    let names = [
        ("Password list", "file", r"Desktop\passwords.txt"),
        ("SSH keys", "keys", r".ssh\id_ed25519"),
        (
            "Telegram session",
            "session",
            r"AppData\Roaming\Telegram Desktop\tdata",
        ),
        (
            "MetaMask wallet",
            "wallet",
            r"AppData\Local\Demo Browser\MetaMask",
        ),
        (
            "Chrome passwords",
            "browser",
            r"AppData\Local\Google\Chrome\User Data\Profile 23",
        ),
        (
            "Discord login",
            "session",
            r"AppData\Roaming\discord\Local Storage",
        ),
        (
            "Exodus wallet",
            "wallet",
            r"AppData\Roaming\Exodus\exodus.wallet",
        ),
        (
            "Firefox logins",
            "browser",
            r"AppData\Roaming\Mozilla\Firefox\Profiles\x1.demo",
        ),
        (
            "Edge cookies",
            "browser",
            r"AppData\Local\Microsoft\Edge\User Data\Profile 9",
        ),
        ("Recovery phrase", "file", r"Documents\recovery phrase.txt"),
        (
            "FileZilla sites",
            "app",
            r"AppData\Roaming\FileZilla\sitemanager.xml",
        ),
        ("Steam login", "session", r"AppData\Local\Demo Steam\config"),
        ("Cloud keys", "keys", r".aws\credentials"),
        ("Git passwords", "keys", r".git-credentials"),
    ];
    for (i, (n, kind, path)) in names.iter().enumerate() {
        st.baits.insert(
            format!("bait-{i:02}"),
            BaitState {
                id: format!("bait-{i:02}"),
                name: (*n).into(),
                kind: (*kind).into(),
                status: "ok".into(),
                files: vec![config::BaitFile {
                    path: format!(r"C:\Users\demo\{path}"),
                    ..Default::default()
                }],
                created_at: ago_s(86_400 * 30),
                // Checked one by one, a few minutes apart.
                last_check: ago_s(40 + 97 * i as i64 % 900),
                ..Default::default()
            },
        );
    }
    let mut cfg = config::default();
    cfg.clipboard_bait = true;
    cfg.miner_trap = true;
    cfg.installed_at = ago_s(86_400 * 30);
    cfg.ignore = vec![
        config::IgnoreRule {
            path: r"C:\Program Files\Demo Backup\backup.exe".into(),
            signer: "Demo Backup Ltd".into(),
            note: "trusted from an alert".into(),
            ..Default::default()
        },
        config::IgnoreRule {
            path: r"C:\Users\demo\AppData\Local\Programs\Demo Notes\notes.exe".into(),
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            baits: vec!["bait-00".into()],
            ..Default::default()
        },
    ];
    let mut d = StatusData {
        at: Some(now),
        service: svcctl::State::Running,
        cfg: Some(cfg),
        ..Default::default()
    };
    let alert = |id: &str, secs: i64, tier: &config::Tier, exe: &str, dir: &str, bait: &str| {
        let t = now - Duration::seconds(secs);
        Alert {
            id: format!("20261213-{id}"),
            time: Some(t),
            kind: crate::alerts::KIND_READ.into(),
            tier: tier.clone(),
            title: format!("{exe} opened a bait"),
            summary: format!("{exe} opened {bait}, a decoy."),
            status: "open".into(),
            baits: vec![BaitHit {
                name: bait.into(),
                path: format!(r"C:\Users\demo\AppData\Roaming\Demo\{bait}"),
                access: "read".into(),
                time: Some(t),
                ..Default::default()
            }],
            process: Some(Process {
                pid: 4242 + (secs % 1000) as u32,
                image: format!(r"{dir}\{exe}"),
                ..Default::default()
            }),
            ..Default::default()
        }
    };
    let caught_at = if quiet { 86_400 * 8 + 3600 } else { 53 };
    let mut a = alert(
        "a1b2c3",
        caught_at,
        &TIER_CRITICAL,
        "NitroGen-Free.exe",
        r"C:\Users\demo\Downloads",
        "Discord login",
    );
    a.actions = vec![
        ActionResult {
            action: ACTION_FREEZE,
            ok: true,
            ..Default::default()
        },
        ActionResult {
            action: ACTION_BLOCK_PROGRAM,
            ok: true,
            ..Default::default()
        },
    ];
    a.latency_ms = 120;
    a.instant = true;
    if let Some(p) = a.process.as_mut() {
        // A made-up fingerprint, so "It's mine" can pin this exact file.
        p.sha256 = "9f2c4e7a1b3d5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4".into();
    }
    a.verdict.reasons = vec![
        "Not signed by anyone, and started from your Downloads folder.".into(),
        "Read a browser's real cookies, which only that browser does.".into(),
    ];
    let t0 = a.time.unwrap_or(now);
    let at = |ms: i64| Some(t0 + Duration::milliseconds(ms));
    a.autopsy = Some(Autopsy {
        answer: crate::alerts::ANSWER_READ.into(),
        sent: crate::alerts::SENT_NOTHING.into(),
        headline: "It opened your real Chrome cookies, but nothing left this PC.".into(),
        summary: vec![
            "It looked up where you are (ip-api.com) before it opened anything of yours, and sent nothing after."
                .into(),
        ],
        steps: vec![
            "Sign out of every site in Chrome. Stolen cookies let someone be you without a password. Signing out makes them useless.".into(),
            "Change the passwords saved in Chrome, from another device. Email first: it resets everything else.".into(),
        ],
        process_start: at(-2100),
        bait_at: at(0),
        reads: vec![crate::alerts::StoreRead {
            store: "chrome".into(),
            name: "your Chrome".into(),
            kind: "browser".into(),
            path: r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies"
                .into(),
            at: at(-1800),
            count: 1,
            how: "the flight recorder saw it open it".into(),
            ..Default::default()
        }],
        sends: vec![crate::alerts::NetSend {
            to: "208.95.112.1:80".into(),
            name: "ip-api.com".into(),
            first: at(-1600),
            last: at(-1600),
            bytes: 310,
            conns: 1,
            ..Default::default()
        }],
        // Made up and plainly so: no real webhook has this form.
        addresses: vec![crate::alerts::Address {
            kind: "discord-webhook".into(),
            value: format!(
                "https://{}/api/{}/{}/EXAMPLE-not-real",
                "discord.com", "webhooks", "1180000000000000000"
            ),
            r#where: "memory".into(),
        }],
        ..Default::default()
    });
    if quiet {
        a.status = "resolved".into();
        a.note = "killed".into();
        a.actions.push(ActionResult {
            action: ACTION_KILL,
            ok: true,
            ..Default::default()
        });
    } else {
        st.frozen = vec![FrozenProcess {
            pid: a.process.as_ref().map_or(0, |p| p.pid),
            image: a
                .process
                .as_ref()
                .map_or_else(String::new, |p| p.image.clone()),
            alert_id: a.id.clone(),
            since: a.time,
            ..Default::default()
        }];
        st.blocked = vec![BlockedProgram {
            path: st.frozen[0].image.clone(),
            alert_id: a.id.clone(),
            since: a.time,
        }];
    }
    let mut b = alert(
        "d4e5f6",
        86_400 * 2 + 600,
        &TIER_INFO,
        "SearchProtocolHost.exe",
        r"C:\Windows\System32",
        "Password list",
    );
    let mut c = alert(
        "0a9b8c",
        86_400 * 5 + 900,
        &TIER_INFO,
        "MsMpEng.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2",
        "Recovery phrase",
    );
    // Windows' own programs, signed by Microsoft: noted quietly.
    for x in [&mut b, &mut c] {
        x.status = crate::alerts::STATUS_NOTED.into();
        if let Some(pr) = x.process.as_mut() {
            pr.signature.signed = true;
            pr.signature.valid = true;
            pr.signature.signer = "Microsoft Windows".into();
        }
    }
    d.alerts = if quiet { vec![b, c, a] } else { vec![a, b, c] };
    if limited {
        // What a non-administrator gets: the same PC boiled down to the
        // public summary (counts, no names), read the way `ui::load_status`
        // reads it.
        let (healthy, total) = bait_counts(Some(&st));
        let public = config::Public {
            version: st.service_version.clone(),
            heartbeat: st.heartbeat,
            health: st.health.clone(),
            baits: total,
            baits_healthy: healthy,
            auto_update: true,
            update: st.update.clone(),
            isolated_since: None,
            frozen: st.frozen.len(),
            blocked: st.blocked.len(),
            alerts: d.alerts.len(),
            open_alerts: d.alerts.iter().filter(|a| is_waiting(a)).count(),
            ..Default::default()
        };
        let (cfg, view) = public.view();
        d.cfg = Some(cfg);
        d.state = Some(view);
        d.limited = true;
        d.alert_count = public.alerts;
        d.open_count = public.open_alerts;
        d.alerts.clear();
        return d;
    }
    d.state = Some(st);
    d
}

fn item(name: &str, ok: bool, detail: &str) -> HealthItem {
    HealthItem {
        name: name.into(),
        ok,
        detail: detail.into(),
    }
}

/// Tier colours for the alert list (critical red, suspicious amber, info blue).
pub fn tier_rgb(t: &config::Tier) -> [u8; 3] {
    match t.as_str() {
        "critical" => [210, 60, 60],
        "warn" => [222, 150, 30],
        _ => [80, 140, 210],
    }
}

/// tier_word: what the list calls a tier.
pub fn tier_word(t: &config::Tier) -> &'static str {
    match t.as_str() {
        "critical" => "Critical",
        "warn" => "Suspicious",
        "info" => "Info",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests;
