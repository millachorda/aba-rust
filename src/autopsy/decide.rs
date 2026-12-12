//! Which of the three answers the autopsy gives, and in what words.
//!
//!   - It read real things: only on proof. The flight recorder saw one of its
//!     processes open a real store's file (and can name the process for
//!     certain), it has one open right now, or an archive it has open holds a
//!     byte-for-byte copy of one.
//!   - No sign it read anything real: only when every real store there is was
//!     watched the whole time the program ran, every opener could be named,
//!     nothing was dropped, and nothing points the other way. Even then it's
//!     worded as what it is: ABA didn't see it, which isn't proof it didn't.
//!   - ABA can't tell: everything else, with every reason.

use std::collections::{BTreeSet, HashSet};

use chrono::{Local, TimeDelta};

use super::decide_net::{hosts, net_check, net_neutral, net_words};
use super::{LIMITS, PC_WORD, Time};
use crate::alerts::{self, Autopsy, StoreRead, StoreWatch};
use crate::baits::{self, Store};
use crate::{netrec, recorder};

/// facts are what the answer is decided from.
#[derive(Clone, Debug, Default)]
pub(crate) struct Facts {
    pub(crate) recorder_on: bool,
    /// why it isn't on
    pub(crate) recorder_why: String,
    pub(crate) res: recorder::Answer,
    /// when the first of its processes started; None if unknown
    pub(crate) start: Option<Time>,
    pub(crate) start_why: String,
    pub(crate) bait_at: Option<Time>,
    /// real stores' files it has open now
    pub(crate) held: Vec<StoreRead>,
    /// byte-for-byte copies of real files among what it staged
    pub(crate) staged_real: Vec<StagedFact>,
    /// other things that point to a theft without proving it
    pub(crate) leads: Vec<String>,
    /// ownBusy are the stores of a genuine browser that had been running
    /// normally and is caught (see Case.running): it opens its own data all
    /// the time, so whether the code in it took that data can't be told.
    pub(crate) own_busy: Vec<Store>,

    // The network record (see decide_net.rs).
    pub(crate) net_on: bool,
    /// why it isn't on
    pub(crate) net_why: String,
    pub(crate) net: netrec::QueryResult,
    /// busy are processes of a genuine browser that had been running
    /// normally (Case.running): they send all the time.
    pub(crate) busy: BTreeSet<u32>,
    pub(crate) frozen: bool,
    pub(crate) blocked: bool,
    pub(crate) alert_id: String,
}

/// busyLine is the "can't tell" for a store its own, normally running browser
/// had open or opened.
fn busy_line(s: &Store) -> String {
    let name = s.name.strip_prefix("your ").unwrap_or(&s.name);
    format!(
        "This is the genuine {name} and it had been running normally: it opens its own passwords and cookies all the time, so ABA can't tell which of those opens were for the code that opened the fake profile. Treat what's saved in that {name} as taken."
    )
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StagedFact {
    pub(crate) path: String,
    pub(crate) store: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) what: String,
    pub(crate) held: bool,
    pub(crate) at: Option<Time>,
}

/// decide fills in the answer, the words and the lists of the autopsy.
pub(crate) fn decide(f: &Facts, a: &mut Autopsy) {
    a.process_start = f.start;
    a.bait_at = f.bait_at;

    // What it certainly read.
    let mut reads: Vec<StoreRead> = f
        .res
        .reads
        .iter()
        .map(|r| StoreRead {
            store: r.store.clone(),
            name: r.store_name.clone(),
            kind: r.kind.clone(),
            path: r.path.clone(),
            at: Some(r.first),
            count: r.count,
            pid: r.pid,
            image: r.image.clone(),
            how: if r.via.is_empty() {
                "the flight recorder saw it open it".into()
            } else {
                format!(
                    "the flight recorder saw a program it started open it ({})",
                    r.via
                )
            },
        })
        .collect();
    reads.extend(f.held.iter().cloned());
    let mut leads = Vec::new();
    for s in &f.staged_real {
        if s.held {
            reads.push(StoreRead {
                store: s.store.clone(),
                name: s.name.clone(),
                kind: s.kind.clone(),
                path: s.path.clone(),
                at: s.at,
                how: format!("a copy of it, byte for byte, is in {} it has open", s.what),
                ..Default::default()
            });
        } else {
            leads.push(format!(
                "A byte-for-byte copy of {}'s file appeared in {} at {}, while it was running. ABA can't prove it made it, but nothing else normally copies that file there.",
                s.name,
                s.path,
                clock(s.at)
            ));
        }
    }
    leads.extend(f.leads.iter().cloned());
    reads.sort_by_key(|r| r.at);
    a.reads = reads.clone();
    a.leads = leads.clone();

    // How well each store was watched.
    let mut present = 0;
    let mut watched: Vec<String> = Vec::new();
    let mut not_watched = Vec::new();
    for c in &f.res.stores {
        a.watched.push(StoreWatch {
            store: c.store.clone(),
            name: c.name.clone(),
            kind: c.kind.clone(),
            watched: c.watched,
            absent: c.absent,
            since: c.since,
            why: c.why.clone(),
        });
        if c.absent && !c.watched {
            continue;
        }
        if c.watched && c.files == 0 {
            continue; // its folder is watched, and there's nothing in it yet
        }
        present += 1;
        if c.watched {
            // two stores can share a name (the Credential Manager's two folders)
            if !watched.contains(&c.name) {
                watched.push(c.name.clone());
            }
        } else {
            not_watched.push(format!("{}: {}", c.name, c.why));
        }
    }

    // Why ABA might not be able to tell.
    let mut unsure: Vec<String> = f.own_busy.iter().map(busy_line).collect();
    if !f.recorder_on {
        let why = if f.recorder_why.is_empty() {
            "it's switched off"
        } else {
            &f.recorder_why
        };
        unsure.push(format!("The flight recorder, which notes who opens your real passwords, cookies and keys, wasn't running: {why}."));
    }
    if f.start.is_none() {
        let why = if f.start_why.is_empty() {
            "it had exited"
        } else {
            &f.start_why
        };
        unsure.push(format!(
            "ABA doesn't know when the program started ({why}), so it can't tell how far back to look."
        ));
    }
    if f.recorder_on {
        if let Some(forgot) = f.res.forgot {
            unsure.push(format!("ABA's record of opens from before {} is gone (it keeps a day's worth), and the program was already running then.", clock(Some(forgot))));
        }
        for l in &f.res.lapses {
            unsure.push(format!(
                "Opens may have been missed around {}: {}.",
                clock(Some(l.from)),
                l.why
            ));
        }
        for d in &f.res.doubts {
            unsure.push(format!(
                "{} was opened at {} by a program ABA can't pin on it for certain: {}.",
                capital(&d.store_name),
                clock(Some(d.at)),
                d.why
            ));
        }
        for n in &not_watched {
            unsure.push(format!("{}.", capital(n)));
        }
    }
    a.unsure = unsure.clone();

    let by_store = group_reads(&reads);
    let net = net_check(f, &reads, unsure.is_empty() && leads.is_empty());
    if !reads.is_empty() {
        a.answer = alerts::ANSWER_READ.into();
        let names = join_names(&store_names(&by_store));
        a.headline = match net.state {
            alerts::SENT_NOTHING => format!(
                "It opened {names}, but it was frozen before it sent anything: nothing left this {PC_WORD}. End it; you don't need to change anything."
            ),
            alerts::SENT_SOME => format!(
                "It opened {names} and then connected to {}, so assume it was sent. Act on it now.",
                hosts(&net.after)
            ),
            _ => format!("It opened {names}. Act on it now."),
        };
        for g in &by_store {
            let r = &g[0];
            let mut line = format!("{}: {} at {}", capital(&r.name), file_list(g), clock(r.at));
            let rel = rel_bait(r.at, f.bait_at);
            if !rel.is_empty() {
                line += &format!(", {rel}");
            }
            a.summary.push(format!("{line} ({}).", r.how));
            if net.state != alerts::SENT_NOTHING {
                a.steps.extend(advice(&r.store, &r.kind, &r.name));
            }
        }
        if let Some(u) = unsure.first() {
            a.summary
                .push(format!("It may have taken more than this: {}", lower(u)));
        }
        if net.state != alerts::SENT_NOTHING {
            for s in &f.own_busy {
                if idx_store(&by_store, &s.id).is_none() {
                    a.steps.extend(advice(&s.id, &s.kind, &s.name));
                }
            }
        }
        net_words(net, f, a);
    } else if !unsure.is_empty() || !leads.is_empty() {
        a.answer = alerts::ANSWER_UNKNOWN.into();
        let first = leads
            .first()
            .or(unsure.first())
            .cloned()
            .unwrap_or_default();
        match net.state {
            alerts::SENT_NOTHING => {
                a.headline = format!(
                    "ABA can't tell whether it read anything real, but nothing it ran sent anything over the network before it was frozen: nothing left this {PC_WORD}. You don't need to change anything."
                );
                a.summary.push(format!(
                    "Why ABA can't tell what it read: {}",
                    lower(&first)
                ));
            }
            alerts::SENT_SOME => {
                a.headline = format!(
                    "ABA can't tell whether it read anything real, and it connected to {} while it ran. {first}",
                    hosts(&net.after)
                );
            }
            _ => a.headline = format!("ABA can't tell whether it read anything real. {first}"),
        }
        if !watched.is_empty() && f.recorder_on {
            a.summary.push(format!(
                "It saw no open of {} by it while it ran.",
                join_names(&watched)
            ));
        }
        if net.state != alerts::SENT_NOTHING {
            a.summary
                .push("To be safe, treat what ABA couldn't see as taken:".into());
            let mut advised = HashSet::new();
            for s in &f.own_busy {
                advised.insert(s.id.clone());
                a.steps.extend(advice(&s.id, &s.kind, &s.name));
            }
            let all = !f.recorder_on
                || f.start.is_none()
                || !f.res.lapses.is_empty()
                || f.res.forgot.is_some();
            for n in unwatched_stores(&f.res.stores, &f.res.doubts, &f.staged_real, all) {
                if !advised.contains(&n.store) {
                    a.steps.extend(advice(&n.store, &n.kind, &n.name));
                }
            }
        }
        net_words(net, f, a);
    } else if present == 0 {
        a.answer = alerts::ANSWER_NO_SIGN.into();
        a.headline = format!(
            "No sign it read anything real: ABA found none of the usual places your passwords, cookies, wallets and keys are kept on this {PC_WORD}, so there was nothing of that kind to take."
        );
        a.summary.push("ABA only knows the places listed in its catalog; data kept anywhere else wasn't watched.".into());
        net_neutral(net, a);
    } else {
        a.answer = alerts::ANSWER_NO_SIGN.into();
        let since = earliest_since(&f.res.stores)
            .map(|s| format!(" (since {})", day(s)))
            .unwrap_or_default();
        a.headline = format!(
            "No sign it read anything real. ABA was watching {}{since} the whole time it ran, and saw it open none of them.",
            join_names(&watched)
        );
        a.summary
            .push(format!("That's what ABA saw, not proof: {LIMITS}"));
        net_neutral(net, a);
    }
}

/// groupReads groups reads by store, in the order of each store's first read.
fn group_reads(reads: &[StoreRead]) -> Vec<Vec<StoreRead>> {
    let mut out: Vec<Vec<StoreRead>> = Vec::new();
    for r in reads {
        match idx_store(&out, &r.store) {
            Some(i) => out[i].push(r.clone()),
            None => out.push(vec![r.clone()]),
        }
    }
    out
}

/// idxStore finds the group of reads of store id.
fn idx_store(groups: &[Vec<StoreRead>], id: &str) -> Option<usize> {
    groups.iter().position(|g| g[0].store == id)
}

fn store_names(groups: &[Vec<StoreRead>]) -> Vec<String> {
    groups.iter().map(|g| g[0].name.clone()).collect()
}

/// fileList names the files of one store that were read.
fn file_list(g: &[StoreRead]) -> String {
    let mut names: Vec<String> = Vec::new();
    for r in g {
        let n = base_name(&r.path);
        if !names.contains(&n) {
            names.push(n);
        }
    }
    names.join(", ")
}

pub(crate) fn base_name(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

/// unwatchedStores are the stores ABA couldn't vouch for. all: none of them
/// could be (no recorder, no start time…).
fn unwatched_stores(
    cov: &[recorder::Coverage],
    doubts: &[recorder::Doubt],
    staged: &[StagedFact],
    all: bool,
) -> Vec<recorder::Coverage> {
    let doubted: HashSet<&str> = doubts
        .iter()
        .map(|d| d.store.as_str())
        .chain(staged.iter().map(|s| s.store.as_str()))
        .collect();
    cov.iter()
        .filter(|c| {
            let d = doubted.contains(c.store.as_str());
            !(c.absent && !c.watched && !d) && (all || !c.watched || d)
        })
        .cloned()
        .collect()
}

fn earliest_since(cov: &[recorder::Coverage]) -> Option<Time> {
    cov.iter()
        .filter(|c| c.watched)
        .filter_map(|c| c.since)
        .min()
}

/// relBait says when at was, relative to the first bait being opened.
pub(crate) fn rel_bait(at: Option<Time>, bait: Option<Time>) -> String {
    let (Some(at), Some(bait)) = (at, bait) else {
        return String::new();
    };
    let mut d = bait - at;
    let mut word = "before";
    if d < TimeDelta::zero() {
        d = -d;
        word = "after";
    }
    format!("{} {word} it opened the bait", dur(d))
}

fn dur(d: TimeDelta) -> String {
    let secs = d.num_nanoseconds().map_or(f64::MAX, |n| n as f64 / 1e9);
    if d < TimeDelta::seconds(1) {
        format!("{} ms", d.num_milliseconds())
    } else if d < TimeDelta::minutes(1) {
        format!("{secs:.1} s")
    } else if d < TimeDelta::hours(1) {
        format!("{} min", d.num_minutes())
    } else {
        format!("{:.1} h", secs / 3600.0)
    }
}

/// The time of day. Go formats its zero time here (a network record that
/// never began); None is written as midnight.
pub(crate) fn clock(t: Option<Time>) -> String {
    t.map_or_else(|| "00:00:00".into(), |t| t.format("%H:%M:%S").to_string())
}

pub(crate) fn day(t: Time) -> String {
    if Local::now() - t < TimeDelta::hours(20) {
        t.format("%H:%M").to_string()
    } else {
        t.format("%b %-d %H:%M").to_string()
    }
}

pub(crate) fn join_names(names: &[String]) -> String {
    match names.len() {
        0 => "nothing".into(),
        1 => names[0].clone(),
        2 => format!("{} and {}", names[0], names[1]),
        n if n > 6 => format!(
            "{} and {} more places your secrets are kept",
            names[..5].join(", "),
            n - 5
        ),
        n => format!("{} and {}", names[..n - 1].join(", "), names[n - 1]),
    }
}

/// Upper-cases the first letter (Go: `strings.ToUpper(s[:1]) + s[1:]`).
pub(crate) fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Lower-cases the first letter, unless the second is a capital (an acronym).
pub(crate) fn lower(s: &str) -> String {
    let b = s.as_bytes();
    if s.is_empty() || (b.len() > 1 && b[1].is_ascii_uppercase()) {
        return s.to_string();
    }
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// advice is what to do about a store that was (or may have been) read.
fn advice(id: &str, kind: &str, name: &str) -> Vec<String> {
    let n = capital(name);
    let s = match id {
        "telegram" => format!(
            "{n}: on your phone, open Telegram > Settings > Devices and terminate all other sessions."
        ),
        "discord" => format!(
            "{n}: change your Discord password (that ends the stolen login) and check for messages sent in your name."
        ),
        "ssh" => format!(
            "{n}: remove them from every server and from GitHub, GitLab and the like, and make new ones."
        ),
        "aws" | "aws-keys" => format!("{n}: deactivate them in the AWS console and make new ones."),
        "git-credentials" => format!(
            "{n}: revoke the tokens saved in it (GitHub > Settings > Developer settings, and the like)."
        ),
        "keychain" => format!(
            "{n}: change your Mac login password, then the passwords saved in the keychain, email first."
        ),
        "keyring" => {
            format!("{n}: change your login password, then the passwords saved in it, email first.")
        }
        "credman" | "credman-local" => {
            format!("{n}: change the passwords saved in it (Control Panel > Credential Manager).")
        }
        "filezilla" => format!("{n}: change the passwords of the servers saved in it."),
        _ => match kind {
            baits::STORE_BROWSER => format!(
                "{n}: from another device, sign out of every site you're logged in to in it (\"sign out of all devices\"), then change the passwords saved in it, email first. Stolen cookies stay valid until you sign out."
            ),
            baits::STORE_WALLET => format!(
                "{n}: move the funds to a new wallet made on a clean device, now. Treat its recovery phrase as known to the thief."
            ),
            baits::STORE_SESSION => {
                format!("{n}: sign out of all devices in it and change its password.")
            }
            _ => format!("{n}: change the passwords saved in it."),
        },
    };
    vec![s]
}
