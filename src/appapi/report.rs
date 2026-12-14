//! The full report of a caught program (Go: appapi.report, addressLabel,
//! entryTag, ValidWallet, and takedown.BotID / takedown.Webhook, which the
//! Rust engine doesn't have yet).

use std::sync::LazyLock;

use chrono::{DateTime, Local};
use regex::Regex;

use crate::alerts::{self, Alert};
use crate::autopsy;
use crate::config::{self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_KILL};
use crate::procinfo;

use super::report_timeline::{offset_ms, timeline};
use super::types::{
    Address, Evidence, OpenFile, Read, Report, Section, Send, Staged, StagedEntry, Takedown,
    Unpacked, Watched,
};

static WALLETS: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        Regex::new(r"^1[1-9A-HJ-NP-Za-km-z]{25,34}$").unwrap(),
        Regex::new(r"^bc1q[02-9ac-hj-np-z]{38}$").unwrap(),
        Regex::new(r"^0x[0-9a-fA-F]{40}$").unwrap(),
        Regex::new(r"^T[1-9A-HJ-NP-Za-km-z]{33}$").unwrap(),
    ]
});

/// ValidWallet: s looks like a wallet address (Bitcoin, Ethereum, Tron).
pub fn valid_wallet(s: &str) -> bool {
    WALLETS.iter().any(|r| r.is_match(s))
}

static BOT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]{5,12}):([A-Za-z0-9_-]{30,64})$").unwrap());
static HOOK_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/api/(?:v[0-9]{1,2}/)?webhooks/([0-9]{15,25})/([A-Za-z0-9_-]{20,120})$").unwrap()
});

/// takedown.BotID: the bot's number in a Telegram bot token, "" if it isn't one.
pub fn bot_id(token: &str) -> String {
    BOT.captures(token.trim())
        .map(|c| c[1].to_string())
        .unwrap_or_default()
}

/// takedown.Webhook: a Discord webhook URL's id and token.
// guess: the host list (a map in the binary) is Discord's known hosts.
pub fn webhook(raw: &str) -> Option<(String, String)> {
    let s = raw.trim();
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let host = host.rsplit('@').next()?.split(':').next()?.to_lowercase();
    if !matches!(
        host.as_str(),
        "discord.com"
            | "discordapp.com"
            | "ptb.discord.com"
            | "canary.discord.com"
            | "ptb.discordapp.com"
            | "canary.discordapp.com"
    ) {
        return None;
    }
    let path = path.split(['?', '#']).next()?;
    let c = HOOK_PATH.captures(path)?;
    Some((c[1].to_string(), c[2].to_string()))
}

fn address_label(kind: &str) -> &'static str {
    match kind {
        autopsy::KIND_URL => "Web address",
        autopsy::KIND_TELEGRAM => "Telegram bot",
        autopsy::KIND_DISCORD => "Discord webhook",
        _ => "Connection",
    }
}

/// entryTag: what a file inside a staged archive is.
pub fn entry_tag(what: &str) -> &'static str {
    if what.starts_with("a bait") {
        "bait"
    } else if what.contains("the same bytes as your real file") {
        "real-copy"
    } else if what.starts_with("named like") {
        "named-like"
    } else {
        ""
    }
}

/// When it was stopped: the first freeze, cut or kill that worked, else
/// since when it's been held frozen.
pub fn frozen_at(a: &Alert, st: &config::State) -> Option<DateTime<Local>> {
    a.actions
        .iter()
        .find(|r| {
            r.ok && r.time.is_some()
                && (r.action == ACTION_FREEZE
                    || r.action == ACTION_BLOCK_PROGRAM
                    || r.action == ACTION_KILL)
        })
        .and_then(|r| r.time)
        .or_else(|| {
            // No time on the action: when the alert went out.
            (a.did(&ACTION_FREEZE) || st.frozen.iter().any(|f| f.alert_id == a.id))
                .then_some(a.time)
                .flatten()
        })
}

/// One row per store, state and reason; why only for a store not seen.
fn watched(ap: &alerts::Autopsy) -> Vec<Watched> {
    let mut out: Vec<Watched> = Vec::new();
    for w in &ap.watched {
        let (state, why) = if w.watched {
            ("watched", String::new())
        } else if w.absent {
            ("absent", String::new())
        } else {
            ("not-seen", w.why.clone())
        };
        if out
            .iter()
            .any(|x| x.name == w.name && x.state == state && x.why == why)
        {
            continue;
        }
        out.push(Watched {
            name: w.name.clone(),
            state: state.into(),
            why,
            since: w.since,
        });
    }
    out
}

fn dir_of(p: &str) -> String {
    p.rfind(['\\', '/'])
        .map(|i| p[..i].to_string())
        .unwrap_or_default()
}

/// report: everything the autopsy found, for the report page.
pub fn report(a: &Alert, st: &config::State) -> Option<Report> {
    let ap = a.autopsy.as_ref()?;
    let base = ap.bait_at.or(a.time);
    let frozen = frozen_at(a, st);
    let tone = autopsy::tone(Some(ap));
    Some(Report {
        pending: ap.finished.is_none(),
        started: ap.started,
        finished: ap.finished,
        answer: ap.answer.clone(),
        tone: tone.into(),
        headline: ap.headline.clone(),
        summary: ap.summary.clone(),
        steps: ap.steps.clone(),
        steps_urgent: ap.answer == alerts::ANSWER_READ,
        unsure: ap.unsure.clone(),
        leads: ap.leads.clone(),
        data_left: ap.sent.clone(),
        data_left_why: ap.sent_why.clone(),
        bait_at: ap.bait_at,
        process_start: ap.process_start,
        frozen_at: frozen,
        timeline: timeline(a, frozen),
        reads: ap
            .reads
            .iter()
            .map(|r| Read {
                store: r.store.clone(),
                name: r.name.clone(),
                kind: r.kind.clone(),
                path: r.path.clone(),
                at: r.at,
                offset_ms: offset_ms(r.at, base),
                count: r.count,
                pid: r.pid,
                image: r.image.clone(),
                how: r.how.clone(),
            })
            .collect(),
        sends: ap
            .sends
            .iter()
            .map(|s| Send {
                to: s.to.clone(),
                host: s.name.clone(),
                bytes: s.bytes,
                bytes_after: s.bytes_after,
                after: s.after,
                first: s.first,
                last: s.last,
                offset_ms: offset_ms(s.first, base),
                conns: s.conns,
                lan: s.lan,
                udp: s.udp,
                pid: s.pid,
                image: s.image.clone(),
                via: s.via.clone(),
            })
            .collect(),
        addresses: ap
            .addresses
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let action = match x.kind.as_str() {
                    autopsy::KIND_TELEGRAM if !bot_id(&x.value).is_empty() => "report",
                    autopsy::KIND_DISCORD if webhook(&x.value).is_some() => "shutdown",
                    _ => "",
                };
                Address {
                    kind: x.kind.clone(),
                    label: address_label(&x.kind).into(),
                    value: x.value.clone(),
                    r#where: x.r#where.clone(),
                    shareable: autopsy::shareable(&x.kind, &x.value, &x.r#where),
                    // guess: 1-based, as `aba takedown <alert> <n>` counts.
                    n: i as i64 + 1,
                    action: action.into(),
                    takedown: a
                        .takedowns
                        .iter()
                        .find(|t| t.value == x.value)
                        .map(|t| Takedown {
                            state: t.state.clone(),
                            words: t.words.clone(),
                            time: t.time,
                            retry_at: t.retry_at,
                        }),
                }
            })
            .collect(),
        staged: ap
            .staged
            .iter()
            .map(|f| {
                let entries: Vec<StagedEntry> = f
                    .entries
                    .iter()
                    .map(|e| StagedEntry {
                        name: e.name.clone(),
                        size: e.size,
                        tag: entry_tag(&e.what).into(),
                        what: e.what.clone(),
                    })
                    .collect();
                Staged {
                    path: f.path.clone(),
                    name: procinfo::base_name(&f.path),
                    folder: dir_of(&f.path),
                    size: f.size,
                    appeared: f.appeared,
                    held_open: f.held_open,
                    what: f.what.clone(),
                    archive: f.archive.clone(),
                    baits: entries.iter().filter(|e| e.tag == "bait").count() as i64,
                    real: entries.iter().filter(|e| e.tag == "real-copy").count() as i64,
                    entries,
                    more: f.more,
                    saved: !f.saved.is_empty(),
                }
            })
            .collect(),
        unpacked: ap
            .unpacked
            .iter()
            .map(|u| Unpacked {
                dir: u.dir.clone(),
                files: u.files,
                size: u.size,
            })
            .collect(),
        watched: watched(ap),
        open_files: ap
            .open_files
            .iter()
            .map(|f| OpenFile {
                path: f.path.clone(),
                pid: f.pid,
                what: f.what.clone(),
            })
            .collect(),
        left: ap.left.clone(),
        attacker_wallet: ap.attacker_wallet.clone(),
        wallet_note: ap.wallet_note.clone(),
        evidence: Evidence {
            saved: !ap.evidence.is_empty(),
            folder: ap.evidence.clone(),
            memory_image: ap.memory_image,
            memory_scanned: ap.memory_scanned,
        },
        notes: ap.notes.clone(),
        sections: autopsy::render(a)
            .into_iter()
            .map(|s| Section {
                key: s.key,
                title: s.title,
                lines: s.lines,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallets() {
        assert!(valid_wallet("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"));
        assert!(valid_wallet(&format!("0x{}", "a".repeat(40))));
        assert!(valid_wallet(&format!("bc1q{}", "q".repeat(38))));
        assert!(valid_wallet(&format!("T{}", "A".repeat(33))));
        assert!(!valid_wallet("1BoatSLRHtKNngkdXEeobR76b53LETtpy0"));
        assert!(!valid_wallet("0x123"));
        assert!(!valid_wallet(""));
    }

    #[test]
    fn takedown_targets() {
        // Built, not written whole (see PORTING.md).
        let token = format!("{}:{}", "123456789", "A".repeat(35));
        assert_eq!(bot_id(&format!(" {token} ")), "123456789");
        assert_eq!(bot_id("12:short"), "");
        let hook = format!(
            "https://{}/api/webhooks/{}/{}",
            "discord.com",
            "1".repeat(18),
            "x".repeat(60)
        );
        assert!(webhook(&hook).is_some());
        assert!(webhook(&hook.replace("discord.com", "example.com")).is_none());
    }

    #[test]
    fn tags() {
        assert_eq!(entry_tag("a bait: Discord login"), "bait");
        assert_eq!(
            entry_tag("your Chrome's file: the same bytes as your real file"),
            "real-copy"
        );
        assert_eq!(entry_tag("named like your passwords"), "named-like");
        assert_eq!(entry_tag("something"), "");
    }
}
