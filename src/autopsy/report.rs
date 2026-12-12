//! The report in words: the short form for a notification, the full form
//! for `aba autopsy` and the full report page (module report), which both
//! show exactly these sections.

use std::sync::LazyLock;

use regex::Regex;

use super::decide::{base_name, clock, day, lower, rel_bait};
use super::decide_net::{amount, host_of};
use super::patterns::{KIND_DISCORD, KIND_TELEGRAM, KIND_URL, shareable};
use super::{ADMIN_WHERE, PC_WORD, VOUCH_WORD};
use crate::alerts::{self, Alert, Autopsy};
use crate::origin;

/// Short is the autopsy's answer in a sentence or two, for a notification.
pub fn short(ap: Option<&Autopsy>) -> String {
    let Some(ap) = ap else {
        return String::new();
    };
    let mut s = ap.headline.clone();
    if ap.answer == alerts::ANSWER_READ
        && let Some(first) = ap.steps.first()
    {
        s += &format!(" First: {first}");
    }
    s
}

/// Tone is how the answer should look: "bad" (it read your data and may
/// have sent it), "warn" (it read your data but nothing left, or ABA can't
/// tell) or "good" (no sign it read anything of yours).
pub fn tone(ap: Option<&Autopsy>) -> &'static str {
    match ap {
        None => "",
        Some(ap) if ap.answer == alerts::ANSWER_READ && ap.sent != alerts::SENT_NOTHING => "bad",
        Some(ap) if ap.answer == alerts::ANSWER_NO_SIGN => "good",
        Some(_) => "warn",
    }
}

// What each section of the report is (Section.key), for the page that lays
// them out.
/// the headline, then the lines that explain it
pub const SEC_ANSWER: &str = "answer";
/// what to do now
pub const SEC_STEPS: &str = "steps";
/// why ABA can't be sure
pub const SEC_UNSURE: &str = "unsure";
/// things that point to a theft without proving it
pub const SEC_LEADS: &str = "leads";
/// what left the PC
pub const SEC_SENT: &str = "sent";
/// the real data it opened
pub const SEC_READS: &str = "reads";
/// what ABA was watching
pub const SEC_WATCHED: &str = "watched";
/// files it has open
pub const SEC_OPEN: &str = "open";
/// files that appeared while it ran
pub const SEC_STAGED: &str = "staged";
/// what will start it again
pub const SEC_LEFT: &str = "left";
/// where it was sending: its webhook, bot, addresses
pub const SEC_ADDRESSES: &str = "addresses";
/// the program itself
pub const SEC_PROGRAM: &str = "program";
/// what ABA did, and what's left to do
pub const SEC_DID: &str = "did";
/// where the evidence is
pub const SEC_EVIDENCE: &str = "evidence";
/// what couldn't be looked at
pub const SEC_NOTES: &str = "notes";

/// Section is one part of the report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    /// one of the SEC_* constants
    pub key: String,
    pub title: String,
    pub lines: Vec<String>,
}

// How much of the long lists the report shows.
/// archive entries that are none of yours, per archive
pub(crate) const MAX_PLAIN_ENTRIES: i64 = 20;
/// web addresses found only in its memory
pub(crate) const MAX_UNSURE_URLS: usize = 8;

/// Render is the full report, as plain text lines (the CLI styles them).
pub fn render(a: &Alert) -> Vec<Section> {
    let Some(ap) = &a.autopsy else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |key: &str, title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out.push(Section {
                key: key.into(),
                title: title.into(),
                lines,
            });
        }
    };
    let mut answer = vec![ap.headline.clone()];
    answer.extend(ap.summary.iter().cloned());
    add(SEC_ANSWER, "Answer", answer);
    if !ap.steps.is_empty() {
        let steps = ap
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| format!("{}. {s}", i + 1))
            .collect();
        let title = if ap.answer != alerts::ANSWER_READ {
            "To be safe"
        } else {
            "Do this now, from another device"
        };
        add(SEC_STEPS, title, steps);
    }
    add(SEC_UNSURE, "Why ABA can't be sure", ap.unsure.clone());
    add(SEC_LEADS, "Leads", ap.leads.clone());
    add(SEC_SENT, "What it sent over the network", sent_lines(ap));

    let mut reads = Vec::new();
    for r in &ap.reads {
        let mut l = format!("{}  {}  {}", clock(r.at), r.name, r.path);
        let rel = rel_bait(r.at, ap.bait_at);
        if !rel.is_empty() {
            l += &format!("  ({rel})");
        }
        if r.pid != 0 {
            l += &format!("  pid {}", r.pid);
        }
        if r.count > 1 {
            l += &format!(", {} times", r.count);
        }
        reads.push(format!("{l}  - {}", r.how));
    }
    add(SEC_READS, "Real data it opened", reads);

    let mut watch = Vec::new();
    let mut seen_watch = std::collections::HashSet::new();
    for w in &ap.watched {
        // two stores with one name (the Credential Manager's two folders)
        if !seen_watch.insert(format!("{}|{} {}{}", w.name, w.watched, w.absent, w.why)) {
            continue;
        }
        if w.watched {
            let mut l = format!("watched   {}", w.name);
            if let Some(s) = w.since {
                l += &format!(" (since {})", day(s));
            }
            watch.push(l);
        } else if w.absent {
            watch.push(format!("not here  {}", w.name));
        } else {
            watch.push(format!("NOT SEEN  {}: {}", w.name, w.why));
        }
    }
    if ap.process_start.is_some() {
        watch.insert(
            0,
            format!(
                "It started at {}; it opened the bait at {}.",
                clock(ap.process_start),
                clock(ap.bait_at)
            ),
        );
    }
    add(SEC_WATCHED, "What ABA was watching while it ran", watch);

    let files = ap
        .open_files
        .iter()
        .map(|f| {
            let mut l = format!("pid {}  {}", f.pid, visible(&f.path));
            if !f.what.is_empty() {
                l += &format!("  ({})", f.what);
            }
            l
        })
        .collect();
    add(SEC_OPEN, "Files it has open", files);

    let mut staged = Vec::new();
    let mut hidden = false;
    for s in &ap.staged {
        let p = visible(&s.path);
        hidden = hidden || p != s.path;
        let mut l = format!("{}  {}  {p}", clock(s.appeared), size(s.size));
        if s.held_open {
            l += "  (it has this open)";
        }
        if !s.what.is_empty() {
            l += &format!("  {}", s.what);
        }
        staged.push(l);
        // Every entry that's a bait, a copy of a real file or named like
        // one; of the rest, only the first few.
        let (mut plain, mut more) = (0, s.more);
        for e in &s.entries {
            if e.what.is_empty() {
                if plain >= MAX_PLAIN_ENTRIES {
                    more += 1;
                    continue;
                }
                plain += 1;
            }
            let mut el = format!("    {}", visible(&e.name));
            if !e.what.is_empty() {
                el += &format!("  - {}", e.what);
            }
            staged.push(el);
        }
        if more > 0 {
            staged.push(format!("    … and {more} more"));
        }
    }
    for u in &ap.unpacked {
        staged.push(format!("{}  {} files, {}: the program's own code, unpacked there while it ran (it runs code from this folder); not listed", visible(&u.dir), u.files, size(u.size)));
    }
    if hidden {
        staged.push("(‹U+…› marks characters that don't show on screen: a folder or file named so you can't see or type its name is a stealer's trick to hide what it collects.)".into());
    }
    if !staged.is_empty() {
        staged.push("(Files that appeared in these places while it ran. Unless it has one open, ABA can't prove it made it.)".into());
    } else if !ap.staged_where.is_empty() {
        staged.push("Nothing new in the places stealers usually put what they collect.".into());
    }
    add(SEC_STAGED, "Files that appeared while it ran", staged);
    add(SEC_LEFT, "What it left behind", ap.left.clone());

    let mut addrs: Vec<String> = Vec::new();
    let (mut unsure, mut after) = (0, 0);
    for ad in &ap.addresses {
        let mut l = format!(
            "{:<16} {}  (seen in its {})",
            kind_word(&ad.kind),
            ad.value,
            ad.r#where
        );
        if ad.kind == KIND_URL && !shareable(&ad.kind, &ad.value, &ad.r#where) {
            // Only in its memory: as likely the text of its own libraries or
            // your data it collected as where it sends. Only the first few.
            unsure += 1;
            if unsure > MAX_UNSURE_URLS {
                continue;
            }
            l += ", may be from your own data it collected";
            after = addrs.len() + 1;
        }
        addrs.push(l);
    }
    if unsure > MAX_UNSURE_URLS {
        let r#where = if ap.evidence.is_empty() {
            ""
        } else {
            " (all of them are in autopsy.json in the evidence folder)"
        };
        let l = format!(
            "… and {} more web addresses found only in its memory: text of its own libraries, or your data it collected, more likely than where it sends{where}.",
            unsure - MAX_UNSURE_URLS
        );
        addrs.insert(after, l);
    }
    if !ap.attacker_wallet.is_empty() {
        let note = if ap.wallet_note.is_empty() {
            "what it swapped in for yours"
        } else {
            &ap.wallet_note
        };
        addrs.push(format!("attacker wallet  {}  ({note})", ap.attacker_wallet));
    }
    if ap.memory_scanned > 0 {
        addrs.push(format!(
            "({} of its memory looked through.)",
            size(ap.memory_scanned)
        ));
    }
    addrs.extend(report_hints(ap));
    add(SEC_ADDRESSES, "Where it was sending", addrs);
    add(SEC_PROGRAM, "The program", program_lines(a));
    add(SEC_DID, "What ABA did", did_lines(a));

    let mut ev = Vec::new();
    if !ap.evidence.is_empty() {
        ev.push(format!("Saved to {} (administrators only).", ap.evidence));
        if ap.memory_image {
            ev.push("It includes a copy of the program's memory, which holds whatever it collected: maybe your own passwords and cookies. Keep it to yourself.".into());
        }
        ev.push(format!(
            "To share what's safe to share: aba export-ioc {}",
            a.id
        ));
    }
    add(SEC_EVIDENCE, "Evidence", ev);
    add(SEC_NOTES, "Notes", ap.notes.clone());
    out
}

/// sentLines are what the network record saw it send, and how sure that is.
fn sent_lines(ap: &Autopsy) -> Vec<String> {
    let mut out = Vec::new();
    for s in &ap.sends {
        let mut l = format!("{}  {}", clock(s.first), host_of(s));
        if !s.name.is_empty() && !s.to.is_empty() {
            l += &format!(" ({})", s.to);
        }
        let mut what = Vec::new();
        if s.bytes > 0 {
            what.push(format!("about {}", amount(s.bytes)));
        }
        if s.conns == 1 {
            what.push("1 connection".to_string());
        } else if s.conns > 1 {
            what.push(format!("{} connections", s.conns));
        }
        if !what.is_empty() {
            l += &format!("  {}", what.join(", "));
        }
        l += &format!("  pid {}", s.pid);
        if !s.via.is_empty() {
            l += &format!(" ({}, {})", s.image, s.via);
        }
        if s.lan {
            l += "  on your local network";
        }
        if !s.after {
            l += "  - before it opened anything of yours";
        } else if ap.answer == alerts::ANSWER_READ {
            l += "  - after it opened your data";
        }
        out.push(l);
    }
    if ap.sent == alerts::SENT_NOTHING {
        out.push(format!("Nothing left this {PC_WORD} once it could have had your data: ABA's network record ran the whole time and saw no send by it or anything it started."));
    } else if ap.sent == alerts::SENT_UNKNOWN {
        for w in &ap.sent_why {
            out.push(format!("ABA can't tell: {}", lower(w)));
        }
    }
    out
}

/// visible shows the characters of a name that don't show on screen (a
/// zero-width space, a direction mark, a space at the start or end of a
/// folder's name) as ‹U+200B›, so a folder named to be invisible can be seen
/// and found.
pub(crate) fn visible(p: &str) -> String {
    let parts: Vec<&str> = p.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return p.to_string();
    }
    let mut changed = false;
    let mut b = String::new();
    let mut start = 0;
    for part in parts {
        let i = p[start..].find(part).map_or(start, |i| i + start);
        b.push_str(&p[start..i]);
        start = i + part.len();
        let mut blank = part.trim() != part;
        let mut e = String::new();
        for r in part.chars() {
            if hidden_rune(r) {
                e += &format!("‹U+{:04X}›", r as u32);
                blank = true;
                continue;
            }
            e.push(r);
        }
        if blank {
            changed = true;
            b += &format!("\"{e}\"");
        } else {
            b.push_str(part);
        }
    }
    b.push_str(&p[start..]);
    if !changed {
        return p.to_string();
    }
    b
}

/// The Unicode "Format" category (Go: `unicode.Cf`).
static CF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\p{Cf}$").expect("valid regex"));

/// hiddenRune: a character that takes no room or looks like a plain space.
fn hidden_rune(r: char) -> bool {
    CF.is_match(r.encode_utf8(&mut [0; 4]))
        || (r.is_whitespace() && r != ' ')
        || matches!(r as u32, 0x2800 | 0x3164 | 0x115F | 0x1160 | 0xFFA0)
}

/// kindWord is what an address is, in words.
fn kind_word(kind: &str) -> &str {
    match kind {
        KIND_TELEGRAM => "Telegram bot",
        KIND_DISCORD => "Discord webhook",
        KIND_URL => "web address",
        k => k,
    }
}

/// reportHints say who can shut down the stealer's own mailbox, when it
/// sends to a Discord webhook or a Telegram bot: both take them down once
/// they're reported.
fn report_hints(ap: &Autopsy) -> Vec<String> {
    let discord = ap.addresses.iter().any(|a| a.kind == KIND_DISCORD);
    let telegram = ap.addresses.iter().any(|a| a.kind == KIND_TELEGRAM);
    let mut out = Vec::new();
    if discord {
        out.push("The Discord webhook is the stealer's own mailbox, not yours. You can report it to Discord (Trust & Safety, at dis.gd/request): Discord deletes webhooks used for stealing, and then nothing more reaches the thief through it.".into());
    }
    if telegram {
        out.push("The Telegram bot is the stealer's own, not yours. You can report it to Telegram (abuse@telegram.org, with the bot's token): Telegram shuts such bots down.".into());
    }
    out
}

/// programLines are the caught program's details.
fn program_lines(a: &Alert) -> Vec<String> {
    let Some(p) = &a.process else {
        return Vec::new();
    };
    let mut out = vec![format!("Name: {} (pid {})", a.exe_name(), p.pid)];
    if !p.image.is_empty() {
        out.push(format!("File: {}", visible(&p.image)));
    }
    out.push(format!("{VOUCH_WORD}: {}", p.signature));
    if !p.sha256.is_empty() {
        out.push(format!("Fingerprint (SHA-256): {}", p.sha256));
    }
    let l = origin::line_of(p.origin.as_ref(), &p.image);
    if !l.is_empty() {
        out.push(l);
    }
    if let Some(par) = p.parents.first() {
        if par.exited || par.image.is_empty() {
            out.push(format!(
                "Started by: a program that has ended since (pid {})",
                par.pid
            ));
        } else {
            out.push(format!(
                "Started by: {} (pid {})",
                base_name(&par.image),
                par.pid
            ));
        }
    }
    if !p.command_line.is_empty() {
        out.push(format!("Command line: {}", p.command_line));
    }
    if !p.user.is_empty() {
        out.push(format!("Ran as: {}", p.user));
    }
    out
}

/// didLines are what ABA did about the program, and the commands left to
/// answer it with.
fn did_lines(a: &Alert) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(t) = a.time {
        let mut l = format!("Caught on {}", t.format("%a %b %-d %Y at %H:%M:%S"));
        if a.instant {
            l += ", the moment it opened the bait";
        }
        if a.latency_ms > 0 {
            l += &format!(" (stopped {} ms after)", a.latency_ms);
        }
        out.push(format!("{l}."));
    }
    for r in &a.actions {
        if r.ok {
            out.push(format!("Done: {}", r.action.done(&r.detail)));
        } else {
            out.push(format!("Couldn't {}: {}", r.action.verb(), r.detail));
        }
    }
    if a.status == "resolved" {
        let mut l = "Answered".to_string();
        if !a.note.is_empty() {
            l += &format!(": {}", a.note);
        }
        out.push(format!("{l}."));
    }
    let rows = alerts::next_steps(a);
    if !rows.is_empty() {
        out.push(format!("To answer it, {ADMIN_WHERE}:"));
        for r in rows {
            out.push(format!("{}  {}", r[0], r[1]));
        }
    }
    out
}

pub(crate) fn size(n: i64) -> String {
    if n >= 1 << 30 {
        format!("{:.1} GB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{} KB", n >> 10)
    } else {
        format!("{n} B")
    }
}

/// PlainText is the report as plain text.
pub fn plain_text(a: &Alert) -> String {
    let mut b = String::new();
    for s in render(a) {
        b += &s.title;
        b.push('\n');
        for l in &s.lines {
            b += &format!("  {l}\n");
        }
        b.push('\n');
    }
    b
}
