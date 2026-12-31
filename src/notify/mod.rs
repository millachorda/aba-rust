//! Package notify delivers alerts: to your phone (ntfy, Pushover, Discord,
//! email) from the service, and as a toast + popup on your desktop.
//!
//! What a desktop alert says and what each answer does is the same everywhere
//! (this file, Go's `desktop.go`). Putting a notification and a question on
//! the screen, and running aba with administrator rights when the answer
//! needs it, is up to the operating system: `desktop_windows.rs`.

mod desktop_windows;
mod phone;
mod taskdialog_windows;

pub use desktop_windows::{run_elevated, toast};
pub(crate) use phone::machine_name;
pub use phone::{DialCache, Message, Sender, from_alert, from_autopsy, new_dial_cache, new_sender};

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::alerts::{self, Alert};
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE, ACTION_KILL,
    TIER_CRITICAL,
};
use crate::{platform, report, trust};

use desktop_windows::{VOUCH_LABEL, message_box};
use taskdialog_windows::ask_report;

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero(n: &i64) -> bool {
    *n == 0
}

/// Envelope is what the service hands the popup process on its standard input
/// (the alert files are for administrators only; the popup runs as you).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Envelope {
    #[serde(rename = "alert", skip_serializing_if = "Option::is_none")]
    pub alert: Option<Alert>,
    #[serde(rename = "learningEnded", skip_serializing_if = "is_false")]
    pub learning_ended: bool,
    /// programs on the trust list
    #[serde(rename = "trusted", skip_serializing_if = "is_zero")]
    pub trusted: i64,
    /// Autopsy: show what the autopsy of the alert's program found (it read
    /// real data), not the alert itself.
    #[serde(rename = "autopsy", skip_serializing_if = "is_false")]
    pub autopsy: bool,
    #[serde(rename = "toastOnly", skip_serializing_if = "is_false")]
    pub toast_only: bool,
    #[serde(rename = "appArrived", skip_serializing_if = "is_false")]
    pub app_arrived: bool,
}

/// ShowAutopsy tells the person what the autopsy of a caught program found:
/// that it had read real data, whether any of it left the PC, and what to do
/// about it. Its "Show full report" button opens the whole report in the
/// browser (module report), from the alert this popup already holds: the
/// report files themselves are for administrators only.
pub fn show_autopsy(a: &Alert) {
    show_autopsy_with(a, &mut ask_report, &mut |a| report::show(report::page(a)));
}

/// `show_autopsy` with the popup (`ask`) and the browser (`show_report`)
/// passed in (Go swaps the package variables `ask` and `showReport` in tests).
fn show_autopsy_with(
    a: &Alert,
    ask: &mut dyn FnMut(&str, &str, &str, u32) -> bool,
    show_report: &mut dyn FnMut(&Alert) -> anyhow::Result<()>,
) {
    let Some(ap) = &a.autopsy else {
        return;
    };
    let mut title = format!("ABA: what {} had already opened", a.exe_name());
    let mut icon = MB_ICON_ERROR;
    if ap.sent == alerts::SENT_NOTHING {
        title = format!("ABA: {} was stopped before it sent anything", a.exe_name());
        icon = MB_ICON_WARNING;
    }
    if !ask(&title, &ap.headline, &autopsy_text(a), icon) {
        return;
    }
    if let Err(e) = show_report(a) {
        message_box(
            "ABA: the full report didn't open",
            &format!(
                "ABA couldn't open the report in your web browser ({e}).\n\nTo see it: {}.",
                report::WHERE
            ),
            MB_OK | MB_ICON_WARNING,
        );
    }
}

/// autopsyText is what the autopsy popup says under its headline.
fn autopsy_text(a: &Alert) -> String {
    let Some(ap) = &a.autopsy else {
        return String::new();
    };
    let mut b = ap.summary.join("\n");
    if !ap.steps.is_empty() {
        b += "\n\nFrom another device (your phone), now:";
        for (i, st) in ap.steps.iter().enumerate() {
            let _ = write!(b, "\n{}. {st}", i + 1);
        }
    }
    b += "\n\nThe full report shows everything ABA found: what it opened, where it sent it, what it left behind and how to report the thief. To see it later: ";
    b += report::WHERE;
    b += ".";
    b.trim_start_matches('\n').to_string()
}

/// showReportLabel is the autopsy popup's button (askReport, taskdialog_windows.rs).
const SHOW_REPORT_LABEL: &str = "Show full report";

// What messageBox is asked to show (buttons and icon) and what it answers.
// (The values are Windows' own.)
const MB_OK: u32 = 0x0;
const MB_YES_NO_CANCEL: u32 = 0x3;
const MB_YES_NO: u32 = 0x4;
const MB_ICON_ERROR: u32 = 0x10;
const MB_ICON_WARNING: u32 = 0x30;
const MB_ICON_INFO: u32 = 0x40;
const MB_SET_FOREGROUND: u32 = 0x10000;
const MB_TOPMOST: u32 = 0x40000;
const ID_YES: i32 = 6;
const ID_NO: i32 = 7;

/// Details renders the long form of an alert for the popup.
pub fn details(a: &Alert) -> String {
    // Message boxes use a proportional font, so no column alignment: one
    // labelled line per fact, long paths on their own line.
    let mut b = String::new();
    let _ = writeln!(b, "{}", sentence(&a.summary));
    if let Some(p) = &a.process {
        let _ = writeln!(b, "\nProgram: {} (pid {})", a.exe_name(), p.pid);
        if !p.image.is_empty() {
            let _ = writeln!(b, "{}", p.image);
        }
        let mut sig = p.signature.to_string();
        if a.kind == alerts::KIND_MINER && p.signature.valid {
            // A signed system program caught mining was hollowed: say so,
            // or "signed by Microsoft" reads like a false alarm.
            sig += ". The file itself is genuine: the miner is hiding inside it";
        }
        let _ = writeln!(b, "{VOUCH_LABEL}: {sig}");
        if let Some(o) = &p.origin {
            let _ = writeln!(b, "{}", o.line(&p.image));
        }
        if let Some(parent) = p.parents.first()
            && !parent.exited
        {
            let _ = writeln!(b, "Started by: {}", proc_base(&parent.image));
        }
    }
    for h in &a.baits {
        let _ = write!(
            b,
            "\nIt {}: {}\n{}\n",
            access_verb(&h.access),
            h.name,
            h.path
        );
    }
    for l in a.mine.as_ref().map(alerts::Mine::lines).unwrap_or_default() {
        let _ = writeln!(b, "{l}");
    }
    if !a.actions.is_empty() {
        b += "\nWhat ABA did:\n";
        for r in &a.actions {
            if r.ok {
                let _ = writeln!(b, "✓ {}", r.action.done(&r.detail));
            } else {
                let _ = writeln!(b, "✗ Couldn't {}: {}", r.action.verb(), r.detail);
            }
        }
    }
    if a.learning {
        b += "\nLearning mode: nothing was blocked. Review with `aba learn`.\n";
    }
    b
}

/// Runs the installed aba with administrator rights if there is one (Go
/// ignores RunElevated's error here too: the person saw the UAC prompt).
fn elevate(cli: &str, args: &[&str]) {
    if !cli.is_empty() && !args.is_empty() {
        let _ = run_elevated(cli, args);
    }
}

/// ShowPopup displays the alert and acts on the user's choice. cli is the
/// installed aba.exe used for privileged follow-ups ("" for none).
pub fn show_popup(a: &Alert, cli: &str) {
    let title = format!("ABA: {}", a.title);
    let body = details(a);
    let frozen = a.did(&ACTION_FREEZE) && !a.did(&ACTION_KILL);
    let isolated = a.did(&ACTION_ISOLATE) || a.did(&ACTION_DISABLE_ADAPTERS);
    let iso_note = format!(
        "\n\nYour {} is isolated from the network. When it's safe, run `aba release` as admin.",
        platform::PC
    );
    let exe = a.exe_name();

    if a.test {
        message_box(
            &title,
            &(body + "\nThis was a test. Everything worked."),
            MB_OK | MB_ICON_INFO,
        );
    } else if a.verdict.host || a.verdict.keep_running {
        // A browser going through a fake profile: never "It's mine, trust it".
        let (text, flags, yes, no) = browser_popup(a, &body);
        let yes: Vec<&str> = yes.iter().map(String::as_str).collect();
        let no: Vec<&str> = no.iter().map(String::as_str).collect();
        match message_box(&title, &text, flags) {
            ID_YES => elevate(cli, &yes),
            ID_NO => elevate(cli, &no),
            _ => {}
        }
    } else if frozen && a.kind == alerts::KIND_MINER {
        // Someone who mines on purpose did start it: unfreezing it is one
        // click, but it can't mine until the trap is off.
        let mut text = format!(
            "{body}\n{exe} was frozen as it tried to mine cryptocurrency.\n\
             Hidden miners come with cracked games, cheats and \"free\" tools. Whatever started this one may still be on this {pc} and start it again: run a full antivirus scan.\n\n\
             Kill it?\n\
             Yes = Kill it (recommended)\n\
             No = It's my own miner: unfreeze it (then turn the miner trap off with `aba miners off`, or it has nowhere to mine)\n\
             Cancel = Decide later (it stays frozen)",
            pc = platform::PC
        );
        if isolated {
            text += &iso_note;
        }
        match message_box(&title, &text, MB_YES_NO_CANCEL | MB_ICON_ERROR) {
            ID_YES => elevate(cli, &["kill", &a.id]),
            ID_NO => elevate(cli, &["resume", &a.id]),
            _ => {}
        }
    } else if frozen {
        // "Is it yours?" is the wrong question here: people who ran a cracked
        // game or a "free Nitro" tool did start it themselves. Ask whether it
        // should be reading this, and only trust signed programs in one click.
        // The question must be one where "Yes" means kill: an earlier "Did you
        // expect it to read this?" made an honest "yes" kill the program.
        let one_click = trust::one_click(a);
        let mut text = format!(
            "{body}\n{exe} was frozen while reading {}.\n\
             Games, mods, cheats, cracks and \"free\" tools never need to, even ones you started yourself.\n\n\
             Kill it?\n\
             Yes = Kill it (recommended)\n",
            bait_what(a)
        );
        if one_click {
            text += "No = It's mine: unfreeze it and trust it for this from now on\n";
        } else {
            text += "No = It's mine: unfreeze it (this time only)\n";
        }
        text += "Cancel = Decide later (it stays frozen)";
        text += &warnings(a);
        if isolated {
            text += &iso_note;
        }
        match message_box(&title, &text, MB_YES_NO_CANCEL | MB_ICON_ERROR) {
            ID_YES => elevate(cli, &["kill", &a.id]),
            ID_NO if one_click => elevate(cli, &["trust", &a.id]),
            ID_NO => elevate(cli, &["resume", &a.id]),
            _ => {}
        }
    } else if isolated {
        let text = format!(
            "{body}\nYour {} is isolated from the network (ABA's own alerts still get out).\n\nYes = Restore the internet now (only if you're sure)\nNo = Keep it isolated",
            platform::PC
        );
        if message_box(&title, &text, MB_YES_NO | MB_ICON_ERROR) == ID_YES {
            elevate(cli, &["release"]);
        }
    } else if a.kind == alerts::KIND_DECOY_RETIRED
        || a.process.as_ref().is_none_or(|p| p.image.is_empty())
    {
        message_box(&title, &body, MB_OK | MB_ICON_INFO);
    } else {
        // Nothing was done to it: one click to say it's yours.
        let mut icon = MB_ICON_WARNING;
        let mut ask = format!("\nShould {exe} be reading {}?\n\n", bait_what(a));
        let (_, why) = trust::rule(a);
        if why.is_empty() {
            ask += "Yes = It's mine: trust it for this, no more alerts about it\n";
        } else {
            ask += &format!("Yes = It's mine (just this once: {why})\n");
        }
        ask += "No = Not sure: keep alerting (review later with `aba alerts`)";
        ask += &warnings(a);
        let signed = a.process.as_ref().is_some_and(|p| p.signature.valid);
        if !signed || a.tier == TIER_CRITICAL {
            icon = MB_ICON_ERROR;
        }
        if message_box(&title, &(body + &ask), MB_YES_NO | icon) == ID_YES {
            elevate(cli, &["trust", &a.id]);
        }
    }
}

/// browserPopup is the popup about a genuine browser that went through a fake
/// profile (classify Verdict host): the text, the buttons, and the aba
/// command each answer runs (empty: none). It's never "It's mine: trust it":
/// one click would let every later stealer running its code inside the same
/// browser through.
fn browser_popup(a: &Alert, body: &str) -> (String, u32, Vec<String>, Vec<String>) {
    let b = alerts::browser_name(&a.exe_name());
    let frozen = a.did(&ACTION_FREEZE) && !a.did(&ACTION_KILL);
    let isolated = a.did(&ACTION_ISOLATE) || a.did(&ACTION_DISABLE_ADAPTERS);
    let pc = platform::PC;
    let id = &a.id;
    let iso_note = if isolated {
        format!(
            "\n\nYour {pc} is isolated from the network too. When it's safe, run `aba release` as admin."
        )
    } else {
        String::new()
    };
    let check = format!(
        "Check {b}'s extensions and remove any you don't know. If you didn't add one lately, something on this {pc} is running its code inside {b}: follow the steps in `aba alerts show {id}`."
    );
    let cmd = |verb: &str| vec![verb.to_string(), id.clone()];
    if frozen {
        let text = format!(
            "{body}\nABA froze that {b}, all of it, and what started it: something ran its own code inside it.\n\n\
             Kill them?\n\
             Yes = Kill them (recommended)\n\
             No = Unfreeze them (this time only: nothing gets trusted)\n\
             Cancel = Decide later (they stay frozen){iso_note}"
        );
        return (
            text,
            MB_YES_NO_CANCEL | MB_ICON_ERROR,
            cmd("kill"),
            cmd("resume"),
        );
    }
    if a.verdict.keep_running && a.did(&ACTION_BLOCK_PROGRAM) {
        // (The alert's summary, at the top, already says it was left running
        // and every window of it cut off.)
        let text = format!(
            "{body}\n{check}\n\n\
             Give {b} its internet back now?\n\
             Yes = Restore it now (nothing gets trusted)\n\
             No = Keep it cut (recommended until you've checked){iso_note}"
        );
        return (text, MB_YES_NO | MB_ICON_ERROR, cmd("resume"), vec![]);
    }
    if a.verdict.keep_running {
        let text = format!("{body}\n{check}{iso_note}");
        return (text, MB_OK | MB_ICON_ERROR, vec![], vec![]);
    }
    // Gone before ABA could look, or nothing was configured to stop it.
    let mut what = format!(
        "Your settings don't freeze programs, so that {b} (it isn't the one you're using) is still running."
    );
    if a.process.as_ref().is_some_and(|p| p.exited) {
        what = format!("Nothing of that {b} is left to stop now.");
    }
    let text = format!(
        "{body}\n{what} Something on this {pc} starts {b} to run its own code inside it: follow the steps in `aba alerts show {id}`.{iso_note}"
    );
    (text, MB_OK | MB_ICON_ERROR, vec![], vec![])
}

/// baitWhat names what the program read, for the popup question.
fn bait_what(a: &Alert) -> String {
    if a.verdict.swept.len() > 1 {
        return format!("the data of {} different apps", a.verdict.swept.len());
    }
    match a.baits.first() {
        Some(h) if !h.name.is_empty() => h.name.clone(),
        _ => "this file".into(),
    }
}

/// warnings are the red flags worth repeating next to the question.
fn warnings(a: &Alert) -> String {
    let mut w = String::new();
    if a.process.as_ref().is_some_and(|p| !p.signature.valid) {
        w += "\n\nIt isn't signed by any publisher, which is how most stealers look. Only say it's yours if you built or installed it yourself.";
    }
    if a.verdict.swept.len() > 1 {
        w += "\n\nIt went through several apps' data one after another. That's what stealers do; real apps only touch their own.";
    }
    w
}

fn access_verb(access: &str) -> &'static str {
    match access {
        "delete" => "deleted",
        "write" => "changed",
        "swap" => "swapped the address on",
        "mine" => "tried to mine at",
        _ => "read",
    }
}

fn proc_base(p: &str) -> &str {
    p.rfind(['\\', '/']).map_or(p, |i| &p[i + 1..])
}

/// sentence starts s with a capital letter. Verdict reasons are written in
/// lower case (they're also list items); the popup's first line is a sentence.
fn sentence(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod autopsy_popup_test;
#[cfg(test)]
mod browser_test;
#[cfg(test)]
mod desktop_windows_test;
#[cfg(test)]
mod phone_test;
#[cfg(test)]
mod toast_manual_windows_test;
