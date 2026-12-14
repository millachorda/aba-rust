//! What to do after a critical alert, as 0.12.3 ships it (Go:
//! alerts.Checklist, alerts.Todo, alerts.StepKey). alerts::checklist in the
//! Rust engine is the older public version.
// dedupe: move into alerts.rs once the engine catches up with 0.12.3.

use sha2::{Digest, Sha256};

use crate::alerts::{self, Alert};
use crate::config::TIER_CRITICAL;
use crate::platform;

use super::types::{Todo, TodoStep};

const KILL: &str = "(Yes in the alert, or `aba kill` with the alert's number)";

/// Checklist: the steps after a critical detection (shipped 0.12.3 text).
pub fn checklist(a: &Alert) -> Vec<String> {
    let mut steps: Vec<String> = match a.kind.as_str() {
        "defender" => vec![
            format!("Kill it unless you know exactly what it is {KILL}."),
            "Open Windows Security > Virus & threat protection > Manage settings: check that real-time protection is on and that Exclusions lists nothing you don't recognise. ABA put back what it saw changed; look anyway.".into(),
            "Run a full Microsoft Defender scan, and an offline scan (Windows Security > Scan options > Microsoft Defender Offline scan): what the program hid may still be on this PC.".into(),
            "From another device (your phone), change your passwords: email first, then banking and anything saved in this PC's browsers. Then use 'Sign out of all devices' where you can.".into(),
            platform::CLEANUP_STEP.into(),
        ],
        "elevate" => vec![
            format!("Kill the program {KILL} if it's still frozen."),
            "Something that tries to get administrator rights without asking you usually came with a download (a crack, a cheat, a \"free\" tool): think back to what you ran just before, and delete it.".into(),
            "It may have made itself start again: look in Task Scheduler and in Settings > Apps > Startup for anything you don't recognise.".into(),
            "Check that Windows Security is still on (real-time protection, no exclusions you didn't add).".into(),
            "From another device, change your important passwords, email first, if anything ran as administrator before ABA stopped it.".into(),
            platform::CLEANUP_STEP.into(),
        ],
        // The macOS text, as the Windows build ships it.
        "password" => vec![
            format!("If a window asking for your password is still on the screen, don't type in it: it's the stealer's. Kill the program {KILL} and the window goes with it."),
            "If you typed your password into a window like that before ABA caught it: from another device, change your Mac's login password first, then your Apple Account and email passwords. Your keychain and your browsers' saved passwords may have been read: change those that matter, and log out everywhere.".into(),
            "Crypto: if a wallet app is on this Mac, move funds to a NEW wallet created on a clean device.".into(),
            "Think back to what you ran just before (a download, a disk image, a command you pasted into Terminal from a web page): that's where it came from. Delete it.".into(),
            platform::CLEANUP_STEP.into(),
        ],
        _ => {
            // miner, clipper and the rest: unchanged from the public version,
            // minus its VirusTotal line (added below).
            let mut s = alerts::checklist(&Alert {
                process: None,
                ..a.clone()
            });
            s.retain(|x| !x.starts_with("Look the file up on VirusTotal"));
            s
        }
    };
    if let Some(p) = &a.process {
        if let Some(h) = &p.hosted
            && !h.path.is_empty()
            && !h.remote
            && !h.missing
            && !h.unchecked
            && h.skip.is_empty()
            && h.bait.is_empty()
            && h.kind != "url"
            && h.kind != "code"
            && !h.sha256.is_empty()
        {
            let what = match h.kind.as_str() {
                "com" | "cpl" | "dll" => "DLL",
                "script" => "script",
                _ => "file",
            };
            steps.push(format!(
                "Look the {what} it ran up on VirusTotal from another device: https://www.virustotal.com/gui/file/{}",
                h.sha256
            ));
        }
        if !p.sha256.is_empty() {
            steps.push(format!(
                "Look the file up on VirusTotal from another device: https://www.virustotal.com/gui/file/{}",
                p.sha256
            ));
        }
    }
    steps
}

/// StepKey: a to-do step's id, from its words (first 6 bytes of SHA-256).
pub fn step_key(text: &str) -> String {
    let sum = Sha256::digest(text.trim().as_bytes());
    sum[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Todo: the steps to tick off, with the ones already ticked.
pub fn todo(a: &Alert) -> Option<Todo> {
    let (steps, urgent) = match &a.autopsy {
        Some(ap) if ap.finished.is_some() && !ap.steps.is_empty() => {
            (ap.steps.clone(), ap.answer == alerts::ANSWER_READ)
        }
        _ if a.tier == TIER_CRITICAL && !a.test && a.process.is_some() => (checklist(a), true),
        _ => return None,
    };
    let steps: Vec<TodoStep> = steps
        .into_iter()
        .map(|text| {
            let id = step_key(&text);
            let done = a.ticks.contains(&id);
            TodoStep { id, text, done }
        })
        .collect();
    let done = steps.iter().filter(|s| s.done).count() as i64;
    Some(Todo {
        urgent,
        steps,
        done,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Process;

    #[test]
    fn key_is_trimmed_sha_prefix() {
        let k = step_key("  hello ");
        assert_eq!(k.len(), 12);
        assert_eq!(k, step_key("hello"));
        assert_eq!(k, "2cf24dba5fb0");
    }

    #[test]
    fn checklist_shapes() {
        let a = Alert {
            kind: "elevate".into(),
            tier: TIER_CRITICAL,
            process: Some(Process {
                sha256: "ab".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let c = checklist(&a);
        assert!(c[0].starts_with("Kill the program (Yes in the alert"));
        assert_eq!(c.len(), 7);
        assert!(c[6].ends_with("/gui/file/ab"));
        let read = checklist(&Alert {
            kind: "read".into(),
            ..a.clone()
        });
        assert_eq!(read.iter().filter(|s| s.contains("VirusTotal")).count(), 1);
    }

    #[test]
    fn todo_ticks() {
        let mut a = Alert {
            kind: "read".into(),
            tier: TIER_CRITICAL,
            process: Some(Process::default()),
            ..Default::default()
        };
        let first = checklist(&a)[0].clone();
        a.ticks = vec![step_key(&first)];
        let t = todo(&a).unwrap();
        assert!(t.urgent);
        assert_eq!(t.done, 1);
        assert!(t.steps[0].done);
        a.test = true;
        assert!(todo(&a).is_none());
    }
}
