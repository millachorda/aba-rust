//! Package trust turns "it's mine" on an alert into an ignore rule that is as
//! narrow as possible, so trusting your own app can't be reused by malware
//! (Go: `internal/trust`):
//!
//!   - it covers only the baits the app was seen reading (code injected into a
//!     trusted app that goes after other baits still gets caught);
//!   - a signed app is pinned to its folder and publisher;
//!   - an unsigned one to that exact file (SHA-256), since anything can be
//!     dropped at the same path later;
//!   - a script host or runtime (python.exe, powershell.exe…) to the exact
//!     command line: trusting one script must not trust every script.
//!
//! Some alerts can't be trusted permanently at all; "it's mine" then only
//! undoes what ABA did, this once.

use std::collections::HashMap;

use crate::alerts::Alert;
use crate::classify::{self, Classifier};
use crate::config::IgnoreRule;
use crate::platform;
use crate::procinfo;

// How the system vouches for programs, in what trust says (Go: words_windows.go).
const FINGERPRINT_WHY: &str = "it's unsigned, so it's only trusted by fingerprint";
const VOUCHED_BY: &str = "signed by ";

/// Rule returns the ignore rule for trusting the program in alert `a`. When the
/// program can't be trusted permanently, `why` says so (and rule is empty).
pub fn rule(a: &Alert) -> (IgnoreRule, String) {
    let mut rule = IgnoreRule::default();
    let Some(p) = a.process.as_ref().filter(|p| !p.image.is_empty()) else {
        return (rule, "ABA doesn't know which program it was".into());
    };
    let exe = base(&p.image);
    let swept = !a.verdict.swept.is_empty();
    let system = Classifier {
        env: classify::default_env(),
        ..Default::default()
    }
    .system_binary(&p.image);

    if a.verdict.evasion {
        return (
            rule,
            format!(
                "{exe} used a trick meant to dodge detection; that's never trusted from an alert (for a backup or security tool that really works that way: `aba ignore add --allow-tricks`)"
            ),
        );
    }
    if a.verdict.host {
        // Trusting the browser for its fake profile would let every later
        // stealer that runs its code inside the same browser through.
        return (
            rule,
            format!(
                "a browser going through a fake profile it doesn't know means code is running inside it; that's never trusted from an alert, or the next stealer to run its code inside {exe} would be let through too"
            ),
        );
    }
    rule.note = format!(
        "trusted {} from alert {}",
        chrono::Local::now().format("%Y-%m-%d"),
        a.id
    );
    if swept {
        // It went through several apps' data. Trusting that means trusting it
        // with every bait (a backup tool): only for an ordinary program, or
        // where the system lets one exact command be trusted that way (a
        // scheduled tar or rsync of your home folder on Linux), in the folder
        // it ran in.
        if (system || classify::script_host(exe)) && !classify::sweep_trustable(&p.image) {
            return (
                IgnoreRule::default(),
                format!(
                    "{exe} went through several apps' data; that's never trusted for a {} program or script host",
                    platform::os_name()
                ),
            );
        }
        if classify::sweep_trustable(&p.image) {
            if p.command_line.trim().is_empty() || p.dir.is_empty() {
                return (
                    IgnoreRule::default(),
                    format!(
                        "{exe} went through several apps' data, and ABA couldn't see the exact command and the folder it ran in, so trusting it would trust it with anything"
                    ),
                );
            }
            rule.dir = p.dir.clone();
        }
    } else {
        for h in &a.baits {
            if !contains_fold(&rule.baits, &h.id) {
                rule.baits.push(h.id.clone());
            }
        }
    }

    if classify::script_host(exe) {
        if p.command_line.trim().is_empty() {
            return (
                IgnoreRule::default(),
                format!(
                    "{exe} runs scripts and ABA couldn't see which one, so trusting it would trust every script"
                ),
            );
        }
        rule.path = p.image.clone();
        rule.command_line = p.command_line.clone();
        if p.signature.valid {
            rule.signer = p.signature.signer.clone();
        }
    } else if p.signature.valid {
        rule.path = classify::generalize_path(&p.image);
        rule.signer = p.signature.signer.clone();
    } else {
        let mut hash = p.sha256.clone();
        if hash.is_empty() {
            hash = procinfo::file_sha256(&p.image).unwrap_or_default();
        }
        if hash.is_empty() {
            return (
                IgnoreRule::default(),
                format!("ABA couldn't fingerprint {exe} ({FINGERPRINT_WHY})"),
            );
        }
        rule.path = p.image.clone();
        rule.sha256 = hash.to_lowercase();
    }
    (rule, String::new())
}

/// OneClick reports whether the frozen-alert popup may trust the program
/// permanently with one click: only signed programs. Unsigned ones and script
/// hosts are unfrozen just this once from the popup (`aba trust` in a terminal
/// still trusts them, pinned to the file or the command line).
pub fn one_click(a: &Alert) -> bool {
    if !rule(a).1.is_empty() {
        return false;
    }
    // rule() succeeded, so there is a process.
    a.process
        .as_ref()
        .is_some_and(|p| p.signature.valid && !classify::script_host(&p.image))
}

/// Describe explains in plain words what a rule covers.
pub fn describe(r: &IgnoreRule, names: &HashMap<String, String>) -> String {
    let mut parts = Vec::new();
    if !r.command_line.is_empty() && !r.dir.is_empty() {
        parts.push(format!(
            "only this exact command, run in {}: {}",
            r.dir, r.command_line
        ));
    } else if !r.command_line.is_empty() {
        parts.push(format!("only this exact command: {}", r.command_line));
    } else if !r.sha256.is_empty() {
        parts.push(format!(
            "only this exact file (fingerprint {}…)",
            short(&r.sha256)
        ));
    } else if !r.signer.is_empty() {
        parts.push(format!("{VOUCHED_BY}{}", r.signer));
    }
    if r.baits.is_empty() {
        parts.push("all baits".into());
    } else {
        let bs: Vec<&str> = r
            .baits
            .iter()
            .map(|b| match names.get(b) {
                Some(n) if !n.is_empty() => n.as_str(),
                _ => b.as_str(),
            })
            .collect();
        parts.push(format!("only for: {}", bs.join(", ")));
    }
    if r.tricks {
        parts.push("also when it reads in ways that look like evasion".into());
    }
    parts.join("; ")
}

/// Go's `filepath.Base` on Windows, for a non-empty image path.
fn base(p: &str) -> &str {
    let t = p.trim_end_matches(['\\', '/']);
    let t = t.rsplit(['\\', '/']).next().unwrap_or(t);
    let t = match t.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &t[2..],
        _ => t,
    };
    if t.is_empty() { "\\" } else { t }
}

fn short(h: &str) -> &str {
    // Go slices bytes; a hex hash is ASCII, anything else is kept whole.
    h.get(..12).unwrap_or(h)
}

fn contains_fold(xs: &[String], x: &str) -> bool {
    xs.iter().any(|v| v.to_lowercase() == x.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{BaitHit, Process};
    use crate::classify::Verdict;
    use crate::provenance::Provenance;

    fn alert(image: &str, sig: Provenance, cmd: &str, baits: &[&str]) -> Alert {
        Alert {
            id: "a1".into(),
            process: Some(Process {
                image: image.into(),
                signature: sig,
                command_line: cmd.into(),
                sha256: "ABCDEF0123456789".into(),
                ..Default::default()
            }),
            baits: baits
                .iter()
                .map(|b| BaitHit {
                    id: (*b).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    fn signed_by(signer: &str) -> Provenance {
        Provenance {
            signed: true,
            valid: true,
            signer: signer.into(),
            ..Default::default()
        }
    }

    fn signed() -> Provenance {
        signed_by("Anomaly Innovations, Inc.")
    }

    #[test]
    fn signed_app_trusted_for_what_it_read() {
        let a = alert(
            r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe",
            signed(),
            "",
            &["aws", "aws"],
        );
        let (r, why) = rule(&a);
        assert!(
            why.is_empty()
                && r.signer == signed().signer
                && r.path == r"C:\Users\bob\AppData\Local\Discord\app-*\Discord.exe"
                && r.baits == ["aws"]
                && r.sha256.is_empty(),
            "rule={r:?} why={why:?}"
        );
        assert!(one_click(&a), "signed app: one click");
    }

    #[test]
    fn unsigned_pinned_to_file() {
        let a = alert(
            r"C:\Users\bob\Downloads\mytool.exe",
            Provenance::default(),
            "",
            &["discord"],
        );
        let (r, why) = rule(&a);
        assert!(
            why.is_empty()
                && r.sha256 == "abcdef0123456789"
                && r.path == a.process.as_ref().unwrap().image
                && r.signer.is_empty(),
            "rule={r:?} why={why:?}"
        );
        assert!(
            !one_click(&a),
            "unsigned programs are never trusted from the frozen popup"
        );
    }

    #[test]
    fn script_host_pinned_to_command_line() {
        let mut a = alert(
            r"C:\Python312\python.exe",
            signed_by("Python Software Foundation"),
            r"python.exe C:\me\sync.py",
            &["aws"],
        );
        let (r, why) = rule(&a);
        assert!(
            why.is_empty() && r.command_line == r"python.exe C:\me\sync.py" && !r.signer.is_empty(),
            "rule={r:?} why={why:?}"
        );
        assert!(
            !one_click(&a),
            "script hosts are never trusted from the frozen popup"
        );
        a.process.as_mut().unwrap().command_line.clear();
        let (_, why) = rule(&a);
        assert!(why.contains("every script"), "no command line: why={why:?}");
    }

    #[test]
    fn sweeps() {
        let mut a = alert(
            r"C:\Program Files\Backblaze\bztransmit64.exe",
            signed(),
            "",
            &["aws", "discord", "chrome"],
        );
        a.verdict = Verdict {
            swept: vec!["aws".into(), "chrome".into(), "discord".into()],
            ..Default::default()
        };
        let (r, why) = rule(&a);
        assert!(
            why.is_empty() && r.baits.is_empty(),
            "a program you say may read everything gets an all-bait rule: {r:?} {why:?}"
        );
        let mut w = alert(
            r"C:\Windows\explorer.exe",
            signed_by("Microsoft Windows"),
            "",
            &["aws", "discord", "chrome"],
        );
        w.verdict = a.verdict.clone();
        let (_, why) = rule(&w);
        assert!(
            !why.is_empty(),
            "a Windows program that swept baits must never be trusted permanently"
        );
    }

    #[test]
    fn base_like_go() {
        assert_eq!(base(r"C:\Python312\python.exe"), "python.exe");
        assert_eq!(base("tool.exe"), "tool.exe");
        assert_eq!(base(r"C:\dir\"), "dir");
        assert_eq!(base(r"C:\"), "\\");
    }

    #[test]
    fn describe_rule() {
        let names = HashMap::from([("aws".to_string(), "AWS".to_string())]);
        let r = IgnoreRule {
            sha256: "abcdef0123456789".into(),
            baits: vec!["aws".into(), "x".into()],
            ..Default::default()
        };
        assert_eq!(
            describe(&r, &names),
            "only this exact file (fingerprint abcdef012345…); only for: AWS, x"
        );
    }
}
