//! The caught program as the alert page shows it (Go: appapi.program,
//! signatureWords, folderWords, and the alerts helpers it calls: Visible,
//! StartSteps, StartChain, InjectorNames, OtherAccess, InjectorStarters,
//! Hosted.Label/Line/Note).

use crate::alerts::{self, Hosted, Process};
use crate::config::ACTION_FREEZE;
use crate::origin::Origin as EngineOrigin;
use crate::procinfo;
use crate::provenance::Provenance;

use super::types::{ChainStep, LoadedModule, Origin, Payload, Program};

/// hiddenRune: a rune that doesn't show, or shows as a blank: controls,
/// format runes, line/paragraph separators, blank fillers.
// guess: the range table hiddenRune asks unicode.Is about is taken to be
// unicode.Cf (Unicode 15 format runes); the rest is decoded.
fn hidden_rune(c: char) -> bool {
    let r = c as u32;
    c.is_control()
        || matches!(r,
            0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
            | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
            | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
        || matches!(
            r,
            0x2028 | 0x2029 | 0x2800 | 0x3164 | 0x115F | 0x1160 | 0xFFA0
        )
}

/// Visible makes hidden runes show as ‹U+XXXX› (Go: alerts.Visible).
pub fn visible(s: &str) -> String {
    let hidden = hidden_rune;
    if !s.chars().any(hidden) {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            if hidden(c) {
                format!("‹U+{:04X}›", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn base(p: &str) -> String {
    procinfo::base_name(p)
}

/// signatureWords: the program's signature in a sentence.
pub fn signature_words(sig: &Provenance) -> String {
    if sig.valid {
        format!("Signed by {}.", visible(&sig.signer))
    } else if sig.signed {
        let why = if sig.error.is_empty() {
            "it doesn't check out"
        } else {
            &sig.error
        };
        format!("Its signature is broken ({why}). Nobody vouches for this file.")
    } else {
        "None. Nobody vouches for this file.".to_string()
    }
}

/// SignatureWord: a loaded file's or payload's signature, in a few words.
// guess: the short forms are reconstructed from the frontend's use, not read
// out of the binary.
pub fn signature_word(sig: Option<&Provenance>) -> String {
    match sig {
        Some(s) if s.valid => format!("signed by {}", visible(&s.signer)),
        Some(s) if s.signed => "its signature doesn't check out".to_string(),
        _ => "not signed".to_string(),
    }
}

/// folderWords: where the file is, in the words people use.
pub fn folder_words(image: &str) -> String {
    let p = image.to_lowercase().replace('/', "\\");
    const PLACES: [(&str, &str); 9] = [
        ("\\downloads\\", "your Downloads folder"),
        ("\\desktop\\", "your Desktop"),
        ("\\documents\\", "your Documents folder"),
        ("\\appdata\\local\\temp\\", "your Temp folder"),
        ("\\windows\\temp\\", "the Windows Temp folder"),
        ("\\appdata\\roaming\\", "your AppData folder"),
        ("\\appdata\\local\\", "your AppData folder"),
        ("\\program files", "Program Files"),
        ("\\windows\\", "Windows"),
    ];
    PLACES
        .iter()
        .find(|(k, _)| p.contains(k))
        .map(|(_, w)| w.to_string())
        .unwrap_or_default()
}

fn origin(o: &EngineOrigin, image: &str) -> Origin {
    let mut line = format!("Downloaded from {}", o.where_());
    if !o.file.is_empty() && !o.file.eq_ignore_ascii_case(image) {
        line += &format!(" ({})", base(&o.file));
    }
    Origin {
        url: o.url.clone(),
        referrer: o.referrer.clone(),
        via: visible(&o.via),
        line,
    }
}

/// StartSteps: what started the program, oldest first, ending with it.
pub fn start_steps(p: &Process) -> Vec<ChainStep> {
    let mut out: Vec<ChainStep> = p
        .parents
        .iter()
        .rev()
        .map(|par| {
            if par.exited || par.image.is_empty() {
                ChainStep {
                    name: String::new(),
                    pid: par.pid,
                    ended: true,
                }
            } else {
                ChainStep {
                    name: visible(&base(&par.image)),
                    pid: par.pid,
                    ended: false,
                }
            }
        })
        .collect();
    out.push(ChainStep {
        name: visible(&base(&p.image)),
        pid: p.pid,
        ended: false,
    });
    out
}

/// StartChain: the steps in one line.
pub fn start_chain(steps: &[ChainStep]) -> String {
    steps
        .iter()
        .map(|s| {
            if s.ended {
                format!("a program that has ended (pid {})", s.pid)
            } else if s.pid == 0 {
                s.name.clone()
            } else {
                format!("{} (pid {})", s.name, s.pid)
            }
        })
        .collect::<Vec<_>>()
        .join(" → ")
}

/// InjectorNames: the programs that put their code into the caught one, as
/// the freeze recorded them.
pub fn injector_names(a: &alerts::Alert) -> Vec<String> {
    let Some(rest) = a
        .actions
        .iter()
        .filter(|r| r.action == ACTION_FREEZE && r.ok)
        .find_map(|r| r.detail.strip_prefix("the program that put its code in: "))
    else {
        return Vec::new();
    };
    let names = rest.split_once("; ").map_or(rest, |(x, _)| x);
    names.split(", ").map(str::to_string).collect()
}

/// InjectorStarters: what started the injectors, after the injectors in
/// the freeze's detail.
pub fn injector_starters(a: &alerts::Alert) -> Vec<String> {
    let Some(rest) = a
        .actions
        .iter()
        .filter(|r| r.action == ACTION_FREEZE && r.ok)
        .find_map(|r| r.detail.strip_prefix("the program that put its code in: "))
        .and_then(|r| r.split_once("; "))
        .and_then(|(_, after)| after.strip_prefix("started by: "))
    else {
        return Vec::new();
    };
    // guess: where the list ends isn't decoded; cut at the next "; ".
    let names = rest.split_once("; ").map_or(rest, |(x, _)| x);
    names.split(", ").map(str::to_string).collect()
}

/// OtherAccess: the other programs that can read the browser's files (from
/// the verdict's reasons).
pub fn other_access(a: &alerts::Alert) -> Vec<String> {
    let prefix = format!(
        "also has access to this {}: ",
        alerts::browser_name(&a.exe_name())
    );
    let mut out = Vec::new();
    for r in &a.verdict.reasons {
        if let Some(rest) = r.strip_prefix(&prefix) {
            let rest = rest
                .strip_suffix(" (usually normal: left alone)")
                .unwrap_or(rest);
            out.extend(rest.split(", ").map(str::to_string));
        }
    }
    out
}

/// Hosted.Label: what the host program was made to do.
// guess: "com" wording; the others are read from the binary.
pub fn hosted_label(h: &Hosted) -> &'static str {
    match h.kind.as_str() {
        "com" => "Ran this COM object",
        "cpl" => "Ran this Control Panel add-on",
        "dll" => "Ran this DLL",
        "url" => "Was told to run what's at",
        "file" => "Was told to open",
        "code" => "Ran code written into its command line",
        "script" => "Ran this script",
        _ => "Ran",
    }
}

fn hosted_what(h: &Hosted) -> &str {
    if h.kind == "code" && !h.code.is_empty() {
        &h.code
    } else if h.path.is_empty() {
        &h.clsid
    } else {
        &h.path
    }
}

/// Hosted.Line: the label with what it names.
// guess: the joining words are reconstructed.
pub fn hosted_line(h: &Hosted) -> String {
    let mut s = format!("{}: {}", hosted_label(h), visible(hosted_what(h)));
    if !h.via.is_empty() {
        s += &format!(" (through {})", visible(&h.via));
    }
    if !h.entry.is_empty() {
        s += &format!(", function {}", visible(&h.entry));
    }
    s
}

/// Hosted.Note: why ABA can't say more about it.
pub fn hosted_note(h: &Hosted) -> String {
    if h.kind == "url" {
        "on the internet: ABA didn't fetch it".into()
    } else if h.kind == "com" && h.path.is_empty() {
        "ABA couldn't tell which file that is".into()
    } else if h.missing {
        "it isn't there now: deleted since, or not a file at all".into()
    } else if !h.bait.is_empty() {
        "that's one of ABA's baits".into()
    } else if h.remote {
        "on another computer (or not a plain file): ABA didn't look at it".into()
    } else {
        h.skip.clone()
    }
}

fn payload(h: &Hosted, image: &str) -> Payload {
    let valid = h.signature.as_ref().is_some_and(|s| s.valid);
    Payload {
        kind: h.kind.clone(),
        label: hosted_label(h).to_string(),
        line: hosted_line(h),
        path: visible(&h.path),
        entry: visible(&h.entry),
        code: visible(&h.code),
        clsid: h.clsid.clone(),
        note: hosted_note(h),
        linked_before: visible(&h.linked_before),
        unchecked: h.unchecked,
        signed: valid,
        signer: if valid {
            visible(
                &h.signature
                    .as_ref()
                    .map(|s| s.signer.clone())
                    .unwrap_or_default(),
            )
        } else {
            String::new()
        },
        signature: signature_word(h.signature.as_ref()),
        sha256: h.sha256.clone(),
        origin: h.origin.as_ref().map(|o| origin(o, image)),
    }
}

const MODULES_INCOMPLETE: &str = "ABA couldn't finish listing what it had loaded (it took too long, or there was too much): this list may not be all of it.";

/// program: the caught program (Go: appapi.program).
pub fn program(a: &alerts::Alert, p: &Process) -> Program {
    let sig = &p.signature;
    let started_by = match p.parents.first() {
        None => String::new(),
        // guess: the wording for a parent that's gone.
        Some(par) if par.exited || par.image.is_empty() => {
            "a program that has ended since".to_string()
        }
        Some(par) => visible(&base(&par.image)),
    };
    let mut out = Program {
        name: visible(&a.exe_name()),
        path: visible(&p.image),
        pid: p.pid,
        signed: sig.valid,
        signer: if sig.valid {
            visible(&sig.signer)
        } else {
            String::new()
        },
        signature: signature_words(sig),
        sha256: p.sha256.clone(),
        folder: folder_words(&p.image),
        started_by,
        command_line: visible(&p.command_line),
        user: visible(&p.user),
        exited: p.exited,
        origin: p.origin.as_ref().map(|o| origin(o, &p.image)),
        payload: p.hosted.as_ref().map(|h| payload(h, &p.image)),
        modules: p
            .modules
            .iter()
            .map(|m| LoadedModule {
                path: visible(&m.path),
                signed: m.signature.valid,
                signer: if m.signature.valid {
                    visible(&m.signature.signer)
                } else {
                    String::new()
                },
                signature: if m.skip.is_empty() {
                    signature_word(Some(&m.signature))
                } else {
                    format!("not looked at: {}", m.skip)
                },
                sha256: m.sha256.clone(),
                skip: m.skip.clone(),
            })
            .collect(),
        modules_more: p.modules_more,
        modules_incomplete: if p.modules_incomplete {
            MODULES_INCOMPLETE.to_string()
        } else {
            String::new()
        },
        // guess: SecurityLines/SecurityNotes need classify.SecurityVendor,
        // which the Rust engine doesn't have yet: left empty.
        security: Vec::new(),
        security_notes: Vec::new(),
        ..Default::default()
    };
    if p.parents.len() > 1 {
        let steps = start_steps(p);
        out.start_chain = start_chain(&steps);
        out.start_steps = steps;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procinfo::Parent;

    #[test]
    fn folders() {
        assert_eq!(
            folder_words(r"C:\Users\x\Downloads\a.exe"),
            "your Downloads folder"
        );
        assert_eq!(
            folder_words(r"C:\Users\x\AppData\Local\Temp\a.exe"),
            "your Temp folder"
        );
        assert_eq!(folder_words(r"C:\Windows\System32\a.exe"), "Windows");
        assert_eq!(folder_words(r"D:\games\a.exe"), "");
    }

    #[test]
    fn hidden_runes_show() {
        assert_eq!(visible("a\u{202E}b"), "a‹U+202E›b");
        assert_eq!(visible("plain.exe"), "plain.exe");
    }

    #[test]
    fn chain() {
        let p = Process {
            pid: 30,
            image: r"C:\x\evil.exe".into(),
            parents: vec![
                Parent {
                    pid: 20,
                    image: r"C:\Windows\explorer.exe".into(),
                    ..Default::default()
                },
                Parent {
                    pid: 10,
                    exited: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let s = start_steps(&p);
        assert_eq!(
            start_chain(&s),
            "a program that has ended (pid 10) → explorer.exe (pid 20) → evil.exe (pid 30)"
        );
    }

    #[test]
    fn injectors() {
        let mut a = alerts::Alert::default();
        a.add_action(
            ACTION_FREEZE,
            None,
            "the program that put its code in: a.exe, b.exe; 3 frozen",
        );
        assert_eq!(injector_names(&a), vec!["a.exe", "b.exe"]);
        assert!(injector_starters(&a).is_empty());
        let mut b = alerts::Alert::default();
        b.add_action(
            ACTION_FREEZE,
            None,
            "the program that put its code in: a.exe; started by: x.exe, y.exe",
        );
        assert_eq!(injector_starters(&b), vec!["x.exe", "y.exe"]);
    }
}
