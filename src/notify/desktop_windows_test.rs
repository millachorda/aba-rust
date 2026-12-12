use super::desktop_windows::{TOAST_SCRIPT, toast_cmd};
use super::*;
use crate::alerts::{BaitHit, KIND_MINER, Mine, Process};
use crate::procinfo::Parent;
use crate::provenance::Provenance;

#[test]
fn popup_text_reads_cleanly() {
    let mut a = Alert {
        summary: "unsigned program running from a user-writable folder".into(),
        baits: vec![BaitHit {
            name: "passwords.txt on the Desktop".into(),
            path: r"C:\Users\you\Desktop\passwords.txt".into(),
            access: "read".into(),
            ..Default::default()
        }],
        process: Some(Process {
            pid: 4242,
            image: r"C:\Users\you\Downloads\FreeRobux.exe".into(),
            parents: vec![Parent {
                pid: 1,
                image: r"C:\Windows\explorer.exe".into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(ACTION_FREEZE, None, "2 process(es) frozen");
    a.add_action(
        ACTION_BLOCK_PROGRAM,
        None,
        r"C:\Users\you\Downloads\FreeRobux.exe",
    );
    let got = details(&a);
    for want in [
        "Program: FreeRobux.exe (pid 4242)",
        "Started by: explorer.exe",
        "It read: passwords.txt on the Desktop",
        "What ABA did:",
        "✓ Froze it and 1 process(es) it started",
        "✓ Cut its internet",
    ] {
        assert!(got.contains(want), "missing {want:?} in:\n{got}");
    }
    assert!(
        !got.contains("   "),
        "column padding left in popup text:\n{got}"
    );
}

#[test]
fn miner_popup_says_the_signed_file_was_hijacked() {
    let mut a = Alert {
        kind: KIND_MINER.into(),
        summary: "it tried to mine cryptocurrency on this PC".into(),
        mine: Some(Mine {
            wallet: "43iNancbmDEMOkv43M".into(),
            ..Default::default()
        }),
        process: Some(Process {
            pid: 6892,
            image: r"C:\Windows\System32\conhost.exe".into(),
            signature: Provenance {
                signed: true,
                valid: true,
                signer: "Microsoft Windows".into(),
                catalog: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let got = details(&a);
    for want in [
        "It tried to mine cryptocurrency",
        "The file itself is genuine: the miner is hiding inside it",
        "Wallet it mines for: 43iNancbmDEMOkv43M",
    ] {
        assert!(got.contains(want), "missing {want:?} in:\n{got}");
    }
    // Other alerts keep their signature line as it was.
    a.kind = String::new();
    let got = details(&a);
    assert!(
        !got.contains("hiding inside"),
        "non-miner alert mentions a hidden miner:\n{got}"
    );
}

#[test]
fn sentence_capitalizes() {
    for (input, want) in [
        ("", ""),
        ("it read", "It read"),
        ("Already", "Already"),
        ("écrit", "Écrit"),
    ] {
        assert_eq!(sentence(input), want, "sentence({input:?})");
    }
}

/// The notification's PowerShell command is the same plain text every time:
/// no encoded command, and what the alert says only in the environment.
#[test]
fn toast_command_is_plain() {
    let (title, body) = (
        r#"ABA: "x" & <y> '; Remove-Item C:\ -Recurse"#,
        "line one\nline two $(whoami)",
    );
    let cmd = toast_cmd(title, body);
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    for a in &args {
        assert!(
            !a.to_lowercase().contains("encodedcommand")
                && !a.contains("whoami")
                && !a.contains("Remove-Item"),
            "alert text or an encoded command on the command line: {args:?}"
        );
    }
    assert!(
        !TOAST_SCRIPT.contains('"'),
        "the script has a double quote: Windows' command-line quoting would mangle it"
    );
    let env: Vec<(String, String)> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            )
        })
        .collect();
    assert!(
        env.contains(&("ABA_TOAST_TITLE".into(), title.into()))
            && env.contains(&(
                "ABA_TOAST_BODY".into(),
                "line one line two $(whoami)".into()
            )),
        "title or body not passed as data: {env:?}"
    );
}

/// The envelope the service writes to the popup's standard input.
#[test]
fn envelope_json_matches_go() {
    let e = Envelope {
        learning_ended: true,
        trusted: 3,
        ..Default::default()
    };
    assert_eq!(
        crate::gojson::marshal(&e).unwrap(),
        r#"{"learningEnded":true,"trusted":3}"#
    );
    let back: Envelope = serde_json::from_str(r#"{"alert":{"id":"x"},"autopsy":true}"#).unwrap();
    assert!(back.autopsy && back.alert.is_some_and(|a| a.id == "x"));
}
