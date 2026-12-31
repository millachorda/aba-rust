use super::*;
use crate::config::{ACTION_KILL, TIER_CRITICAL};
use chrono::{Duration, TimeZone};

// browser_test.go: runs on every system: an alert can carry a Windows path anywhere.
#[test]
fn browser_name_test() {
    for (input, want) in [
        (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "Chrome",
        ),
        (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "Edge",
        ),
        (
            r"C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe",
            "Brave",
        ),
        ("/usr/lib/firefox/firefox-bin", "Firefox"),
        ("/opt/google/chrome/google-chrome", "Chrome"),
        ("chrome.exe", "Chrome"),
        (r"C:\Tools\other.exe", "other.exe"),
    ] {
        assert_eq!(browser_name(input), want, "browser_name({input})");
    }
}

// checklist_test.go
#[test]
fn checklist_test() {
    let read = checklist(&Alert {
        kind: KIND_READ.into(),
        process: Some(Process {
            sha256: "abc".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let clip = checklist(&Alert {
        kind: KIND_CLIPPER.into(),
        ..Default::default()
    });
    for (name, steps) in [("read", &read), ("clipper", &clip)] {
        assert!(
            steps.iter().any(|s| s == platform::CLEANUP_STEP),
            "{name}: no cleanup step for this platform: {steps:?}"
        );
        for s in steps {
            // "PC" is the Windows word: on a Mac or Linux it reads wrong.
            assert!(
                platform::PC == "PC" || !(s.contains("Windows") || s.contains(" PC")),
                "{name}: Windows wording on {}: {s:?}",
                platform::PC
            );
        }
    }
    assert!(
        read[0].contains("offline") && read.last().unwrap().contains("virustotal.com/gui/file/abc"),
        "read checklist: {read:?}"
    );
    assert!(
        clip[0].contains("Don't send crypto") && clip[1].contains("transfers"),
        "clipper checklist: {clip:?}"
    );
}

#[test]
fn mine_lines() {
    let none: Option<Mine> = None;
    assert!(
        none.as_ref()
            .map(Mine::lines)
            .unwrap_or_default()
            .is_empty(),
        "no miner, no lines"
    );
    let l = Mine {
        wallet: "w1".into(),
        agent: "XMRig/6.24.0".into(),
        ..Default::default()
    }
    .lines();
    assert_eq!(l, ["Wallet it mines for: w1", "Miner: XMRig/6.24.0"]);
    let c = checklist(&Alert {
        kind: KIND_MINER.into(),
        ..Default::default()
    });
    assert!(
        c.len() >= 4 && c[0].contains("miner"),
        "miner checklist: {c:?}"
    );
}

fn hit(path: &str) -> BaitHit {
    BaitHit {
        path: path.into(),
        access: "read".into(),
        ..Default::default()
    }
}

fn act(a: Action, detail: &str, t: DateTime<Local>) -> ActionResult {
    ActionResult {
        action: a,
        ok: true,
        detail: detail.into(),
        time: Some(t),
    }
}

// merge_test.go: the service's later copy of an alert keeps what the CLI wrote meanwhile.
#[test]
fn merge_keeps_the_clis_answer() {
    let t0 = Local::now();
    let svc = Alert {
        id: "x".into(),
        status: "open".into(),
        baits: vec![hit(r"C:\b1"), hit(r"C:\b2")],
        autopsy: Some(Autopsy {
            answer: ANSWER_NO_SIGN.into(),
            ..Default::default()
        }),
        actions: vec![act(ACTION_FREEZE, "2 process(es) frozen", t0)],
        ..Default::default()
    };
    let mut disk = Alert {
        id: "x".into(),
        status: "resolved".into(),
        note: "let run again by you (nothing trusted)".into(),
        baits: vec![hit(r"C:\b1")],
        actions: vec![
            act(ACTION_FREEZE, "2 process(es) frozen", t0),
            act(ACTION_KILL, "by you", t0 + Duration::seconds(1)),
        ],
        ..Default::default()
    };
    let got = merge(Some(&disk), &svc);
    assert!(
        got.status == "resolved" && got.note == disk.note,
        "resolution lost: {} / {}",
        got.status,
        got.note
    );
    assert!(
        got.actions.len() == 2
            && got.did(&ACTION_KILL)
            && got.baits.len() == 2
            && got
                .autopsy
                .as_ref()
                .is_some_and(|a| a.answer == ANSWER_NO_SIGN),
        "merged: {got:?}"
    );
    // Evidence the CLI saved before ending the program stays with the
    // service's later findings.
    disk.autopsy = Some(Autopsy {
        evidence: r"C:\ProgramData\x\evidence\x".into(),
        memory_image: true,
        ..Default::default()
    });
    let ap = merge(Some(&disk), &svc).autopsy.unwrap();
    assert!(
        !ap.evidence.is_empty() && ap.memory_image && ap.answer == ANSWER_NO_SIGN,
        "autopsy: {ap:?}"
    );
    // Nothing written meanwhile: the service's copy as it is.
    let open = Alert {
        id: "x".into(),
        status: "open".into(),
        ..Default::default()
    };
    let got = merge(Some(&open), &svc);
    assert!(
        got.status == "open" && got.actions.len() == 1,
        "plain: {got:?}"
    );
}

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("aba-alerts-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }
    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// save_windows_test.go: what happened in the VM: an instant freeze, `aba
// resume` 1.5 s later, then the autopsy finished and the service saved the
// alert again. The resolution must survive that save, and the autopsy be
// added. Rewritten: the Go test points %ProgramData% at a temp dir; here the
// alerts folder is a parameter of the private *_in functions.
#[test]
fn late_service_save_keeps_the_resolution() {
    let tmp = TempDir::new("late");
    let dir = tmp.path();
    let mut a = Alert {
        id: "20261124-120000-abcd".into(),
        time: Some(Local::now()),
        kind: KIND_READ.into(),
        tier: TIER_CRITICAL,
        status: "open".into(),
        baits: vec![hit(r"C:\Users\bob\Desktop\passwords.txt")],
        ..Default::default()
    };
    a.add_action(ACTION_FREEZE, None, "2 process(es) frozen");
    a.add_action(ACTION_BLOCK_PROGRAM, None, r"C:\Users\bob\Downloads\x.exe");
    save_from_service_in(&dir, &a).unwrap();
    // `aba resume <id>`, through the CLI.
    update_in(&dir, &a.id, |x| {
        x.status = "resolved".into();
        x.note = "let run again by you (nothing trusted)".into();
    })
    .unwrap();
    // The service, later, with its in-memory copy (still "open").
    let mut cp = a.clone();
    cp.autopsy = Some(Autopsy {
        answer: ANSWER_NO_SIGN.into(),
        headline: "No sign it read anything real.".into(),
        ..Default::default()
    });
    cp.baits.push(hit(r"C:\Users\bob\.aws\credentials"));
    save_from_service_in(&dir, &cp).unwrap();
    let got = load_in(&dir, &a.id).unwrap();
    assert!(
        got.status == "resolved" && got.note == "let run again by you (nothing trusted)",
        "the resolution was overwritten: {} / {}",
        got.status,
        got.note
    );
    assert!(
        got.autopsy.is_some() && got.baits.len() == 2 && got.actions.len() == 2,
        "the service's additions: {got:?}"
    );
    // Load by short ID, list and counts over the same folder.
    assert_eq!(load_in(&dir, "abcd").unwrap().id, a.id);
    assert!(load_in(&dir, "nope").is_err());
    assert_eq!(list_in(&dir, 0).unwrap().len(), 1);
    assert_eq!(counts_in(&dir), (1, 0));
}

// Not in Go: the file text is the contract with aba-app.exe. Expected text
// written from Go's encoding/json rules (field order, omitempty, zero time,
// `<>&` escaped).
#[test]
fn json_matches_go() {
    let t = chrono::FixedOffset::east_opt(0)
        .unwrap()
        .with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
        .unwrap()
        .with_timezone(&Local);
    let mut a = Alert {
        id: "x".into(),
        kind: KIND_READ.into(),
        tier: TIER_CRITICAL,
        title: "a <b> & c".into(),
        process: Some(Process {
            pid: 7,
            image: "x.exe".into(),
            ..Default::default()
        }),
        status: "open".into(),
        autopsy: Some(Autopsy {
            answer: ANSWER_READ.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    a.verdict.tier = TIER_CRITICAL;
    a.verdict.reasons = vec!["r".into()];
    let s = marshal_indent(&a).unwrap();
    let want = r#"{
  "id": "x",
  "time": "0001-01-01T00:00:00Z",
  "kind": "read",
  "tier": "critical",
  "title": "a \u003cb\u003e \u0026 c",
  "process": {
    "pid": 7,
    "image": "x.exe",
    "signature": {
      "signed": false,
      "valid": false
    }
  },
  "verdict": {
    "tier": "critical",
    "reasons": [
      "r"
    ]
  },
  "status": "open",
  "autopsy": {
    "started": "0001-01-01T00:00:00Z",
    "finished": "0001-01-01T00:00:00Z",
    "answer": "read",
    "headline": "",
    "processStart": "0001-01-01T00:00:00Z",
    "baitAt": "0001-01-01T00:00:00Z"
  }
}"#;
    assert_eq!(s, want);
    let back: Alert = serde_json::from_str(&s).unwrap();
    assert_eq!(back, a);
    // Go's null slices read as empty.
    let n: Alert =
        serde_json::from_str(r#"{"id":"y","baits":null,"time":"2026-01-02T03:04:05Z"}"#).unwrap();
    assert!(n.baits.is_empty() && n.time == Some(t));
}

#[test]
fn ids_and_steps() {
    let id = new_id(Local.with_ymd_and_hms(2026, 11, 24, 12, 0, 0).unwrap());
    assert!(id.starts_with("20261124-120000-") && id.len() == 20, "{id}");
    assert_eq!(short_id("20261124-120000-abcd"), "abcd");
    assert_eq!(short_id("abcd"), "abcd");
    let mut a = Alert {
        id: "20261124-120000-abcd".into(),
        kind: KIND_READ.into(),
        status: "open".into(),
        process: Some(Process::default()),
        ..Default::default()
    };
    a.add_action(ACTION_FREEZE, None, "");
    a.add_action(ACTION_ISOLATE, Some(&"denied"), "net");
    assert_eq!(a.actions[1].detail, "net denied");
    let chained = anyhow::anyhow!("inner").context("outer");
    let mut b = Alert::default();
    b.add_action(ACTION_KILL, Some(&chained), "net");
    assert_eq!(b.actions[0].detail, "net outer: inner");
    let rows = next_steps(&a);
    let cmds: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(cmds, ["aba kill abcd", "aba trust abcd", "aba resume abcd"]);
    assert_eq!(a.exe_name(), "unknown process");
}

#[test]
fn merge_keeps_ticks_and_takedowns() {
    let svc = Alert::default();
    let disk = Alert {
        ticks: vec!["2cf24dba5fb0".into()],
        takedowns: vec![Takedown {
            state: "deleted".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let m = merge(Some(&disk), &svc);
    assert_eq!((m.ticks, m.takedowns), (disk.ticks, disk.takedowns));
}
