use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;

use chrono::{Local, TimeDelta};

use super::patterns_test::{bot_api, tok, webhook};
use super::*;
use crate::alerts::{Alert, Process};
use crate::procinfo::Conn;

/// A temporary folder, removed when dropped (Go: t.TempDir()).
pub(super) fn temp_dir() -> (tempfile::TempDir, String) {
    let d = tempfile::Builder::new()
        .prefix("aba-autopsy-")
        .tempdir()
        .expect("temp dir");
    let p = d.path().to_string_lossy().into_owned();
    (d, p)
}

pub(super) fn write(p: &str, b: &[u8]) {
    std::fs::create_dir_all(gofs::dir(p)).unwrap();
    std::fs::write(p, b).unwrap();
}

/// A zip of (name, contents). Stored: the zip crate is built without a
/// compressor (it's only ever read raw); see `deflated_zip_is_listed`.
pub(super) fn write_zip(p: &str, files: &[(&str, &[u8])]) {
    std::fs::create_dir_all(gofs::dir(p)).unwrap();
    let mut zw = zip::ZipWriter::new(File::create(p).unwrap());
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, b) in files {
        zw.start_file(*name, opts).unwrap();
        zw.write_all(b).unwrap();
    }
    zw.finish().unwrap();
}

struct World {
    _root: tempfile::TempDir,
    home: String,
    real: String,
    bait: String,
    stage: String,
    zip: String,
    exe: String,
    evidence: String,
    store: Store,
    start: Time,
}

fn new_world(steal_real: bool) -> World {
    let (d, root) = temp_dir();
    let home = gofs::j(&[&root, "home"]);
    let chrome = gofs::j(&[&home, "Chrome"]);
    let real = gofs::j(&[&chrome, "Default", "Login Data"]);
    let bait = gofs::j(&[&chrome, "Profile 23", "Login Data"]);
    let exe = gofs::j(&[&home, "Downloads", "game.bin"]);
    write(&real, b"the person's real saved passwords, encrypted");
    write(&bait, b"SQLite format 3\x00 fake passwords");
    write(
        &exe,
        format!(
            "MZ...{}{}/send{} ... http://panel.example.org/gate.php",
            bot_api(),
            tok(),
            std::hint::black_box("Document")
        )
        .as_bytes(),
    );
    let store = Store {
        id: "chrome-profile".into(),
        name: "your Chrome".into(),
        kind: baits::STORE_BROWSER.into(),
        root: chrome.clone(),
        files: vec!["*/Login Data".into()],
        skip: vec!["Profile 23".into()],
    };
    let start = Local::now() - TimeDelta::seconds(2);

    // What the stealer staged: an archive of what it collected.
    let stage = gofs::j(&[&root, "tmp"]);
    let zip = gofs::j(&[&stage, "x9f3", "out.zip"]);
    let bait_b = std::fs::read(&bait).unwrap();
    let real_b = std::fs::read(&real).unwrap();
    let mut files: Vec<(&str, &[u8])> = vec![("Browsers/Chrome/Profile 23/Login Data", &bait_b)];
    if steal_real {
        files.push(("Browsers/Chrome/Default/Login Data", &real_b));
    }
    files.push(("System.txt", b"os: test"));
    write_zip(&zip, &files);
    World {
        _root: d,
        evidence: gofs::j(&[&root, "evidence"]),
        home,
        real,
        bait,
        stage,
        zip,
        exe,
        store,
        start,
    }
}

impl World {
    fn run(&self, held: bool) -> Autopsy {
        let c = Case {
            alert_id: "20261123-140000-abcd".into(),
            pid: 900,
            image: self.exe.clone(),
            tree: vec![900, 901],
            frozen: vec![900, 901],
            bait_at: Some(Local::now()),
            user: UserInfo {
                profile: self.home.clone(),
                ..Default::default()
            },
            bait_files: BTreeMap::from([(
                self.bait.clone(),
                "extra profile inside your Chrome".to_string(),
            )]),
            stores: vec![self.store.clone()],
            conns: vec![Conn {
                pid: 900,
                proto: "tcp".into(),
                local: "10.0.0.2:5555".into(),
                remote: "185.199.1.7:443".into(),
                state: "ESTABLISHED".into(),
            }],
            ..Default::default()
        };
        let (start, store, zip) = (self.start, self.store.clone(), self.zip.clone());
        let h = Hooks {
            recorder: Some(Arc::new(move |q: &recorder::Query| {
                assert!(q.members.len() == 2 && q.from == start, "query = {q:?}");
                let res = recorder::Answer {
                    stores: vec![recorder::Coverage {
                        store: store.id.clone(),
                        name: store.name.clone(),
                        kind: store.kind.clone(),
                        files: 1,
                        watched: true,
                        since: Some(start - TimeDelta::hours(1)),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                (res, String::new())
            })),
            started_at: Some(Arc::new(move |pid| {
                Ok(start + TimeDelta::milliseconds(pid as i64 - 900))
            })),
            open_files: Some(Arc::new(move |pid| {
                if pid == 900 && held {
                    return Ok(vec![zip.clone(), "/usr/lib/libc.dylib".into()]);
                }
                Ok(Vec::new())
            })),
            read_memory: Some(Arc::new(|_pid, _limit, f| {
                let b = format!(
                    "heap: {} and https://mail.example.com/inbox",
                    webhook("123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789")
                );
                let b = b.as_bytes();
                f(0x1000, b);
                Ok(b.len() as i64)
            })),
            staging_dirs: {
                let stage = self.stage.clone();
                Some(Arc::new(move |_: &Case| {
                    vec![Dir {
                        path: stage.clone(),
                        depth: 3,
                    }]
                }))
            },
            evidence_dir: self.evidence.clone(),
            memory_image: true,
            ..Default::default()
        };
        run(c, &h)
    }
}

#[test]
fn run_finds_a_staged_copy_of_the_real_file() {
    let w = new_world(true);
    let a = w.run(true);
    assert_eq!(
        a.answer,
        alerts::ANSWER_READ,
        "{}\n{:?}",
        a.headline,
        a.unsure
    );
    assert!(
        a.staged.len() == 1 && a.staged[0].held_open && a.staged[0].archive == "zip",
        "staged = {:?}",
        a.staged
    );
    let (mut saw_bait, mut saw_real) = (false, false);
    for e in &a.staged[0].entries {
        saw_bait |= e.name.contains("Profile 23") && e.what.starts_with("a bait");
        saw_real |= e.name.contains("Default") && e.what.contains("same bytes as your real file");
    }
    assert!(saw_bait && saw_real, "entries = {:?}", a.staged[0].entries);
    assert_eq!(
        a.open_files.len(),
        1,
        "open files = {:?} (system files should be left out)",
        a.open_files
    );

    let kinds: BTreeMap<&str, String> = a
        .addresses
        .iter()
        .map(|ad| (ad.value.as_str(), format!("{}/{}", ad.kind, ad.r#where)))
        .collect();
    assert_eq!(
        kinds.get(tok().as_str()),
        Some(&format!("{KIND_TELEGRAM}/file")),
        "{kinds:?}"
    );
    assert_eq!(
        kinds.get("185.199.1.7:443"),
        Some(&format!("{KIND_CONN}/connection")),
        "{kinds:?}"
    );
    assert!(
        kinds
            .get(webhook("123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789").as_str())
            .is_some_and(|k| k.starts_with(KIND_DISCORD)),
        "{kinds:?}"
    );

    // The evidence folder.
    for p in [
        "README.txt",
        "autopsy.json",
        "program/game.bin.sample",
        "memory/pid-900.bin",
        "memory/pid-900.regions.txt",
    ] {
        assert!(
            std::fs::metadata(gofs::j(&[&a.evidence, p])).is_ok(),
            "evidence: no {p}"
        );
    }
    assert!(
        a.memory_image && !a.staged[0].saved.is_empty(),
        "memory image {}, staged copy {:?}",
        a.memory_image,
        a.staged[0].saved
    );
    let b = std::fs::read(gofs::j(&[&a.evidence, "autopsy.json"])).unwrap();
    let saved: Autopsy = serde_json::from_slice(&b).unwrap();
    assert!(
        saved.answer == alerts::ANSWER_READ && saved.finished.is_some(),
        "autopsy.json: {}",
        String::from_utf8_lossy(&b)
    );
    // On Windows the mode bits say nothing: the folder is kept to SYSTEM and
    // Administrators by the access list it inherits from ABA's data folder
    // (config::lock_data_dir). Go's mode check is for other systems only.

    // The shareable export: the token, the webhook, the connection and the
    // address in its file; not the mail address from its memory.
    let alert = Alert {
        id: "x".into(),
        time: Some(Local::now()),
        process: Some(Process {
            image: w.exe.clone(),
            sha256: "ab".into(),
            ..Default::default()
        }),
        autopsy: Some(a.clone()),
        ..Default::default()
    };
    let ioc = make_ioc(&alert, &w.home);
    let all = ioc
        .sending
        .iter()
        .map(|s| s.value.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        all.contains(&tok())
            && all.contains("panel.example.org")
            && all.contains("185.199.1.7:443")
            && !all.contains("mail.example.com"),
        "export = {all}"
    );
    assert!(
        ioc.file.as_ref().unwrap().path.starts_with('~'),
        "home folder not hidden: {}",
        ioc.file.as_ref().unwrap().path
    );
    let out = String::from_utf8(marshal_ioc(&ioc).unwrap()).unwrap();
    assert!(
        !out.contains(&w.home)
            && !out.contains(&w.home.replace('\\', "\\\\"))
            && !(out.contains("memory") && out.contains("pid-900")),
        "export leaks: {out}"
    );
    let txt = plain_text(&Alert {
        id: "x".into(),
        autopsy: Some(a),
        ..Default::default()
    });
    assert!(txt.contains("Real data it opened"), "report:\n{txt}");
    let _ = &w.real;
}

#[test]
fn run_no_sign_when_only_baits_were_staged() {
    let w = new_world(false);
    let a = w.run(true);
    assert_eq!(
        a.answer,
        alerts::ANSWER_NO_SIGN,
        "{} {:?} {:?}",
        a.headline,
        a.unsure,
        a.leads
    );
}

#[test]
fn run_not_held_is_a_lead() {
    let w = new_world(true);
    let a = w.run(false);
    assert_eq!(a.answer, alerts::ANSWER_UNKNOWN, "{}", a.headline);
    assert!(
        a.leads
            .first()
            .is_some_and(|l| l.contains("byte-for-byte copy of your Chrome")),
        "leads = {:?}",
        a.leads
    );
}

#[test]
fn run_without_service() {
    let w = new_world(false);
    let c = Case {
        alert_id: "a".into(),
        pid: 900,
        bait_at: Some(Local::now()),
        stores: vec![w.store.clone()],
        ..Default::default()
    };
    let start = w.start;
    let a = run(
        c,
        &Hooks {
            started_at: Some(Arc::new(move |_| Ok(start))),
            ..Default::default()
        },
    );
    assert!(
        a.answer == alerts::ANSWER_UNKNOWN && a.headline.contains("flight recorder"),
        "answer {}: {}",
        a.answer,
        a.headline
    );
}

/// The hooks into this PC are wired to procinfo and the real folders: built,
/// never run here (they'd read other processes and the real staging folders).
#[test]
fn system_hooks_point_at_this_pc() {
    let h = system_hooks(true);
    assert!(h.memory_image && h.evidence_dir == paths::evidence_dir());
    assert!(h.recorder.is_none() && h.network.is_none());
    let c = Case {
        user: UserInfo {
            local_app_data: r"C:\Users\x\AppData\Local".into(),
            roaming_app_data: r"C:\Users\x\AppData\Roaming".into(),
            downloads: r"C:\Users\x\OneDrive\Downloads".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let dirs = default_staging_dirs(&c);
    assert_eq!(dirs[0].path, r"C:\Users\x\AppData\Local\Temp");
    assert!(
        dirs.iter().all(|d| !d.path.contains("OneDrive")),
        "{dirs:?}"
    );
    assert_eq!(
        startup_dirs(&c)[0],
        r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    );
}

/// A full autopsy of a real process with the real hooks: other processes'
/// memory, the real Temp, Startup and evidence folders.
#[test]
#[ignore = "VM only"]
fn run_with_system_hooks() {
    let mut child = std::process::Command::new("cmd.exe")
        .args(["/c", "ping", "-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let c = Case {
        alert_id: "vm-test".into(),
        test: true,
        pid: child.id(),
        bait_at: Some(Local::now()),
        ..Default::default()
    };
    let h = Hooks {
        evidence_dir: String::new(), // nothing written to ABA's data folder
        ..system_hooks(false)
    };
    let a = run(c, &h);
    let _ = child.kill();
    let _ = child.wait();
    assert!(a.memory_scanned > 0, "{:?}", a.notes);
}
