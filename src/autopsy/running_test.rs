use std::collections::BTreeMap;
use std::fs::{File, FileTimes};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::{Local, TimeDelta};

use super::autopsy_test::{temp_dir, write};
use super::*;

/// A genuine Brave, running normally (started from cmd.exe), had something
/// put into it that opened the fake profile. Brave had opened its own
/// profile at startup, 9 s before the bait, and rewrote its Local State
/// meanwhile. That's not "It opened your Brave": ABA can't tell.
struct BraveWorld {
    _root: tempfile::TempDir,
    brave: Store,
    chrome: Store,
    login: String,
    chrome_login: String,
    bait: String,
    exe: String,
    start: Time,
    read_other_stores: bool,
}

fn new_brave_world() -> BraveWorld {
    let (d, root) = temp_dir();
    let start = Local::now() - TimeDelta::seconds(20);
    let ud = gofs::j(&[&root, "Brave", "User Data"]);
    let login = gofs::j(&[&ud, "Default", "Login Data"]);
    let local = gofs::j(&[&ud, "Local State"]);
    let bait = gofs::j(&[&ud, "Profile 13", "Login Data"]);
    let cud = gofs::j(&[&root, "Chrome", "User Data"]);
    let chrome_login = gofs::j(&[&cud, "Default", "Login Data"]);
    let exe = gofs::j(&[&root, "Brave", "Application", "brave.exe"]);
    write(&login, b"the person's real Brave passwords");
    write(&bait, b"SQLite format 3\x00 fake");
    write(&chrome_login, b"the person's real Chrome passwords");
    write(&exe, b"MZ brave");
    write(&local, br#"{"os_crypt":{"encrypted_key":"..."}}"#); // rewritten while it ran
    let old = SystemTime::now() - Duration::from_secs(3600);
    for p in [&login, &bait, &chrome_login, &exe] {
        let f = File::options().write(true).open(p).unwrap();
        let _ = f.set_times(FileTimes::new().set_accessed(old).set_modified(old));
    }
    let store = |id: &str, name: &str, root: &str, skip: Vec<String>| Store {
        id: id.into(),
        name: name.into(),
        kind: baits::STORE_BROWSER.into(),
        root: root.into(),
        files: vec!["Local State".into(), "*/Login Data".into()],
        skip,
    };
    BraveWorld {
        _root: d,
        brave: store(
            "brave-profile",
            "your Brave",
            &ud,
            vec!["Profile 13".into()],
        ),
        chrome: store("chrome-profile", "your Chrome", &cud, Vec::new()),
        login,
        chrome_login,
        bait,
        exe,
        start,
        read_other_stores: false,
    }
}

impl BraveWorld {
    fn run(&self, running: BTreeMap<u32, String>) -> Autopsy {
        let c = Case {
            alert_id: "20261124-140000-beef".into(),
            pid: 900,
            image: self.exe.clone(),
            tree: vec![900, 901],
            frozen: vec![900, 901, 880],
            bait_at: Some(Local::now()),
            bait_files: BTreeMap::from([(
                self.bait.clone(),
                "extra profile inside your Brave".to_string(),
            )]),
            stores: vec![self.brave.clone(), self.chrome.clone()],
            running,
            ..Default::default()
        };
        let (brave, chrome, start) = (self.brave.clone(), self.chrome.clone(), self.start);
        let (login, chrome_login, exe) = (
            self.login.clone(),
            self.chrome_login.clone(),
            self.exe.clone(),
        );
        let other = self.read_other_stores;
        let root = self.brave.root.clone();
        let cov = |s: &Store, files: i64| recorder::Coverage {
            store: s.id.clone(),
            name: s.name.clone(),
            kind: s.kind.clone(),
            files,
            watched: true,
            since: Some(start - TimeDelta::hours(1)),
            ..Default::default()
        };
        let stores = vec![cov(&brave, 2), cov(&chrome, 1)];
        let h = Hooks {
            recorder: Some(Arc::new(move |_q: &recorder::Query| {
                let read = |s: &Store, path: &str, ago: i64| {
                    let at = Local::now() - TimeDelta::seconds(ago);
                    recorder::Read {
                        store: s.id.clone(),
                        store_name: s.name.clone(),
                        kind: s.kind.clone(),
                        path: path.into(),
                        first: at,
                        last: at,
                        count: 1,
                        pid: 900,
                        image: exe.clone(),
                        via: String::new(),
                    }
                };
                let mut res = recorder::Answer {
                    stores: stores.clone(),
                    ..Default::default()
                };
                // Brave opening its own profile at startup, 9 s before the bait.
                res.reads.push(read(&brave, &login, 9));
                if other {
                    res.reads.push(read(&chrome, &chrome_login, 1));
                }
                (res, String::new())
            })),
            started_at: Some(Arc::new(move |_| Ok(start))),
            staging_dirs: Some(Arc::new(move |_: &Case| {
                vec![Dir {
                    path: root.clone(),
                    depth: 1,
                }]
            })),
            ..Default::default()
        };
        run(c, &h)
    }
}

#[test]
fn normally_running_browser_cant_be_told_apart() {
    let w = new_brave_world();
    let a = w.run(BTreeMap::from([
        (900, "brave-profile".to_string()),
        (901, "brave-profile".to_string()),
    ]));
    assert_eq!(
        a.answer,
        alerts::ANSWER_UNKNOWN,
        "{}\n{:?}",
        a.headline,
        a.summary
    );
    assert!(
        (a.headline.clone() + &a.unsure.join(" "))
            .contains("This is the genuine Brave and it had been running normally"),
        "headline {:?}, unsure {:?}",
        a.headline,
        a.unsure
    );
    assert!(
        !a.steps.is_empty(),
        "no advice for what's saved in that Brave"
    );
    for l in &a.leads {
        assert!(
            !l.contains("byte-for-byte"),
            "Brave rewriting its own Local State is no copy: {l}"
        );
    }
    assert!(
        a.reads.is_empty(),
        "its own opens counted as read: {:?}",
        a.reads
    );
}

/// One created suspended never ran as a browser: what it opened, it opened
/// for the stealer.
#[test]
fn suspended_browser_copy_still_counts() {
    let w = new_brave_world();
    let a = w.run(BTreeMap::new());
    assert!(
        a.answer == alerts::ANSWER_READ && a.headline.contains("your Brave"),
        "answer {}: {}",
        a.answer,
        a.headline
    );
}

/// A normally running Brave that also opened Chrome's data: that's read.
#[test]
fn normally_running_browser_reading_another_store() {
    let mut w = new_brave_world();
    w.read_other_stores = true;
    let a = w.run(BTreeMap::from([(900, "brave-profile".to_string())]));
    assert!(
        a.answer == alerts::ANSWER_READ
            && a.headline.contains("your Chrome")
            && !a.headline.contains("your Brave"),
        "answer {}: {}",
        a.answer,
        a.headline
    );
    let brave = a.steps.iter().any(|s| s.contains("Brave"));
    assert!(
        brave && a.unsure.join(" ").contains("genuine Brave"),
        "its own Brave still to be treated as taken: steps {:?}, unsure {:?}",
        a.steps,
        a.unsure
    );
}
