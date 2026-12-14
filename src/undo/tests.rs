use std::sync::Mutex;

use anyhow::Result;
use chrono::{DateTime, Duration, Local, TimeZone};

use super::state::Store;
use super::*;
use crate::config::{Config, Undo as UndoCfg, UndoCopy, UndoState, UndoStorage};

fn t(h: i64) -> DateTime<Local> {
    Local.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap() + Duration::hours(h)
}

fn copy(id: &str, vol: &str, h: i64) -> UndoCopy {
    UndoCopy {
        id: id.into(),
        volume: vol.into(),
        created: Some(t(h)),
        ..Default::default()
    }
}

#[test]
fn policy_defaults_and_choices() {
    let p = policy_of(&UndoCfg::default());
    assert_eq!(p.every, Duration::hours(4));
    assert_eq!(p.keep, Duration::days(3));
    assert_eq!(p.cap, 3);
    let u = UndoCfg {
        every_hours: 8,
        keep_days: 7,
        cap_percent: 15, // an earlier choice stays
        ..Default::default()
    };
    let p = policy_of(&u);
    assert_eq!(
        (p.every, p.keep, p.cap),
        (Duration::hours(8), Duration::days(7), 15)
    );
    let bad = UndoCfg {
        every_hours: 5,
        keep_days: 2,
        cap_percent: 4,
        ..Default::default()
    };
    assert_eq!(policy_of(&bad), Policy::default());
    assert_eq!(choices().every_hours, vec![2, 4, 8, 24]);
}

#[test]
fn due_schedule() {
    let p = Policy::default();
    assert!(due(&p, &[], "V", t(0)));
    let c = [copy("a", "V", 0)];
    assert!(!due(&p, &c, "V", t(3)));
    assert!(due(&p, &c, "V", t(4)));
    assert!(due(&p, &c, "W", t(1)), "other disk has no copy");
    // the clock went back more than an hour
    assert!(due(&p, &c, "V", t(-2)));
    assert!(!due(&p, &c, "V", t(0) - Duration::minutes(30)));
}

#[test]
fn room_and_text() {
    let p = Policy::default();
    let mut sp = Space {
        total: 1000,
        free: 99,
        ..Default::default()
    };
    assert_eq!(room(&p, &sp), "less than 10% of the disk is free");
    sp.free = 500;
    sp.known = true;
    sp.used = 40;
    sp.others = 10;
    assert_eq!(
        room(&p, &sp),
        "ABA's copies already take 3% of the disk, its limit"
    );
    sp.used = 39;
    assert_eq!(room(&p, &sp), "");
    assert_eq!(room(&p, &Space::default()), "");
    assert_eq!(days(Duration::hours(24)), "a day");
    assert_eq!(days(Duration::days(3)), "3 days");
    assert_eq!(days(Duration::minutes(50)), "an hour");
    assert_eq!(days(Duration::hours(5)), "5 hours");
    assert_eq!(ago(Duration::hours(47)), "47 hours");
    assert_eq!(ago(Duration::hours(73)), "3 days");
    assert_eq!(size(500), "500 bytes");
    assert_eq!(size(2048), "2 KB");
    assert_eq!(size(3 << 20), "3.0 MB");
    assert_eq!(size(5 << 29), "2.5 GB");
}

#[test]
fn prune_retention_and_cap() {
    let p = Policy::default();
    let sp = Space::default();
    let mut old = copy("old", "V", -80);
    let d = prune(&p, &[old.clone(), copy("new", "V", 0)], "V", &sp, t(1));
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].copy.id.as_str(), d[0].why.as_str()),
        ("old", "older than 3 days")
    );
    old.held = Some(t(10));
    assert!(prune(&p, &[old.clone()], "V", &sp, t(1)).is_empty(), "held");
    let future = copy("f", "V", 30);
    assert_eq!(
        prune(&p, &[future], "V", &sp, t(0))[0].why,
        "made while the clock was wrong"
    );
    let many: Vec<UndoCopy> = (0..34).map(|i| copy(&format!("c{i}"), "V", -i)).collect();
    let d = prune(&p, &many, "V", &sp, t(0));
    let ids: Vec<&str> = d.iter().map(|d| d.copy.id.as_str()).collect();
    assert_eq!(ids, ["c33", "c32"]);
    assert_eq!(d[0].why, "more than 32 copies");
    // short of room: the oldest goes, never the last one
    let short = Space {
        total: 100,
        free: 5,
        ..Default::default()
    };
    let d = prune(
        &p,
        &[copy("a", "V", -2), copy("b", "V", -1)],
        "V",
        &short,
        t(0),
    );
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].copy.id.as_str(), d[0].why.as_str()),
        ("a", "less than 10% of the disk was free")
    );
    assert!(prune(&p, &[copy("b", "V", -1)], "V", &short, t(0)).is_empty());
}

#[test]
fn hold_newest_before() {
    let c = [
        copy("a", "V", -5),
        copy("b", "V", -2),
        copy("c", "V", 1),
        copy("d", "W", -9),
    ];
    let out = hold(&c, t(0), t(100), "alert1");
    let held: Vec<&str> = out
        .iter()
        .filter(|c| c.held.is_some())
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(held, ["b", "d"]);
    assert_eq!(out[1].held_for, ["alert1"]);
    let again = hold(&out, t(0), t(50), "alert1");
    assert_eq!(again[1].held, Some(t(100)), "a hold is never shortened");
    assert_eq!(again[1].held_for.len(), 1);
}

#[test]
fn fit_limit_cases() {
    let sp = Space {
        total: 1000,
        known: true,
        max: 100,
        used: 10,
        ..Default::default()
    };
    // first time: the limit grows by what ABA wants
    let (l, set, r) = fit_limit(None, &sp, 30);
    assert_eq!((l, set), (130, true));
    assert_eq!(r.as_ref().map(|r| (r.before, r.set)), Some((100, 130)));
    // a big limit is left alone
    let big = Space {
        max: 600,
        ..sp.clone()
    };
    assert!(!fit_limit(None, &big, 30).1);
    // someone else changed it
    let rec = UndoStorage {
        before: 100,
        set: 130,
        ..Default::default()
    };
    let (_, set, r) = fit_limit(
        Some(&rec),
        &Space {
            max: 200,
            ..sp.clone()
        },
        30,
    );
    assert!(!set && r.unwrap().theirs);
    // the cap changed: ABA's own limit moves
    let at = Space {
        max: 130,
        ..sp.clone()
    };
    let (l, set, _) = fit_limit(Some(&rec), &at, 50);
    assert_eq!((l, set), (150, true));
}

#[test]
fn choose_newest_before() {
    let mk = |id: &str, h| Copy {
        id: id.into(),
        volume: "V".into(),
        created: Some(t(h)),
        ..Default::default()
    };
    let c = [mk("a", -3), mk("b", -1), mk("c", 2)];
    assert_eq!(choose(&c, "v", t(0)).unwrap().id, "b");
    assert!(choose(&c, "v", t(-5)).is_none());
}

#[test]
fn entropy_bounds() {
    assert_eq!(entropy(&[]), 0.0);
    assert_eq!(entropy(&[7; 100]), 0.0);
    let all: Vec<u8> = (0..=255).collect();
    assert!((entropy(&all) - 8.0).abs() < 1e-9);
}

struct Fake;

impl System for Fake {
    fn supported(&self) -> bool {
        true
    }
    fn volume_of(&self, _: &str) -> Result<String> {
        Ok("V".into())
    }
    fn disk_name(&self, _: &str) -> String {
        "C:".into()
    }
    fn create(&self, vol: &str) -> Result<Copy> {
        Ok(Copy {
            id: "new".into(),
            volume: vol.into(),
            created: Some(Local::now()),
            ours: true,
            kind: KIND_ABA.into(),
            ..Default::default()
        })
    }
    fn list_all(&self) -> Result<Vec<Copy>> {
        Ok(Vec::new())
    }
    fn delete(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn gone(&self, _: &str) -> bool {
        true
    }
    fn open(&self, _: &Copy) -> Result<Box<dyn Reader>> {
        anyhow::bail!("no")
    }
    fn space(&self, _: &str) -> Result<Space> {
        Ok(Space {
            total: 1000,
            free: 500,
            ..Default::default()
        })
    }
    fn resize(&self, _: &str, _: i64) -> Result<()> {
        Ok(())
    }
    fn evicted(&self, _: DateTime<Local>) -> bool {
        false
    }
    fn service_problem(&self) -> String {
        String::new()
    }
}

struct Mem(Mutex<UndoState>);

impl Store for Mem {
    fn load(&self) -> Result<UndoState> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn update(&self, f: &mut dyn FnMut(&mut UndoState) -> Result<()>) -> Result<()> {
        f(&mut self.0.lock().unwrap())
    }
}

#[test]
fn status_building() {
    let mut cfg = Config::default();
    cfg.undo.on = true;
    let st = UndoState::default();
    let s = status_from(&Fake, &cfg, &st, t(0));
    assert!(s.supported && s.on);
    assert_eq!((s.every_hours, s.keep_days, s.cap_percent), (4, 3, 3));
    assert_eq!(s.warn, "it's on, but there's no copy yet");
    let mut st = UndoState {
        copies: vec![copy("a", "V", -10)],
        last_error: "boom".into(),
        ..Default::default()
    };
    st.copies[0].held = Some(t(5));
    st.vanished = vec![copy("z", "V", -20)];
    st.storage = vec![UndoStorage {
        volume: "V".into(),
        set: 2048,
        theirs: true,
        ..Default::default()
    }];
    let s = status_from(&Fake, &cfg, &st, t(0));
    assert_eq!((s.copies, s.held), (1, 1));
    assert_eq!(
        s.warn,
        "the newest copy is 10 hours old; the last copy failed: boom"
    );
    assert_eq!(s.notes.len(), 2);
    assert!(s.notes[1].contains("on C: was changed (to 2 KB)"));
    let j = serde_json::to_value(&s).unwrap();
    assert_eq!(j["choices"]["keepDays"], serde_json::json!([1, 3, 7]));
}

#[test]
fn take_journal_and_reconcile() {
    let d = crate::config::test_dir("undo");
    let store = Mem(Mutex::new(UndoState::default()));
    let u = super::Undo {
        sys: &Fake,
        store: &store,
        dir: d.to_string_lossy().into_owned(),
    };
    let mut cfg = Config::default();
    cfg.user.documents = r"C:\Users\x\Documents".into();
    let lock = u.lock(std::time::Duration::from_secs(1)).unwrap();
    let (made, msg) = u.take(&cfg, "test").unwrap();
    assert!(made && msg == "C:", "{msg}");
    assert_eq!(store.load().unwrap().copies.len(), 1);
    // the state lost it: the journal brings it back
    store.0.lock().unwrap().copies.clear();
    u.reconcile().unwrap();
    assert_eq!(store.load().unwrap().copies[0].id, "new");
    // Windows no longer has it (Fake lists nothing): vanished
    let (gone, evicted) = u.vanished().unwrap();
    assert_eq!((gone.len(), evicted), (1, false));
    assert_eq!(store.load().unwrap().vanished.len(), 1);
    drop(lock);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn restore_never_overwrites() {
    let d = crate::config::test_dir("undo-restore");
    let root = d.to_string_lossy().into_owned();
    let src = d.join("copy.txt");
    std::fs::write(&src, b"original").unwrap();
    let dst = d.join("f.txt");
    std::fs::write(&dst, b"encrypted!").unwrap();
    let done = plan::restore_one(
        &root,
        src.to_str().unwrap(),
        dst.to_str().unwrap(),
        8,
        "before undo",
    )
    .unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"original");
    assert!(done.kept.ends_with("f (before undo).txt"), "{}", done.kept);
    assert_eq!(std::fs::read(&done.kept).unwrap(), b"encrypted!");
    assert!(
        plan::restore_one(
            &root,
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            9,
            "before undo"
        )
        .is_err()
    );
    assert!(
        plan::free_name(dst.to_str().unwrap(), "before undo").ends_with("f (before undo 2).txt")
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(windows)]
#[test]
fn copy_ids_as_go_writes_them() {
    use windows::core::GUID;
    let g = GUID::from_u128(0x01234567_89ab_cdef_0123_456789abcdef);
    let s = super::vss_windows::guid_text(&g);
    assert_eq!(s, "{01234567-89AB-CDEF-0123-456789ABCDEF}");
    assert_eq!(super::vss_windows::parse_guid(&s), Some(g));
}

#[cfg(windows)]
#[test]
#[ignore = "VM only: lists this machine's shadow copies through VSS (admin)"]
fn real_vss_list() {
    let all = super::system().list_all().unwrap();
    println!("{all:#?}");
}

#[cfg(windows)]
#[test]
#[ignore = "admin: creates and deletes a shadow copy of C:"]
fn real_vss_create_delete() {
    let s = super::system();
    let v = s.volume_of(r"C:\").unwrap();
    let c = s.create(&v).unwrap();
    s.delete(&c.id).unwrap();
}
