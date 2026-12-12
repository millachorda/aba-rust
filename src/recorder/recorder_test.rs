//! recorder_test.go. Pure logic: stores under made-up roots, nothing on disk.

use super::*;
use crate::baits::{STORE_BROWSER, STORE_WALLET};
use chrono::TimeZone;

fn t0() -> Time {
    chrono::Utc
        .with_ymd_and_hms(2026, 11, 23, 14, 0, 0)
        .unwrap()
        .with_timezone(&Local)
}

fn sec(n: i64) -> Duration {
    Duration::seconds(n)
}

fn stores() -> Vec<Store> {
    vec![
        Store {
            id: "chrome".into(),
            name: "your Chrome".into(),
            kind: STORE_BROWSER.into(),
            root: "/u/chrome".into(),
            files: vec![
                "Local State".into(),
                "*/Login Data".into(),
                "*/Cookies".into(),
            ],
            skip: vec!["Profile 23".into()],
        },
        Store {
            id: "exodus".into(),
            name: "your Exodus wallet".into(),
            kind: STORE_WALLET.into(),
            root: "/u/exodus".into(),
            files: vec!["exodus.wallet/seed.seco".into()],
            skip: vec![],
        },
    ]
}

fn fixed_now() -> Recorder {
    let mut r = Recorder::new();
    r.now = Box::new(|| t0() + Duration::hours(1));
    r
}

fn new_rec() -> Recorder {
    let r = fixed_now();
    r.set_stores(
        &stores(),
        Some(Arc::new(|p: &str| p.contains("Profile 23"))),
    );
    r.watching("chrome", 3, t0() - Duration::hours(1));
    r.watching("exodus", 1, t0() - Duration::hours(1));
    r
}

/// filepath.FromSlash
fn p(s: &str) -> String {
    s.replace('/', "\\")
}

fn open(at: Time, path: &str, pid: u32, start: Option<Time>) -> Open {
    Open {
        at: Some(at),
        path: p(path),
        pid,
        start,
        ..Default::default()
    }
}

fn member(pid: u32, start: Option<Time>) -> Vec<Member> {
    vec![Member {
        pid,
        start,
        ..Default::default()
    }]
}

fn query(members: Vec<Member>, from: Time, to: Time) -> Query {
    Query { members, from, to }
}

#[test]
fn certain_read_by_member() {
    let r = new_rec();
    let start = t0();
    r.note(Open {
        image: "/tmp/stealer".into(),
        ..open(
            t0() + sec(2),
            "/u/chrome/Default/Login Data",
            900,
            Some(start),
        )
    });
    r.note(open(
        t0() + sec(3),
        "/u/chrome/Default/Login Data",
        900,
        Some(start),
    ));
    // The browser itself: not a member.
    r.note(open(
        t0() + sec(4),
        "/u/chrome/Default/Cookies",
        50,
        Some(t0() - Duration::hours(1)),
    ));
    let res = r.query(&query(member(900, Some(start)), start, t0() + sec(60)));
    assert_eq!(res.reads.len(), 1, "reads = {:?}", res.reads);
    let got = &res.reads[0];
    assert!(
        got.store == "chrome"
            && got.count == 2
            && got.first == t0() + sec(2)
            && got.image == "/tmp/stealer",
        "read = {got:?}"
    );
    assert!(res.doubts.is_empty(), "doubts = {:?}", res.doubts);
    for c in &res.stores {
        assert!(c.watched, "{} not watched: {}", c.store, c.why);
    }
}

#[test]
fn bait_paths_are_never_recorded() {
    let r = new_rec();
    assert!(
        r.r#match(&p("/u/chrome/Profile 23/Login Data")).is_none(),
        "the bait profile matched a real store"
    );
    r.note(open(
        t0(),
        "/u/chrome/Profile 23/Login Data",
        900,
        Some(t0()),
    ));
    assert_eq!(r.status().entries, 0);
}

#[test]
fn reused_pid_is_not_the_same_program() {
    let r = new_rec();
    // An earlier program with PID 900 opened the wallet, then exited.
    r.note(open(
        t0() - Duration::minutes(10),
        "/u/exodus/exodus.wallet/seed.seco",
        900,
        Some(t0() - Duration::minutes(20)),
    ));
    let res = r.query(&query(
        member(900, Some(t0())),
        t0() - Duration::minutes(30),
        t0() + sec(60),
    ));
    assert!(
        res.reads.is_empty() && res.doubts.is_empty(),
        "reads {:?} doubts {:?}",
        res.reads,
        res.doubts
    );
}

#[test]
fn no_start_time_goes_by_when_it_started() {
    let r = new_rec();
    // Windows' Security log has no start time: the open is after the
    // member started, and it has run since, so it's its.
    r.note(open(
        t0() + sec(5),
        "/u/exodus/exodus.wallet/seed.seco",
        900,
        None,
    ));
    // Before it started: someone else's.
    r.note(open(
        t0() - Duration::minutes(5),
        "/u/chrome/Local State",
        900,
        None,
    ));
    // A hair after it started: can't tell.
    r.note(open(
        t0() + Duration::milliseconds(10),
        "/u/chrome/Default/Cookies",
        900,
        None,
    ));
    let res = r.query(&query(
        member(900, Some(t0())),
        t0() - Duration::minutes(10),
        t0() + sec(60),
    ));
    assert!(
        res.reads.len() == 1 && res.reads[0].store == "exodus",
        "reads = {:?}",
        res.reads
    );
    assert!(
        res.doubts.len() == 1 && res.doubts[0].path == p("/u/chrome/Default/Cookies"),
        "doubts = {:?}",
        res.doubts
    );
}

#[test]
fn exited_helper_counts_through_its_parent() {
    let r = new_rec();
    // A child of the stealer opened the cookies and exited before the catch.
    r.note(Open {
        ppid: 900,
        ..open(
            t0() + sec(2),
            "/u/chrome/Default/Cookies",
            901,
            Some(t0() + sec(1)),
        )
    });
    let res = r.query(&query(member(900, Some(t0())), t0(), t0() + sec(60)));
    assert!(
        res.reads.len() == 1 && res.reads[0].via == "started by pid 900",
        "reads = {:?}",
        res.reads
    );
}

#[test]
fn unknown_opener_is_a_doubt() {
    let r = new_rec();
    r.note(open(t0() + sec(2), "/u/chrome/Default/Login Data", 0, None));
    let res = r.query(&query(member(900, Some(t0())), t0(), t0() + sec(60)));
    assert!(
        res.reads.is_empty() && res.doubts.len() == 1,
        "reads {:?} doubts {:?}",
        res.reads,
        res.doubts
    );
}

#[test]
fn exited_member_is_a_doubt() {
    let r = new_rec();
    r.note(open(
        t0() + sec(2),
        "/u/chrome/Default/Login Data",
        900,
        None,
    ));
    let res = r.query(&query(member(900, None), t0(), t0() + sec(60)));
    assert!(
        res.reads.is_empty() && res.doubts.len() == 1,
        "reads {:?} doubts {:?}",
        res.reads,
        res.doubts
    );
}

#[test]
fn coverage_over_the_window() {
    let r = fixed_now();
    r.set_stores(&stores(), None);
    r.watching("chrome", 3, t0() + sec(10)); // started watching after the program started
    r.absent("exodus", t0() - Duration::hours(1));
    let res = r.query(&query(member(1, Some(t0())), t0(), t0() + sec(60)));
    for c in &res.stores {
        match c.store.as_str() {
            "chrome" => assert!(
                !c.watched && c.why.contains("only started watching"),
                "chrome = {c:?}"
            ),
            "exodus" => assert!(c.absent && !c.watched, "exodus = {c:?}"),
            _ => {}
        }
    }

    // A watch that lapsed in the middle.
    r.watching("exodus", 1, t0() - Duration::hours(1));
    r.not_watching("exodus", t0() + sec(20), "its watch was found gone");
    r.watching("exodus", 1, t0() + sec(30));
    let res = r.query(&query(member(1, Some(t0())), t0(), t0() + sec(60)));
    for c in &res.stores {
        assert!(
            !(c.store == "exodus" && c.watched),
            "exodus watched through a gap: {c:?}"
        );
    }
}

#[test]
fn lapses() {
    let r = new_rec();
    let why = "the kernel dropped events";
    r.lost(t0() + sec(1), t0() + sec(1), why);
    r.lost(
        t0() + sec(1) + Duration::milliseconds(100),
        t0() + sec(2),
        why,
    );
    r.lost(t0() - Duration::hours(2), t0() - Duration::hours(2), "old");
    let res = r.query(&query(member(1, Some(t0())), t0(), t0() + sec(60)));
    assert!(
        res.lapses.len() == 1 && res.lapses[0].to == t0() + sec(2),
        "lapses = {:?}",
        res.lapses
    );
}

#[test]
fn bounded_and_forgetful() {
    let r = new_rec();
    for i in 0..MAX_ENTRIES + 10 {
        r.note(open(
            t0() + Duration::milliseconds(i as i64),
            "/u/chrome/Default/Cookies",
            i as u32 + 1,
            Some(t0()),
        ));
    }
    let n = r.status().entries;
    assert!(n <= MAX_ENTRIES as i64, "{n} entries kept");
    let res = r.query(&query(
        member(1, Some(t0())),
        t0(),
        t0() + Duration::hours(1),
    ));
    assert!(res.forgot.is_some(), "dropping entries wasn't remembered");
}

#[test]
fn same_pid_without_start_is_split_over_time() {
    let r = new_rec();
    r.note(open(
        t0() - Duration::hours(1),
        "/u/chrome/Local State",
        900,
        None,
    ));
    r.note(open(t0() + sec(5), "/u/chrome/Local State", 900, None));
    let res = r.query(&query(member(900, Some(t0())), t0(), t0() + sec(60)));
    assert!(
        res.reads.len() == 1 && res.reads[0].first == t0() + sec(5) && res.reads[0].count == 1,
        "reads = {:?}",
        res.reads
    );
}
