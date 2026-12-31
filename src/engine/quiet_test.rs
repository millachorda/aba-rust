//! Go: `quiet_windows_test.go`.

use std::fs;

use super::engine_test::*;
use super::host_test::{CHROME_EXE, EDGE_EXE, EXPLORER_EXE, browser_user};
use crate::alerts;
use crate::config::{TIER_INFO, TIER_WARN};

// Edge reads the password list on the Desktop by itself after every start.
// ABA rates that "looks legitimate" (info): it's noted, in the history, but
// nobody is interrupted for it, the first time or any time after.
#[test]
fn legitimate_read_is_noted_quietly() {
    let (e, f) = setup("balanced");
    image(&f, 3000, EDGE_EXE);
    signed(&f, EDGE_EXE, "Microsoft Corporation");
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_INFO
            && a.status == alerts::STATUS_NOTED
            && a.actions.is_empty()),
        "alert: {a:?}"
    );
    {
        let s = f.s();
        assert!(
            s.desktop.is_empty() && s.phone.is_empty(),
            "popups {:?}, phone {:?}",
            s.desktop,
            s.phone
        );
    }
    // Later, as a new process (Edge started again), the same: still quiet.
    image(&f, 3100, EDGE_EXE);
    e.handle_access(&ev(3100, EDGE_EXE, DESKTOP_BAIT, 1));
    {
        let s = f.s();
        assert!(
            s.saved.len() == 2 && s.desktop.is_empty() && s.phone.is_empty(),
            "again: alerts {}, popups {:?}, phone {:?}",
            s.saved.len(),
            s.desktop,
            s.phone
        );
    }
    // Someone who asked for every alert on their phone still gets it there.
    cfg(&e, |c| c.phone_min_tier = TIER_INFO);
    image(&f, 3200, EDGE_EXE);
    e.handle_access(&ev(3200, EDGE_EXE, DESKTOP_BAIT, 1));
    let s = f.s();
    assert!(
        s.desktop.is_empty() && s.phone.len() == 1,
        "\"Everything\" on the phone: popups {:?}, phone {:?}",
        s.desktop,
        s.phone
    );
}

// The home screen's 30 days: each touch counts once, quiet or not.
#[test]
fn touches_are_counted_once() {
    let (e, f) = setup("balanced");
    image(&f, 3000, EDGE_EXE);
    signed(&f, EDGE_EXE, "Microsoft Corporation");
    let mut oa = ev(3000, EDGE_EXE, DESKTOP_BAIT, 1);
    let t = chrono::Local::now();
    oa.time = Some(t);
    e.handle_access(&oa);
    e.handle_access(&oa);
    assert_eq!(f.s().touched, [true], "the same open, reported twice");
    // Unsigned: an alert.
    let bad = r"C:\Users\bob\AppData\Local\Temp\x.exe";
    image(&f, 4000, bad);
    let mut oa = ev(4000, bad, DESKTOP_BAIT, 1);
    oa.time = Some(t);
    e.handle_access(&oa);
    assert_eq!(f.s().touched, [true, false]);
}

// Noted quietly as a read; it goes on to change or delete the bait: that you
// hear about.
#[test]
fn quiet_read_that_turns_destructive_is_told() {
    let (e, f) = setup("balanced");
    image(&f, 3000, EDGE_EXE);
    signed(&f, EDGE_EXE, "Microsoft Corporation");
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 0x10000)); // delete
    {
        let s = f.s();
        assert_eq!(
            s.desktop.len(),
            1,
            "a delete after a quiet read: popups {:?}",
            s.desktop
        );
        for a in s.saved.values() {
            assert!(
                a.kind != alerts::KIND_DELETE || a.status == "open",
                "the delete's alert waits for no answer: {a:?}"
            );
        }
    }

    // The same, caught inside its open (claimed): the event log says it went
    // on to delete it.
    let (e, f) = setup("balanced");
    image(&f, 3000, EDGE_EXE);
    signed(&f, EDGE_EXE, "Microsoft Corporation");
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    e.claim(3000);
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 0x10000));
    let a = only(&f).unwrap();
    assert!(
        f.s().desktop.len() == 1 && a.kind == alerts::KIND_DELETE && a.status == "open",
        "noted, then the delete: popups {:?}, alert {a:?}",
        f.s().desktop
    );
}

// Everything else is told as before: suspicious, critical, a decoy being
// retired, a test.
#[test]
fn only_legitimate_reads_are_quiet() {
    // Suspicious: a signed app in your own folders.
    let (e, f) = setup("balanced");
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f, code, "Microsoft Corporation");
    e.handle_access(&ev(200, code, DESKTOP_BAIT, 1));
    let a = only(&f);
    {
        let s = f.s();
        assert!(
            a.as_ref()
                .is_some_and(|a| a.tier == TIER_WARN && a.status == "open")
                && s.desktop.len() == 1
                && s.phone.len() == 1,
            "warn: {a:?} popups {:?} phone {:?}",
            s.desktop,
            s.phone
        );
    }
    // Critical.
    let (e, f) = setup("balanced");
    e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
    {
        let s = f.s();
        assert!(
            s.desktop.len() == 1 && s.phone.len() == 1,
            "critical: popups {:?} phone {:?}",
            s.desktop,
            s.phone
        );
    }
    // A decoy being retired (the real app reading its own data).
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    let local_state = format!(
        r"{}\Google\Chrome\User Data\Local State",
        cur_cfg(&e).user.local_app_data
    );
    fs::write(
        &local_state,
        r#"{"profile":{"info_cache":{"Default":{},"Profile 23":{"name":"Work"}}}}"#,
    )
    .unwrap();
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.kind == alerts::KIND_DECOY_RETIRED)
            && f.s().desktop.len() == 1,
        "decoy retired: {a:?} popups {:?}",
        f.s().desktop
    );
    // `aba test`.
    let (e, f) = setup("balanced");
    test_request(&f, 100);
    e.handle_access(&ev(
        100,
        r"C:\Users\bob\AppData\Local\Temp\aba-test-1.exe",
        DESKTOP_BAIT,
        1,
    ));
    assert_eq!(f.s().desktop.len(), 1, "test: popups {:?}", f.s().desktop);
}
