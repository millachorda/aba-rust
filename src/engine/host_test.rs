//! Go: `host_windows_test.go`. Every browser here is the fake's: what's on
//! disk lives in a temporary folder.

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;

use super::Engine;
use super::embedded_test::chrome_user;
use super::engine_test::*;
use crate::alerts::{self, Alert};
use crate::autopsy::Case;
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_LEFT_RUNNING, TIER_CRITICAL, TIER_INFO,
};
use crate::detect::Op;
use crate::procinfo::{Ancestor, BrowserInstance};
use crate::trust;

pub(super) const CHROME_EXE: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
pub(super) const GHOST_EXE: &str = r"C:\Users\bob\AppData\Local\Temp\x\ghost.exe";
pub(super) const EXPLORER_EXE: &str = r"C:\Windows\explorer.exe";
pub(super) const PYTHON_EXE: &str =
    r"C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe";
pub(super) const BRAVE_EXE: &str =
    r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe";
pub(super) const EDGE_EXE: &str = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

/// browserUser is chromeUser with a Chrome running: its main process (1000)
/// and two of its own (1001, 1002), started by starter (0: it has exited).
/// The engine doesn't wait for Chrome to adopt the folder (see ADOPT_WAIT).
/// Keep the TempDir for as long as the test runs.
pub(super) fn browser_user(
    preset: &str,
    starter: u32,
    starter_image: &str,
    m: impl FnOnce(&mut BrowserInstance),
) -> (Engine, Arc<Fake>, String, BrowserInstance, TempDir) {
    let (e, f) = setup(preset);
    let (bait, _, dir) = chrome_user(&e);
    let mut st = state_with_all();
    st.baits.insert(
        "chrome-profile".into(),
        bait_state(
            "chrome-profile",
            "extra profile inside your Chrome",
            &[&bait, &cookies_of(&bait)],
        ),
    );
    reconfigure(&e, &st);
    e.lock().adopt_wait = Duration::ZERO;
    let mut b = BrowserInstance {
        main: 1000,
        main_create: 1,
        image: CHROME_EXE.into(),
        command_line: format!("\"{CHROME_EXE}\""),
        pids: vec![1000, 1001, 1002],
        starter,
        starter_image: starter_image.into(),
        starter_create: 1,
        starter_gone: starter == 0,
        ..Default::default()
    };
    m(&mut b);
    {
        let mut s = f.s();
        for &p in &b.pids {
            s.browsers.insert(p, b.clone());
            s.images.insert(p, b.image.clone());
        }
    }
    signed(&f, &b.image, "Google LLC");
    signed(&f, EXPLORER_EXE, "Microsoft Windows");
    signed(&f, PYTHON_EXE, "Python Software Foundation");
    {
        let mut s = f.s();
        if starter != 0 {
            s.images.insert(starter, starter_image.into());
            s.parents.insert(
                b.main,
                vec![anc(starter, starter_image), anc(4410, EXPLORER_EXE)],
            );
        }
        s.images.insert(4410, EXPLORER_EXE.into());
    }
    (e, f, bait, b, dir)
}

pub(super) fn anc(pid: u32, image: &str) -> Ancestor {
    Ancestor {
        pid,
        image: image.into(),
        create_time: 1,
    }
}

pub(super) fn suspended(b: &mut BrowserInstance) {
    b.created_suspended = true;
}

pub(super) fn cookies_of(bait: &str) -> String {
    format!(
        r"{}Network\Cookies",
        bait.strip_suffix("Login Data").unwrap_or(bait)
    )
}

fn frozen_pids(f: &Fake) -> Vec<u32> {
    f.st().frozen.iter().map(|x| x.pid).collect()
}

fn not_trustable(a: &Alert) -> bool {
    let (_, why) = trust::rule(a);
    !why.is_empty() && !trust::one_click(a)
}

fn pid_of(a: &Alert) -> u32 {
    a.process.as_ref().map_or(0, |p| p.pid)
}

// The technique: a stealer starts the genuine Chrome suspended, runs its code
// inside it, and that code goes through every profile. That Chrome is frozen,
// all of it, from its main process, with the stealer; the stealer's internet
// is cut, Chrome's isn't (your own Chrome windows would lose it).
#[test]
fn browser_created_suspended_is_frozen_with_its_starter() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1001, CHROME_EXE, &bait, 1)); // one of its own processes opened it
    let a = only(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL
            && a.verdict.host
            && !a.verdict.keep_running
            && a.did(&ACTION_FREEZE),
        "alert: {a:?}"
    );
    {
        let s = f.s();
        assert!(
            s.suspended == [1000, 900],
            "want Chrome frozen from its main process, then ghost.exe: {:?}",
            s.suspended
        );
    }
    let fr = frozen_pids(&f);
    assert!(
        has(&fr, 1000) && has(&fr, 900),
        "on record as frozen (what `aba kill` ends): {fr:?}"
    );
    assert!(
        f.s().blocked == [GHOST_EXE],
        "blocked {:?}: want the stealer, never chrome.exe",
        f.s().blocked
    );
    for want in ["started suspended by ghost.exe", "never ran as a browser"] {
        assert!(
            a.summary.contains(want),
            "summary {:?} lacks {want:?}",
            a.summary
        );
    }
    assert_eq!(
        a.title,
        "Possible stealer: a Chrome started suspended by ghost.exe read your bait"
    );
    assert!(
        not_trustable(&a),
        "a browser going through a fake profile must never be trusted from the alert"
    );
    let desktop = f.s().desktop.clone();
    assert_eq!(desktop.len(), 1, "popups: {desktop:?}");
}

// A signed runtime that creates a suspended browser which then goes through a
// fake profile is the injector too (a Python script): frozen with it.
#[test]
fn runtime_that_started_a_suspended_browser_is_frozen() {
    let (e, f, bait, _, _d) = browser_user("balanced", 901, PYTHON_EXE, suspended);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let s = f.s();
    assert!(
        has(&s.suspended, 901),
        "python.exe that created the suspended Chrome: suspended {:?}",
        s.suspended
    );
    for b in &s.blocked {
        assert!(
            b != CHROME_EXE && b != PYTHON_EXE,
            "blocked {:?}: Chrome never; a signed runtime isn't blocked for everyone either",
            s.blocked
        );
    }
}

// Started hidden by an unsigned program: the same.
#[test]
fn browser_started_hidden_by_a_stealer() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, |b| {
        b.hidden = vec!["it was told to keep its window hidden".into()];
    });
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.tier == TIER_CRITICAL
            && has(&s.suspended, 1000)
            && has(&s.suspended, 900)
            && s.asked == 0,
        "alert {a:?}, suspended {:?}, window checks {}",
        s.suspended,
        s.asked
    );
    assert!(
        a.summary.contains("started hidden by ghost.exe") && s.blocked == [GHOST_EXE],
        "summary {:?}, blocked {:?}",
        a.summary,
        s.blocked
    );
}

// Started normally by Explorer, but with no window on your screen (a headless
// copy someone else drives): the instance is frozen, Explorer never; nothing
// is blocked.
#[test]
fn browser_with_no_window_is_frozen_alone() {
    let (e, f, bait, b, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().parents.insert(b.main, vec![anc(4410, EXPLORER_EXE)]);
    f.s().visible.insert(1000, false);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.tier == TIER_CRITICAL && !a.verdict.keep_running && s.suspended == [1000],
        "alert {a:?}, suspended {:?}",
        s.suspended
    );
    assert!(
        s.blocked.is_empty() && !a.did(&ACTION_BLOCK_PROGRAM),
        "blocked {:?}",
        s.blocked
    );
    assert!(
        a.summary.contains("has no window on your screen"),
        "summary: {:?}",
        a.summary
    );
}

// The browser you're using: started by you, with a window. Something in it
// went through the fake profile (an add-on, injected code). It's never frozen
// or killed, in any preset: its internet is cut instead, and you're told so.
// No autopsy: it reads your real cookies all day.
#[test]
fn the_browser_youre_using_keeps_running() {
    for preset in ["balanced", "strict"] {
        let (e, f, bait, _, _d) = browser_user(preset, 4410, EXPLORER_EXE, |_| {});
        f.s().visible.insert(1000, true);
        e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
        let a = only(&f).unwrap();
        assert!(
            a.tier == TIER_CRITICAL && a.verdict.host && a.verdict.keep_running,
            "{preset}: alert {a:?}"
        );
        {
            let s = f.s();
            assert!(
                s.suspended.is_empty()
                    && s.resumed.is_empty()
                    && s.killed.is_empty()
                    && !a.did(&ACTION_FREEZE),
                "{preset}: suspended {:?} resumed {:?} killed {:?}",
                s.suspended,
                s.resumed,
                s.killed
            );
            assert!(
                s.blocked == [CHROME_EXE]
                    && a.did(&ACTION_BLOCK_PROGRAM)
                    && a.did(&ACTION_LEFT_RUNNING),
                "{preset}: blocked {:?}, actions {:?}",
                s.blocked,
                a.actions
            );
            assert!(
                preset != "strict" || s.isolated == 1,
                "strict isolates the PC as usual: {}",
                s.isolated
            );
        }
        assert!(
            a.summary
                .contains("cut the internet of every Chrome window")
                && a.title.starts_with("Something inside your Chrome"),
            "{preset}: {:?} / {:?}",
            a.title,
            a.summary
        );
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            f.s().cases.is_empty(),
            "{preset}: an autopsy of the browser you're using"
        );
        assert!(
            not_trustable(&a),
            "{preset}: one click must not trust chrome.exe for its fake profile"
        );
    }
}

// Visibility unknown (the check failed): treated as yours, never as hidden.
#[test]
fn unknown_visibility_is_never_hidden() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    let s = f.s();
    assert!(
        a.as_ref().is_some_and(|a| a.verdict.keep_running)
            && s.suspended.is_empty()
            && s.asked == 1,
        "alert {a:?}, suspended {:?}, asked {}",
        s.suspended,
        s.asked
    );
}

// Alert only: you're told, nothing is done, whichever browser it is.
#[test]
fn browser_host_alert_only() {
    let (e, f, bait, _, _d) = browser_user("alert", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    {
        let s = f.s();
        assert!(
            a.as_ref()
                .is_some_and(|a| a.tier == TIER_CRITICAL && a.actions.is_empty())
                && s.blocked.is_empty()
                && s.suspended.is_empty()
                && s.desktop.len() == 1,
            "alert {a:?}, blocked {:?}",
            s.blocked
        );
    }
    let (e, f, bait, _, _d) = browser_user("alert", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    let s = f.s();
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.actions.is_empty())
            && s.suspended.is_empty()
            && s.desktop.len() == 1,
        "alert only, stealer's browser: {a:?}"
    );
}

// Already gone when ABA looked: no browser you use comes and goes in a
// moment. Critical; nothing to freeze, and Chrome's internet isn't cut.
#[test]
fn browser_gone_before_aba_looked() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    f.s().gone.insert(1000, true);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f).unwrap();
    let s = f.s();
    assert!(
        a.tier == TIER_CRITICAL && a.verdict.host && s.suspended.is_empty() && s.blocked.is_empty(),
        "alert {a:?}, suspended {:?}, blocked {:?}",
        s.suspended,
        s.blocked
    );
    assert!(
        a.summary.contains("already exited")
            && !a.did(&ACTION_FREEZE)
            && !a.did(&ACTION_BLOCK_PROGRAM),
        "summary {:?}, actions {:?}",
        a.summary,
        a.actions
    );
}

// Its processes each open fake profile files: one alert, one freeze, one
// popup, per browser instance (a second suspension would survive `aba
// resume`).
#[test]
fn one_alert_per_browser_instance() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    e.handle_access(&ev(1002, CHROME_EXE, &cookies_of(&bait), 1));
    e.handle_access(&ev(1000, CHROME_EXE, &cookies_of(&bait), 1));
    let a = only(&f).unwrap();
    {
        let s = f.s();
        assert!(
            s.saved.len() == 1
                && s.desktop.len() == 1
                && s.suspended.len() == 2
                && a.baits.len() == 2,
            "alerts {}, popups {}, suspended {:?}, baits {}",
            s.saved.len(),
            s.desktop.len(),
            s.suspended,
            a.baits.len()
        );
    }

    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1001, CHROME_EXE, &bait, 1));
    e.handle_access(&ev(1002, CHROME_EXE, &cookies_of(&bait), 1));
    let s = f.s();
    assert!(
        s.saved.len() == 1 && s.desktop.len() == 1 && s.blocked.len() == 1 && s.asked == 1,
        "the browser you're using: alerts {}, popups {}, blocked {:?}, window checks {}",
        s.saved.len(),
        s.desktop.len(),
        s.blocked,
        s.asked
    );
}

// Two of its processes reported at once, by different workers: still one.
#[test]
fn one_alert_per_browser_instance_at_once() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    let cookies = cookies_of(&bait);
    std::thread::scope(|sc| {
        sc.spawn(|| e.handle_access(&ev(1001, CHROME_EXE, &bait, 1)));
        sc.spawn(|| e.handle_access(&ev(1002, CHROME_EXE, &cookies, 1)));
    });
    let s = f.s();
    assert!(
        s.saved.len() == 1 && s.desktop.len() == 1 && s.asked == 1,
        "alerts {}, popups {}, window checks {}",
        s.saved.len(),
        s.desktop.len(),
        s.asked
    );
}

// You added a profile and Chrome reached that folder's name: it writes that
// down a moment after it opens the folder. Then it's Chrome's own data.
#[test]
fn browser_adopting_the_folder_meanwhile() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    let local_state = format!(
        "{}Local State",
        bait.strip_suffix(r"Profile 23\Login Data").unwrap()
    );
    f.s().on_visible = Some(Arc::new(move || {
        let _ = fs::write(
            &local_state,
            r#"{"profile":{"info_cache":{"Default":{},"Profile 23":{"name":"Work"}}}}"#,
        );
    }));
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    let s = f.s();
    assert!(
        a.as_ref()
            .is_some_and(|a| a.kind == alerts::KIND_DECOY_RETIRED && !a.verdict.keep_running)
            && s.retired.len() == 1
            && s.blocked.is_empty(),
        "alert {a:?}, retired {:?}, blocked {:?}",
        s.retired,
        s.blocked
    );
}

// A browser installed in your own folders looks unsigned in a user folder
// until its signature is checked: it isn't frozen on that first guess.
#[test]
fn per_user_browser_not_frozen_on_the_first_guess() {
    let (e, f, bait, _, _d) = browser_user("strict", 4410, EXPLORER_EXE, |_| {});
    let per_user = format!(
        r"{}\Google\Chrome\Application\chrome.exe",
        cur_cfg(&e).user.local_app_data.trim_end_matches('\\')
    );
    {
        let mut s = f.s();
        for p in [1000, 1001, 1002] {
            s.images.insert(p, per_user.clone());
            if let Some(b) = s.browsers.get_mut(&p) {
                b.image = per_user.clone();
            }
        }
    }
    signed(&f, &per_user, "Google LLC");
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1000, &per_user, &bait, 1));
    let a = only(&f);
    let s = f.s();
    assert!(
        a.as_ref().is_some_and(|a| a.verdict.keep_running)
            && s.suspended.is_empty()
            && s.resumed.is_empty(),
        "alert {a:?}, suspended {:?}, resumed {:?}",
        s.suspended,
        s.resumed
    );
}

// Inside the open: a browser the quick facts show isn't yours is frozen right
// there, from its main process, with its starter; the browser you're using
// (or one that needs its windows checked) is left to the event log, in strict
// too.
#[test]
fn instant_decisions_for_a_browser() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    instant_freeze(&e);
    let (ok, why) = e.decide_instant_op_why(1001, &bait, Op::Read);
    assert!(ok, "a suspended Chrome started by ghost.exe: {why}");
    let (roots, inst) = e.instant_roots(1001);
    assert!(
        inst && roots == [1000, 900],
        "roots {roots:?} (instance {inst})"
    );
    // The service freezes those and reports it; the event log's reports of
    // what its processes did then join that alert.
    e.claim_all(&[1000, 1001, 1002, 900]);
    e.handle_open(1001, &bait, now(), &[1000, 1001, 1002, 900]);
    e.handle_access(&ev(1002, CHROME_EXE, &cookies_of(&bait), 1));
    let a = only(&f);
    {
        let s = f.s();
        assert!(
            s.saved.len() == 1
                && s.suspended.is_empty()
                && a.as_ref().is_some_and(|a| a.instant && a.baits.len() == 2),
            "alerts {}, suspended again {:?}, alert {a:?}",
            s.saved.len(),
            s.suspended
        );
        assert!(s.blocked == [GHOST_EXE], "blocked {:?}", s.blocked);
    }

    for preset in ["balanced", "strict"] {
        let (e, f, bait, _, _d) = browser_user(preset, 4410, EXPLORER_EXE, |_| {});
        instant_freeze(&e);
        f.s().visible.insert(1000, true);
        let (ok, why) = e.decide_instant_op_why(1000, &bait, Op::Read);
        assert!(
            !ok,
            "{preset}: the browser you're using frozen inside the open ({why})"
        );
        assert_eq!(
            f.s().asked,
            0,
            "{preset}: the window check is the event log's (it takes a while)"
        );
    }
    let (e, _f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |b| {
        b.flags = vec!["--headless".into()];
    });
    instant_freeze(&e);
    assert!(
        !e.decide_instant_op_why(1000, &bait, Op::Read).0,
        "only switches on its command line: its windows decide, in the event log"
    );
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    instant_freeze(&e);
    f.s().gone.insert(1000, true);
    assert!(
        !e.decide_instant_op_why(1000, &bait, Op::Read).0,
        "a process that has exited"
    );
}

// You add a profile and the browser reaches the fake's folder name: the
// browser you're using deletes the fake's files, makes the folder a real
// profile, and lists it seconds later. That's the browser at work, not a
// stealer: no internet cut, plain words, and the fake profile is moved.
#[test]
fn browser_taking_the_folder_for_a_new_profile() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.lock().take_wait = Duration::from_secs(3);
    let prof = bait.strip_suffix(r"\Login Data").unwrap().to_string();
    std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            let _ = fs::create_dir_all(format!(r"{prof}\Sessions"));
            let _ = fs::write(format!(r"{prof}\Secure Preferences"), "{}");
        });
        e.handle_access(&ev(1000, CHROME_EXE, &bait, 0x10000)); // delete
        e.handle_access(&ev(1000, CHROME_EXE, &cookies_of(&bait), 0x10000)); // and the next file: same alert
    });
    let a = only(&f).unwrap();
    {
        let s = f.s();
        assert!(
            s.saved.len() == 1
                && a.kind == alerts::KIND_DECOY_RETIRED
                && s.retired.len() == 1
                && s.blocked.is_empty()
                && s.suspended.is_empty(),
            "alert {a:?}, alerts {}, retired {:?}, blocked {:?}",
            s.saved.len(),
            s.retired,
            s.blocked
        );
    }
    for bad in ["stealer", "Possible", "wiper", "ransomware"] {
        assert!(
            !format!("{} {}", a.title, a.summary).contains(bad),
            "{bad:?} in {:?} / {:?}",
            a.title,
            a.summary
        );
    }
    assert!(
        a.summary.contains("for a profile you added") && a.summary.contains("new fake profile"),
        "summary: {:?}",
        a.summary
    );

    // Going to delete the fake's files without making the folder a profile:
    // after the longer wait, the browser you use is cut off as usual.
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.lock().take_wait = Duration::from_millis(200);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 0x10000));
    let a = only(&f);
    {
        let s = f.s();
        assert!(
            a.as_ref().is_some_and(|a| a.verdict.keep_running)
                && s.blocked.len() == 1
                && s.retired.is_empty(),
            "not taken: {a:?}, blocked {:?}",
            s.blocked
        );
    }

    // A plain read isn't given the long wait.
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.lock().take_wait = Duration::from_secs(5);
    let start = Instant::now();
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    assert!(
        start.elapsed() <= Duration::from_secs(2) && only(&f).unwrap().verdict.keep_running,
        "a read waited {:?}",
        start.elapsed()
    );
}

// The VM's timeline of Brave's own "Add profile" reaching the fake's name: the
// three files deleted at +0.09/0.17/0.24 s, the folder gone at +0.28 s, the
// window check at +0.42 s, the folder made anew as a real profile at +1.3 s,
// listed in Local State only at +10.1 s. ABA must recognise the folder taken
// from disk well before its wait ends, cut nothing, and raise one plain alert.
#[test]
fn profile_added_in_the_browser_timeline() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    let prof = bait.strip_suffix(r"\Login Data").unwrap().to_string();
    let web_data = format!(r"{prof}\Web Data");
    let cookies = cookies_of(&bait);
    // The fake profile on disk first: the temporary folder's path may have an
    // 8.3 short name in it, which paths::key only spells out for files that
    // exist.
    fs::create_dir_all(format!(r"{prof}\Network")).unwrap();
    for p in [&bait, &cookies, &web_data, &format!(r"{prof}\Preferences")] {
        fs::write(p, "fake").unwrap();
    }
    let mut st = state_with_all();
    st.baits.insert(
        "chrome-profile".into(),
        bait_state(
            "chrome-profile",
            "extra profile inside your Chrome",
            &[&bait, &cookies, &web_data],
        ),
    );
    reconfigure(&e, &st);
    let start = Instant::now();
    // (The scope also waits for the "browser" to finish making its profile
    // before the temporary folder is removed.)
    std::thread::scope(|sc| {
        let hs: Vec<_> = [&bait, &cookies, &web_data]
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                let e = &e;
                sc.spawn(move || {
                    std::thread::sleep(Duration::from_millis(90 + 75 * i as u64));
                    e.handle_access(&ev(1000, CHROME_EXE, p, 0x10000));
                })
            })
            .collect();
        let prof = &prof;
        sc.spawn(move || {
            std::thread::sleep(Duration::from_millis(280));
            let _ = fs::remove_dir_all(prof);
            std::thread::sleep(Duration::from_millis(1020)); // +1.3 s: a real profile
            let _ = fs::create_dir_all(format!(r"{prof}\Network"));
            for n in [
                "Preferences",
                "Secure Preferences",
                "Extension State",
                "Login Data",
                "Web Data",
                r"Network\Cookies",
            ] {
                let _ = fs::write(format!(r"{prof}\{n}"), "real");
            }
            let _ = fs::create_dir_all(format!(r"{prof}\Sessions"));
        });
        for h in hs {
            h.join().unwrap();
        }
        let took = start.elapsed();
        let a = only(&f);
        let s = f.s();
        assert!(
            s.saved.len() == 1
                && a.as_ref()
                    .is_some_and(|a| a.kind == alerts::KIND_DECOY_RETIRED)
                && s.blocked.is_empty()
                && s.suspended.is_empty()
                && s.retired.len() == 1,
            "alerts {}, alert {a:?}, blocked {:?}, retired {:?}",
            s.saved.len(),
            s.blocked,
            s.retired
        );
        let a = a.unwrap();
        assert!(
            took <= Duration::from_secs(4)
                && a.tier == TIER_INFO
                && !format!("{}{}", a.title, a.summary).contains("stealer"),
            "took {took:?}; {}: {:?} / {:?}",
            a.tier,
            a.title,
            a.summary
        );
        assert_eq!(
            a.baits.len(),
            3,
            "the three deletes in one alert: {:?}",
            a.baits
        );
    });
}

// After `aba resume` gave the browser you're using its internet back, the same
// browser going through the fake profile again (here from its network
// service, one of its own processes) is a new alert, and its internet is cut
// again: not a line added to the old one.
#[test]
fn again_after_resume_is_a_new_alert() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    f.s().cmdlines.insert(
        1002,
        format!("\"{CHROME_EXE}\" --type=utility --utility-sub-type=network.mojom.NetworkService"),
    );
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let first = only(&f).unwrap();
    assert!(
        first.verdict.keep_running && f.s().blocked.len() == 1,
        "first: {first:?}"
    );
    // `aba resume <id>`: its internet is back.
    f.st().blocked.clear();
    e.handle_access(&ev(1002, CHROME_EXE, &bait, 1));
    {
        let s = f.s();
        assert!(
            s.saved.len() == 2 && s.blocked.len() == 2 && s.desktop.len() == 2,
            "after resume: alerts {}, blocked {:?}, popups {}",
            s.saved.len(),
            s.blocked,
            s.desktop.len()
        );
        for a in s.saved.values() {
            assert!(
                a.id == first.id
                    || (a.verdict.keep_running
                        && pid_of(a) == 1002
                        && a.did(&ACTION_BLOCK_PROGRAM)),
                "second: {a:?}"
            );
        }
    }
    // While the block is still in place, the same reads do join.
    e.handle_access(&ev(1001, CHROME_EXE, &cookies_of(&bait), 1));
    assert_eq!(
        f.s().saved.len(),
        2,
        "a read while it's still cut off made a third alert"
    );
}

// The title and reasons say what gave the browser away, and never that it was
// "hidden" or not the one you use when that isn't what ABA saw.
#[test]
fn browser_alert_says_what_gave_it_away() {
    let cmd_exe = r"C:\Windows\System32\cmd.exe";
    type Mod = fn(&mut BrowserInstance);
    let cases: [(&str, &str, u32, &str, Mod, bool); 4] = [
        (
            "created suspended",
            "a Chrome started suspended by ghost.exe",
            900,
            GHOST_EXE,
            suspended,
            false,
        ),
        (
            "hidden",
            "a Chrome started hidden by ghost.exe",
            900,
            GHOST_EXE,
            |b| b.hidden = vec!["it was told to keep its window hidden".into()],
            false,
        ),
        (
            "no window",
            "a Chrome with no window on your screen",
            4410,
            EXPLORER_EXE,
            |_| {},
            false,
        ),
        (
            "started from cmd.exe",
            "a Chrome started by cmd.exe",
            905,
            cmd_exe,
            |_| {},
            true,
        ),
    ];
    for (name, title, starter, image, m, visible) in cases {
        let (e, f, bait, b, _d) = browser_user("balanced", starter, image, m);
        signed(&f, cmd_exe, "Microsoft Windows");
        f.s().parents.insert(b.main, vec![anc(starter, image)]);
        f.s().visible.insert(1000, visible);
        e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
        let a = only(&f);
        assert!(
            a.as_ref()
                .is_some_and(|a| a.did(&ACTION_FREEZE) && a.title.contains(title)),
            "{name}: {a:?}"
        );
        let a = a.unwrap();
        let all = format!("{} {}", a.title, a.verdict.reasons.join(" "));
        for wrong in ["hidden copy", "windows you use"] {
            assert!(!all.contains(wrong), "{name}: {wrong:?} in {all}");
        }
        assert!(
            name == "hidden" || !a.title.contains("hidden"),
            "{name}: {:?}",
            a.title
        );
    }
}

// Caught inside its open, then resumed by you: the next read the event log
// reports is a new alert and a new freeze, not a line in the old one.
#[test]
fn instant_catch_resumed_then_reads_again() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    image(&f, 100, STEALER);
    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "not frozen inside the open"
    );
    e.handle_open(100, DESKTOP_BAIT, now(), &[100]);
    {
        let mut st = f.st(); // `aba resume <id>`
        st.frozen.clear();
        st.blocked.clear();
    }
    e.handle_access(&ev(100, STEALER, DISCORD_BAIT, 1));
    let s = f.s();
    assert!(
        s.saved.len() == 2 && s.suspended.len() == 1,
        "alerts {}, suspended {:?}",
        s.saved.len(),
        s.suspended
    );
}

// Caught inside its open and resumed by you within seconds; only then does the
// event log report that same open (on a busy machine it has come 3.7 s late).
// That's the case you already answered: no second alert, no new freeze. The
// same for the browser you use after its internet was restored.
#[test]
fn late_word_of_the_same_open_after_resume_is_not_a_new_alert() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    image(&f, 100, STEALER);
    let late = ev(100, STEALER, DESKTOP_BAIT, 1); // the open itself, as the log will tell it
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        e.decide_instant(100, DESKTOP_BAIT),
        "not frozen inside the open"
    );
    e.handle_open(100, DESKTOP_BAIT, now(), &[100]);
    {
        let mut st = f.st(); // `aba resume <id>`
        st.frozen.clear();
        st.blocked.clear();
    }
    e.handle_access(&late);
    {
        let s = f.s();
        assert!(
            s.saved.len() == 1 && s.suspended.is_empty() && s.desktop.len() == 1,
            "alerts {}, suspended {:?}, popups {}",
            s.saved.len(),
            s.suspended,
            s.desktop.len()
        );
    }

    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    let late_cookies = ev(1001, CHROME_EXE, &cookies_of(&bait), 1);
    std::thread::sleep(Duration::from_millis(20));
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    f.st().blocked.clear(); // `aba resume <id>`
    e.handle_access(&late_cookies);
    let s = f.s();
    assert!(
        s.saved.len() == 1 && s.blocked.len() == 1 && s.desktop.len() == 1,
        "browser: alerts {}, blocked {:?}, popups {}",
        s.saved.len(),
        s.blocked,
        s.desktop.len()
    );
}

// One of the browser's own processes (its network service) opening the fake
// profile is handled like the main process: the whole instance is judged,
// from its main process.
#[test]
fn a_browsers_child_is_handled_like_its_main() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1002, CHROME_EXE, &bait, 1));
    let a = only(&f);
    {
        let s = f.s();
        assert!(
            a.as_ref().is_some_and(|a| a.verdict.keep_running)
                && s.blocked.len() == 1
                && s.asked == 1,
            "network service: {a:?}, blocked {:?}, window checks {}",
            s.blocked,
            s.asked
        );
    }
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1002, CHROME_EXE, &bait, 1));
    let s = f.s();
    assert!(
        s.suspended.first() == Some(&1000),
        "frozen from its main process: {:?}",
        s.suspended
    );
}

/// threeBrowsers: Chrome (1000, a stealer's copy started by ghost.exe), Brave
/// (2000, the same) and your Edge (3000), each with a fake profile.
fn three_browsers() -> (Engine, Arc<Fake>, String, String, TempDir) {
    let (e, f, bait, _, d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    instant_freeze(&e);
    let brave_ud = bait
        .strip_suffix(r"Profile 23\Login Data")
        .unwrap()
        .replacen(r"Google\Chrome", r"BraveSoftware\Brave-Browser", 1);
    fs::create_dir_all(&brave_ud).unwrap();
    fs::write(
        format!("{brave_ud}Local State"),
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
    )
    .unwrap();
    cfg(&e, |c| {
        c.user
            .embedded
            .insert("brave-profile".into(), "Profile 13".into());
    });
    let brave_bait = format!(r"{brave_ud}Profile 13\Network\Cookies");
    let mut st = state_with_all();
    st.baits.insert(
        "chrome-profile".into(),
        bait_state(
            "chrome-profile",
            "extra profile inside your Chrome",
            &[&bait, &cookies_of(&bait)],
        ),
    );
    st.baits.insert(
        "brave-profile".into(),
        bait_state(
            "brave-profile",
            "extra profile inside your Brave",
            &[&brave_bait],
        ),
    );
    reconfigure(&e, &st);
    add_brave(&f);
    (e, f, bait, brave_bait, d)
}

fn add_brave(f: &Fake) {
    let brave = BrowserInstance {
        main: 2000,
        main_create: 1,
        image: BRAVE_EXE.into(),
        pids: vec![2000],
        created_suspended: true,
        starter: 900,
        starter_image: GHOST_EXE.into(),
        starter_create: 1,
        ..Default::default()
    };
    {
        let mut s = f.s();
        s.browsers.insert(2000, brave);
        s.images.insert(2000, BRAVE_EXE.into());
    }
    signed(f, BRAVE_EXE, "Brave Software Inc");
    image(f, 3000, EDGE_EXE);
    signed(f, EDGE_EXE, "Microsoft Corporation");
}

/// addEdge gives Edge a fake profile too, and returns its bait.
fn add_edge(e: &Engine) -> String {
    let ud = format!(
        r"{}\Microsoft\Edge\User Data\",
        cur_cfg(e).user.local_app_data
    );
    fs::create_dir_all(&ud).unwrap();
    fs::write(
        format!("{ud}Local State"),
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
    )
    .unwrap();
    cfg(e, |c| {
        c.user
            .embedded
            .insert("edge-profile".into(), "Profile 17".into());
    });
    let b = format!(r"{ud}Profile 17\Login Data");
    let mut st = state_with_all();
    st.baits.insert(
        "edge-profile".into(),
        bait_state("edge-profile", "extra profile inside your Edge", &[&b]),
    );
    reconfigure(e, &st);
    b
}

fn alert_of(f: &Fake, pid: u32) -> Option<Alert> {
    f.s().saved.values().find(|x| pid_of(x) == pid).cloned()
}

// The VM sequence with the real tool (-k -v chrome) while your Chrome and Edge
// were open: earlier catches of its Chrome and Brave copies, Edge's routine
// read of the password list, then the tool's next Chrome copy. Only that copy
// and what started it are frozen; only the starter is cut off; Edge and
// chrome.exe never.
#[test]
fn a_stealers_browser_is_frozen_alone_after_other_catches() {
    let (e, f, bait, brave_bait, _d) = three_browsers();
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    e.handle_access(&ev(2000, BRAVE_EXE, &brave_bait, 1));
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    let second = BrowserInstance {
        main: 5000,
        main_create: 1,
        image: CHROME_EXE.into(),
        pids: vec![5000],
        created_suspended: true,
        starter: 902,
        starter_image: GHOST_EXE.into(),
        starter_create: 1,
        ..Default::default()
    };
    {
        let mut s = f.s();
        s.browsers.insert(5000, second);
        s.images.insert(5000, CHROME_EXE.into());
        s.images.insert(902, GHOST_EXE.into());
        s.parents.insert(5000, vec![anc(902, GHOST_EXE)]);
    }
    e.handle_access(&ev(5000, CHROME_EXE, &cookies_of(&bait), 1));
    let a = alert_of(&f, 5000);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.verdict.host && a.verdict.swept.is_empty()),
        "the tool's next copy: {a:?}"
    );
    let a = a.unwrap();
    let frozen = f.st().frozen.clone();
    for fr in &frozen {
        assert!(
            fr.alert_id != a.id || [5000, 5001, 902].contains(&fr.pid),
            "frozen with it: {frozen:?}"
        );
    }
    let s = f.s();
    assert!(!has(&s.suspended, 3000), "Edge frozen");
    for b in &s.blocked {
        assert!(
            b != CHROME_EXE && b != EDGE_EXE && b != BRAVE_EXE,
            "blocked {:?}",
            s.blocked
        );
    }
}

// The same, then something put into the Chrome you're using goes through the
// fake profile: left running, cut off, not frozen as part of a team.
#[test]
fn the_browser_youre_using_after_other_catches() {
    let (e, f, bait, brave_bait, _d) = three_browsers();
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    e.handle_access(&ev(2000, BRAVE_EXE, &brave_bait, 1));
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    let yours = BrowserInstance {
        main: 6000,
        main_create: 1,
        image: CHROME_EXE.into(),
        pids: vec![6000, 6001],
        starter: 4410,
        starter_image: EXPLORER_EXE.into(),
        starter_create: 1,
        ..Default::default()
    };
    {
        let mut s = f.s();
        s.browsers.insert(6000, yours.clone());
        s.browsers.insert(6001, yours);
        s.images.insert(6000, CHROME_EXE.into());
        s.images.insert(6001, CHROME_EXE.into());
        s.visible.insert(6000, true);
    }
    e.handle_access(&ev(6001, CHROME_EXE, &bait, 1));
    let a = alert_of(&f, 6001);
    let s = f.s();
    assert!(
        a.as_ref().is_some_and(|a| a.verdict.keep_running)
            && !has(&s.suspended, 6000)
            && !has(&s.suspended, 6001)
            && !has(&s.suspended, 3000),
        "your Chrome: {a:?}, suspended {:?}",
        s.suspended
    );
}

// Your Edge reads the password list on its own, then code put into it goes
// through its fake profile: still the browser you're using (its own fake
// profile never counts toward a sweep). Only reads of two more apps' data make
// it a sweep.
#[test]
fn the_browser_youre_using_and_a_sweep() {
    let (e, f, _bait, _, _d) = three_browsers();
    let edge_bait = add_edge(&e);
    let yours = BrowserInstance {
        main: 3000,
        main_create: 1,
        image: EDGE_EXE.into(),
        pids: vec![3000],
        starter: 4410,
        starter_image: EXPLORER_EXE.into(),
        starter_create: 1,
        ..Default::default()
    };
    f.s().browsers.insert(3000, yours);
    f.s().visible.insert(3000, true);
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    e.handle_access(&ev(3000, EDGE_EXE, &edge_bait, 1));
    let kept = f
        .s()
        .saved
        .values()
        .any(|a| a.verdict.keep_running && pid_of(a) == 3000 && a.did(&ACTION_BLOCK_PROGRAM));
    assert!(
        kept,
        "its fake profile read after a quiet read of the password list must still be judged by the host policy (left running, cut off)"
    );
    e.handle_access(&ev(3000, EDGE_EXE, DISCORD_BAIT, 1));
    assert!(
        !has(&f.s().suspended, 3000),
        "your Edge frozen for the password list, its fake profile and one more app: {:?}",
        f.s().suspended
    );
    e.handle_access(&ev(3000, EDGE_EXE, AWS_BAIT, 1));
    assert!(
        has(&f.s().suspended, 3000),
        "three other apps' data: that's a sweep, whatever it is"
    );
}

// The VM run with all three browsers open: the tool's Chrome and Brave each
// went through their fake profile, then the person's own Edge read the
// password-list bait as it does on every start (only "info": signed,
// installed). Edge used to be frozen as the last of "3 programs together"
// reading 3 apps' data. A browser the host policy dealt with is a closed case:
// it doesn't make a stranger part of a team.
#[test]
fn host_reads_dont_make_a_stranger_a_teammate() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    instant_freeze(&e);
    // Brave too, with its own fake profile, and its own copy run by the tool.
    let brave_ud = bait
        .strip_suffix(r"Profile 23\Login Data")
        .unwrap()
        .replacen(r"Google\Chrome", r"BraveSoftware\Brave-Browser", 1);
    fs::create_dir_all(&brave_ud).unwrap();
    fs::write(
        format!("{brave_ud}Local State"),
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
    )
    .unwrap();
    cfg(&e, |c| {
        c.user
            .embedded
            .insert("brave-profile".into(), "Profile 13".into());
    });
    let brave_bait = format!(r"{brave_ud}Profile 13\Network\Cookies");
    let mut st = state_with_all();
    st.baits.insert(
        "chrome-profile".into(),
        bait_state(
            "chrome-profile",
            "extra profile inside your Chrome",
            &[&bait],
        ),
    );
    st.baits.insert(
        "brave-profile".into(),
        bait_state(
            "brave-profile",
            "extra profile inside your Brave",
            &[&brave_bait],
        ),
    );
    reconfigure(&e, &st);
    add_brave(&f);

    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    e.handle_access(&ev(2000, BRAVE_EXE, &brave_bait, 1));
    let (ok, why) = e.decide_instant_op_why(3000, DESKTOP_BAIT, Op::Read);
    assert!(!ok, "the person's Edge frozen inside its open: {why}");
    e.handle_access(&ev(3000, EDGE_EXE, DESKTOP_BAIT, 1));
    for a in f.s().saved.values() {
        assert!(
            pid_of(a) != 3000 || (a.tier != TIER_CRITICAL && a.verdict.swept.is_empty()),
            "Edge convicted by the browsers' reads: {a:?}"
        );
    }
    assert!(
        !has(&f.s().suspended, 3000) && !has(&frozen_pids(&f), 3000),
        "Edge frozen: {:?}",
        f.s().suspended
    );
}

fn wait_case(f: &Fake) -> Case {
    for _ in 0..200 {
        if let Some(c) = f.s().cases.last() {
            return c.clone();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no autopsy");
}

// A genuine browser frozen for something else (a sweep it was part of) reads
// its own profiles all day: the autopsy doesn't count those as taken. A
// browser a stealer started and ran its code in is the stealer's: what it
// opened counts.
#[test]
fn autopsy_of_a_genuine_browser_leaves_its_own_data_out() {
    let (e, f) = setup("balanced");
    image(&f, 3000, EDGE_EXE);
    signed(&f, EDGE_EXE, "Microsoft Corporation");
    for b in [DESKTOP_BAIT, DISCORD_BAIT, AWS_BAIT] {
        e.handle_access(&ev(3000, EDGE_EXE, b, 1));
    }
    let c = wait_case(&f);
    assert_eq!(
        c.own.get(&3000).map(String::as_str),
        Some("edge-profile"),
        "Edge's own data: {:?}",
        c.own
    );

    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let c = wait_case(&f);
    assert!(
        c.own.is_empty(),
        "the stealer's copy of Chrome: {:?}",
        c.own
    );
}

// The autopsy of a browser stopped as a stealer's: one that had been running
// as a browser (a visible Brave started from cmd.exe, an Edge with no window)
// gets its own data marked "can't tell"; a copy created suspended never ran
// as a browser, so everything it opened counts.
#[test]
fn autopsy_of_a_stopped_browser_knows_whether_it_ran() {
    let cmd_exe = r"C:\Windows\System32\cmd.exe";
    let (e, f, bait, b, _d) = browser_user("balanced", 905, cmd_exe, |_| {});
    signed(&f, cmd_exe, "Microsoft Windows");
    f.s().parents.insert(b.main, vec![anc(905, cmd_exe)]);
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let c = wait_case(&f);
    assert!(
        c.running.get(&1000).map(String::as_str) == Some("chrome-profile") && c.own.is_empty(),
        "a Chrome that ran as one: running {:?}, own {:?}",
        c.running,
        c.own
    );

    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let c = wait_case(&f);
    assert!(
        c.running.is_empty() && c.own.is_empty(),
        "created suspended: running {:?}, own {:?}",
        c.running,
        c.own
    );
}

// While the open is still paused: the one genuine browser among the paused
// programs that was created suspended is named, so it never gets a byte.
#[test]
fn host_suspect() {
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    image(&f, 555, r"C:\Windows\System32\notepad.exe");
    assert_eq!(e.host_suspect(&bait, &[555, 1000]), 1000, "suspect");
    assert_eq!(
        e.host_suspect(DESKTOP_BAIT, &[555, 1000]),
        0,
        "not a fake profile"
    );
    // A look-alike elsewhere isn't the browser.
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    for p in [1000, 1001, 1002] {
        image(&f, p, r"C:\Users\bob\Downloads\chrome.exe");
    }
    assert_eq!(
        e.host_suspect(&bait, &[1000]),
        0,
        "a chrome.exe outside Chrome's folder"
    );
    // The browser you're using is never named here.
    let (e, _f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    assert_eq!(
        e.host_suspect(&bait, &[1000, 1001]),
        0,
        "a browser that wasn't created suspended"
    );
    // Two at once: don't guess.
    let (e, f, bait, _, _d) = browser_user("balanced", 900, GHOST_EXE, suspended);
    let other = BrowserInstance {
        main: 2000,
        image: CHROME_EXE.into(),
        pids: vec![2000],
        created_suspended: true,
        starter_gone: true,
        ..Default::default()
    };
    f.s().browsers.insert(2000, other);
    image(&f, 2000, CHROME_EXE);
    assert_eq!(e.host_suspect(&bait, &[1000, 2000]), 0, "two candidates");
}
