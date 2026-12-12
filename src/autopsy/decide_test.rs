use chrono::{Local, TimeDelta, TimeZone};

use super::Time;
use super::decide::{Facts, StagedFact, decide, rel_bait};
use crate::alerts::{self, Autopsy, StoreRead};
use crate::baits;
use crate::recorder::{Answer, Coverage, Doubt, Lapse, Read};

pub(super) fn start() -> Time {
    Local.with_ymd_and_hms(2026, 11, 23, 14, 0, 0).unwrap()
}

pub(super) fn bait_at() -> Time {
    start() + TimeDelta::seconds(10)
}

pub(super) fn watched_all() -> Vec<Coverage> {
    let cov = |store: &str, name: &str, kind: &str, files: i64| Coverage {
        store: store.into(),
        name: name.into(),
        kind: kind.into(),
        files,
        watched: true,
        since: Some(start() - TimeDelta::hours(1)),
        ..Default::default()
    };
    vec![
        cov("chrome-profile", "your Chrome", baits::STORE_BROWSER, 4),
        cov("exodus", "your Exodus wallet", baits::STORE_WALLET, 1),
        Coverage {
            store: "telegram".into(),
            name: "your Telegram Desktop session".into(),
            kind: baits::STORE_SESSION.into(),
            absent: true,
            ..Default::default()
        },
    ]
}

pub(super) fn read(
    store: &str,
    name: &str,
    kind: &str,
    path: &str,
    first: Time,
    pid: u32,
    count: i64,
) -> Read {
    Read {
        store: store.into(),
        store_name: name.into(),
        kind: kind.into(),
        path: path.into(),
        first,
        last: first,
        count,
        pid,
        image: String::new(),
        via: String::new(),
    }
}

pub(super) fn run(f: &Facts) -> Autopsy {
    let mut a = Autopsy::default();
    decide(f, &mut a);
    a
}

#[test]
fn answer_read() {
    let f = Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: watched_all(),
            reads: vec![
                read(
                    "chrome-profile",
                    "your Chrome",
                    baits::STORE_BROWSER,
                    "/u/Chrome/Default/Login Data",
                    start() + TimeDelta::seconds(6),
                    900,
                    1,
                ),
                read(
                    "chrome-profile",
                    "your Chrome",
                    baits::STORE_BROWSER,
                    "/u/Chrome/Default/Cookies",
                    start() + TimeDelta::seconds(7),
                    900,
                    0,
                ),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let a = run(&f);
    assert_eq!(a.answer, alerts::ANSWER_READ, "{}", a.headline);
    assert!(
        a.headline.contains("your Chrome"),
        "headline = {:?}",
        a.headline
    );
    assert!(
        a.summary
            .first()
            .is_some_and(|s| s.contains("Login Data, Cookies")
                && s.contains("4.0 s before it opened the bait")),
        "summary = {:?}",
        a.summary
    );
    assert!(
        a.steps.len() == 1 && a.steps[0].contains("sign out of every site"),
        "steps = {:?}",
        a.steps
    );
}

#[test]
fn answer_read_even_without_recorder() {
    // It has the real wallet open right now: that's proof whatever the recorder says.
    let f = Facts {
        recorder_on: false,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: watched_all(),
            ..Default::default()
        },
        held: vec![StoreRead {
            store: "exodus".into(),
            name: "your Exodus wallet".into(),
            kind: baits::STORE_WALLET.into(),
            path: "/u/Exodus/exodus.wallet/seed.seco".into(),
            at: Some(bait_at()),
            how: "it has it open right now".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let a = run(&f);
    assert!(
        a.answer == alerts::ANSWER_READ && a.steps[0].contains("move the funds"),
        "answer {} steps {:?}",
        a.answer,
        a.steps
    );
    assert!(
        a.summary.join(" ").contains("may have taken more"),
        "a read with the recorder off must say it may have taken more: {:?}",
        a.summary
    );
}

#[test]
fn answer_no_sign() {
    let f = Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: watched_all(),
            ..Default::default()
        },
        ..Default::default()
    };
    let a = run(&f);
    assert_eq!(a.answer, alerts::ANSWER_NO_SIGN, "{:?}", a.unsure);
    assert!(
        a.headline.starts_with("No sign it read anything real")
            && a.headline.contains("your Chrome and your Exodus wallet"),
        "headline = {:?}",
        a.headline
    );
    assert!(
        !(a.headline.clone() + &a.summary.join(""))
            .to_lowercase()
            .contains("nothing was taken"),
        "never say nothing was taken"
    );
    assert!(
        a.summary[0].contains("not proof"),
        "summary must say it isn't proof: {:?}",
        a.summary
    );
    assert!(a.steps.is_empty(), "steps = {:?}", a.steps);
}

#[test]
fn cannot_tell_when_recorder_off() {
    let a = run(&Facts {
        recorder_on: false,
        recorder_why: "it's switched off".into(),
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: watched_all(),
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(
        a.answer == alerts::ANSWER_UNKNOWN && a.headline.contains("flight recorder"),
        "answer {} headline {:?}",
        a.answer,
        a.headline
    );
    assert!(
        a.steps.len() >= 2,
        "with nothing watched, every present store needs its advice: {:?}",
        a.steps
    );
}

#[test]
fn cannot_tell_when_it_started_before_watching() {
    let mut cov = watched_all();
    cov[1].watched = false;
    cov[1].since = Some(start() + TimeDelta::minutes(1));
    cov[1].why = "ABA only started watching it at 14:01:00, after the program started".into();
    let a = run(&Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: cov,
            ..Default::default()
        },
        ..Default::default()
    });
    assert_eq!(a.answer, alerts::ANSWER_UNKNOWN);
    assert!(
        a.headline.contains("only started watching"),
        "headline = {:?}",
        a.headline
    );
    assert!(
        a.steps.len() == 1 && a.steps[0].contains("Exodus"),
        "only the unwatched store needs advice: {:?}",
        a.steps
    );
    assert!(
        a.summary.join(" ").contains("no open of your Chrome"),
        "summary should say what was watched: {:?}",
        a.summary
    );
}

#[test]
fn cannot_tell_on_doubts_lapses_unknown_start() {
    let base = || Facts {
        recorder_on: true,
        start: Some(start()),
        res: Answer {
            stores: watched_all(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut doubt = base();
    doubt.res.doubts = vec![Doubt {
        store: "chrome-profile".into(),
        store_name: "your Chrome".into(),
        path: String::new(),
        at: start() + TimeDelta::seconds(1),
        pid: 0,
        why: "the system couldn't say which program opened it".into(),
    }];
    let mut lapse = base();
    lapse.res.lapses = vec![Lapse {
        from: start(),
        to: start(),
        why: "the kernel dropped events".into(),
    }];
    let mut unknown_start = base();
    unknown_start.start = None;
    unknown_start.start_why = "it had exited".into();
    let mut forgot = base();
    forgot.res.forgot = Some(start() + TimeDelta::seconds(1));
    let mut staging = base();
    staging.staged_real = vec![StagedFact {
        path: "/tmp/x/Login Data".into(),
        store: "chrome-profile".into(),
        name: "your Chrome".into(),
        kind: baits::STORE_BROWSER.into(),
        at: Some(start() + TimeDelta::seconds(3)),
        ..Default::default()
    }];
    for (name, f) in [
        ("doubt", doubt),
        ("lapse", lapse),
        ("start", unknown_start),
        ("forgot", forgot),
        ("staging", staging),
    ] {
        let a = run(&f);
        assert_eq!(a.answer, alerts::ANSWER_UNKNOWN, "{name}");
        assert!(!a.steps.is_empty(), "{name}: no steps");
    }
}

#[test]
fn staged_copy_it_holds_is_a_read() {
    let f = Facts {
        recorder_on: true,
        start: Some(start()),
        bait_at: Some(bait_at()),
        res: Answer {
            stores: watched_all(),
            ..Default::default()
        },
        staged_real: vec![StagedFact {
            path: "/tmp/x/Login Data".into(),
            store: "chrome-profile".into(),
            name: "your Chrome".into(),
            kind: baits::STORE_BROWSER.into(),
            held: true,
            what: "/tmp/out.zip".into(),
            at: Some(start() + TimeDelta::seconds(3)),
        }],
        ..Default::default()
    };
    assert_eq!(run(&f).answer, alerts::ANSWER_READ);
}

#[test]
fn nothing_to_watch() {
    let a = run(&Facts {
        recorder_on: true,
        start: Some(start()),
        res: Answer {
            stores: vec![Coverage {
                store: "x".into(),
                name: "your X".into(),
                absent: true,
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(
        a.answer == alerts::ANSWER_NO_SIGN && a.headline.contains("none of the usual places"),
        "answer {} headline {:?}",
        a.answer,
        a.headline
    );
}

#[test]
fn rel_bait_words() {
    assert_eq!(
        rel_bait(
            Some(bait_at() - TimeDelta::milliseconds(1500)),
            Some(bait_at())
        ),
        "1.5 s before it opened the bait"
    );
    assert_eq!(
        rel_bait(
            Some(bait_at() + TimeDelta::milliseconds(20)),
            Some(bait_at())
        ),
        "20 ms after it opened the bait"
    );
}

/// A store whose folder is watched but holds nothing isn't named as watched
/// (there was nothing to take), and doesn't stand in the way of "no sign".
#[test]
fn empty_watched_store_is_not_named() {
    let mut cov = watched_all();
    cov.push(Coverage {
        store: "aws-keys".into(),
        name: "your AWS keys".into(),
        kind: baits::STORE_KEYS.into(),
        watched: true,
        files: 0,
        ..Default::default()
    });
    let a = run(&Facts {
        recorder_on: true,
        start: Some(start()),
        res: Answer {
            stores: cov,
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(
        a.answer == alerts::ANSWER_NO_SIGN && !a.headline.contains("AWS"),
        "answer {} headline {:?}",
        a.answer,
        a.headline
    );
}
