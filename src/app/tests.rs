//! Port-only tests: status to badge, new-alert detection, demo data, finding
//! aba.exe. Nothing here reads the real ProgramData or asks the service.

use chrono::{Duration, Local};

use super::*;
use crate::config::{Isolation, TIER_WARN};

/// The demo with nothing waiting: its open alert answered and the hold gone.
fn protected() -> StatusData {
    let mut d = demo(false, false, Local::now());
    d.alerts[0].status = "resolved".into();
    let st = d.state.as_mut().unwrap();
    st.frozen.clear();
    st.blocked.clear();
    d
}

const PROTECTED: &str = "decoy files in place. Nothing needs your attention.";

#[test]
fn badge_follows_the_dashboard_order() {
    let now = Local::now();
    let mut d = protected();
    assert_eq!(
        badge(&d, now),
        (Badge::Protected, format!("14 {PROTECTED}"))
    );
    // A frozen process is a response under way.
    d.state.as_mut().unwrap().frozen = vec![Default::default()];
    assert_eq!(badge(&d, now).0, Badge::Attention);
    d.state.as_mut().unwrap().frozen.clear();

    d.state.as_mut().unwrap().heartbeat = Some(now - Duration::minutes(5));
    let (b, why) = badge(&d, now);
    assert_eq!(b, Badge::Attention);
    assert!(why.contains("quiet since 5 min ago"), "{why}");
    d.state.as_mut().unwrap().heartbeat = Some(now);

    d.state
        .as_mut()
        .unwrap()
        .baits
        .get_mut("bait-00")
        .unwrap()
        .status = "missing".into();
    assert_eq!(badge(&d, now).0, Badge::Attention);
    // A retired bait doesn't count either way.
    d.state
        .as_mut()
        .unwrap()
        .baits
        .get_mut("bait-00")
        .unwrap()
        .status = "retired".into();
    assert_eq!(
        badge(&d, now),
        (Badge::Protected, format!("13 {PROTECTED}"))
    );

    d.service = svcctl::State::Stopped;
    assert_eq!(badge(&d, now).0, Badge::NotRunning);
    d.service = svcctl::State::NotInstalled;
    assert_eq!(badge(&d, now).0, Badge::NotInstalled);

    // A response outranks a stopped service.
    d.state.as_mut().unwrap().isolation = Some(Isolation::default());
    assert_eq!(badge(&d, now).0, Badge::Attention);
}

#[test]
fn badge_when_nothing_could_be_read() {
    let now = Local::now();
    let d = StatusData {
        err: Some(anyhow::anyhow!(config::ErrNotInstalled)),
        service: svcctl::State::NotInstalled,
        ..Default::default()
    };
    assert_eq!(badge(&d, now).0, Badge::NotInstalled);
    let d = StatusData {
        err: Some(anyhow::anyhow!("not published yet")),
        service: svcctl::State::Running,
        ..Default::default()
    };
    assert_eq!(badge(&d, now).0, Badge::Attention);
    let d = StatusData {
        err: Some(anyhow::anyhow!("access denied")),
        service: svcctl::State::Stopped,
        ..Default::default()
    };
    assert_eq!(badge(&d, now).0, Badge::NotRunning);
    // No baits at all is never "protected".
    let d = StatusData {
        service: svcctl::State::Running,
        state: Some(State::default()),
        ..Default::default()
    };
    assert_eq!(badge(&d, now).0, Badge::Attention);
}

#[test]
fn ago_counts_seconds_then_minutes() {
    let now = Local::now();
    assert_eq!(ago(now - Duration::seconds(3), now), "Just now");
    assert_eq!(ago(now - Duration::seconds(12), now), "12 sec ago");
    assert_eq!(ago(now - Duration::seconds(125), now), "2 min ago");
    assert_eq!(ago(now - Duration::hours(5), now), "5 h ago");
    assert_eq!(ago(now - Duration::days(4), now), "4 days ago");
    assert_eq!(ago(now + Duration::seconds(2), now), "Just now");
}

#[test]
fn seen_notifies_only_new_alerts() {
    let mut s = Seen::default();
    let mut d = protected();
    assert_eq!(s.update(&d), None, "the first look only sets the baseline");
    assert_eq!(s.update(&d), None);

    let mut new = d.alerts[0].clone();
    new.id = "20261213-ffffff".into();
    new.title = "Something new".into();
    d.alerts.insert(0, new);
    let (title, body) = s.update(&d).unwrap();
    assert_eq!(title, "ABA: Something new");
    assert_eq!(body, "NitroGen-Free.exe touched Discord login");
    assert_eq!(s.update(&d), None);

    // Two at once.
    for id in ["x1", "x2"] {
        let mut a = d.alerts[0].clone();
        a.id = id.into();
        d.alerts.insert(0, a);
    }
    assert_eq!(s.update(&d).unwrap().0, "ABA: 2 new alerts");

    // A failed read keeps the last picture.
    let failed = StatusData {
        err: Some(anyhow::anyhow!("x")),
        ..Default::default()
    };
    assert_eq!(s.update(&failed), None);
    assert_eq!(s.update(&d), None);
}

#[test]
fn seen_limited_compares_counts() {
    let mut s = Seen::default();
    let mut d = demo(true, false, Local::now());
    assert_eq!(s.update(&d), None);
    d.alert_count += 1;
    let (title, body) = s.update(&d).unwrap();
    assert_eq!(title, "ABA: new alert");
    assert!(body.starts_with("Something opened a decoy"), "{body}");
    d.alert_count += 2;
    assert!(s.update(&d).unwrap().1.starts_with("2 programs"));
    // Switching between limited and full re-primes instead of notifying.
    assert_eq!(s.update(&protected()), None);
}

#[test]
fn demo_data_is_complete_and_made_up() {
    let now = Local::now();
    let d = demo(false, false, now);
    assert!(!d.limited && d.err.is_none());
    assert_eq!(d.service, svcctl::State::Running);
    assert_eq!(d.alerts.len(), 3);
    assert!(
        d.alerts.windows(2).all(|w| w[0].time > w[1].time),
        "newest first"
    );
    assert_eq!(bait_counts(d.state.as_ref()), (14, 14));
    // The catch waits, frozen and cut off, with a full report.
    let a = &d.alerts[0];
    assert!(is_waiting(a) && a.autopsy.is_some());
    assert_eq!(badge(&d, now).0, Badge::Review { critical: true });

    // Quiet: the same catch long answered; nothing waits.
    let q = demo(false, true, now);
    assert_eq!(badge(&q, now).0, Badge::Protected);
    assert!(q.alerts.windows(2).all(|w| w[0].time > w[1].time));
    assert_eq!(
        view::quiet_days(&q.alerts, None, now),
        Some(8),
        "notes don't break the quiet"
    );

    let l = demo(true, false, now);
    assert!(l.limited && l.alerts.is_empty());
    assert_eq!((l.alert_count, l.open_count), (3, 1));
    // One waits for an answer: it says so even without the details.
    let (b, why) = badge(&l, now);
    // A program is held: the summary has no tiers, but that's a serious one.
    assert_eq!(b, Badge::Review { critical: true });
    assert_eq!(
        why,
        "We froze a program and cut its internet. Restart with administrator rights to see which one."
    );
}

#[test]
fn find_aba_prefers_the_one_next_to_the_app() {
    let d = tempfile::tempdir().unwrap();
    let app_dir = d.path().join("app").to_string_lossy().into_owned();
    let inst_dir = d.path().join("inst").to_string_lossy().into_owned();
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&inst_dir).unwrap();
    let installed = gofs::j(&[&inst_dir, "aba.exe"]);
    assert_eq!(find_aba(&app_dir, &installed), None);
    std::fs::write(&installed, b"x").unwrap();
    assert_eq!(find_aba(&app_dir, &installed), Some(installed.clone()));
    let next = gofs::j(&[&app_dir, "aba.exe"]);
    std::fs::write(&next, b"x").unwrap();
    assert_eq!(find_aba(&app_dir, &installed), Some(next));
    // A folder named aba.exe isn't a program.
    let odd = d.path().join("odd").to_string_lossy().into_owned();
    std::fs::create_dir_all(gofs::j(&[&odd, "aba.exe"])).unwrap();
    assert_eq!(find_aba(&odd, ""), None);
}

#[test]
fn shield_is_opaque_inside_and_clear_outside() {
    let px = shield_rgba(32, SHIELD_GREEN, true);
    assert_eq!(px.len(), 32 * 32 * 4);
    let alpha = |x: usize, y: usize| px[(y * 32 + x) * 4 + 3];
    assert_eq!(alpha(0, 0), 0);
    assert_eq!(alpha(31, 31), 0);
    assert_eq!(alpha(16, 8), 255);
    // The tick is white.
    let at = |x: usize, y: usize| &px[(y * 32 + x) * 4..(y * 32 + x) * 4 + 3];
    assert_eq!(at(14, 20), &[255, 255, 255]);
}

#[test]
fn a_waiting_alert_outranks_everything_it_caused() {
    let now = Local::now();
    let d = demo(false, false, now);
    assert_eq!(waiting(&d).0, 1);
    assert_eq!(
        badge(&d, now),
        (
            Badge::Review { critical: true },
            "NitroGen-Free.exe opened Discord login, a decoy. We froze it and cut its internet."
                .to_string()
        )
    );
    assert_eq!(review_title(1), "1 alert needs your decision");
    assert_eq!(review_title(2), "2 alerts need your decision");
    let mut d = d;
    d.alerts[0].tier = TIER_WARN;
    assert_eq!(badge(&d, now).0, Badge::Review { critical: false });
    // A test alert never waits.
    d.alerts[0].test = true;
    assert_eq!(waiting(&d).0, 0);
}

#[test]
fn choices_are_the_popups_answers() {
    let d = demo(false, false, Local::now());
    let a = &d.alerts[0];
    let c = choices(a);
    let verbs: Vec<&str> = c.iter().map(|c| c.args[0].as_str()).collect();
    // Frozen: end it (the recommended one) or it's mine; unsigned, so not
    // trusted in one click.
    assert_eq!(verbs, ["kill", "resume"]);
    assert!(c[0].primary && !c[1].primary);
    assert_eq!(c[0].args[1], a.id);
    // Answered alerts ask nothing.
    assert!(choices(&d.alerts[1]).is_empty());
    assert!(choices(&d.alerts[2]).is_empty());
    // Not frozen, nothing done: "it's mine" only.
    let mut b = a.clone();
    b.actions.clear();
    assert_eq!(choices(&b)[0].args[0], "trust");
    // Isolated: restore the network, for everything.
    b.actions = vec![ActionResult {
        action: ACTION_ISOLATE,
        ok: true,
        ..Default::default()
    }];
    assert_eq!(choices(&b)[0].args, ["release"]);
    // A browser through a fake profile is never trusted.
    let mut h = a.clone();
    h.verdict.host = true;
    assert!(choices(&h).iter().all(|c| c.args[0] != "trust"));
}

#[test]
fn state_words_and_reassurance() {
    assert_eq!(state_word("open"), "Needs your decision");
    assert_eq!(state_word(crate::alerts::STATUS_NOTED), "No action needed");
    assert_eq!(state_word("resolved"), "Resolved");
    let mut x = demo(false, false, Local::now()).alerts[1].clone();
    assert_eq!(outcome(&x), "No action needed");
    x.status = "resolved".into();
    x.note = "let run again by you (nothing trusted)".into();
    assert_eq!(outcome(&x), "You let it run once");
    x.note = "you trusted this program".into();
    assert_eq!(outcome(&x), "Always trusted");
    x.note = "killed".into();
    assert_eq!(outcome(&x), "You ended it");
    x.note = "let run again by you (nothing trusted)".into();
    assert_eq!(outcome(&x), "You let it run once");
    x.note = String::new();
    assert_eq!(outcome(&x), "Resolved");
    let d = demo(false, false, Local::now());
    let words: Vec<_> = d.alerts.iter().map(decoy_outcome).collect();
    assert_eq!(
        words,
        ["opened, waiting", "Windows, harmless", "Windows, harmless"]
    );
    assert_eq!(decoy_outcome(&x), "resolved");
    let d = demo(false, false, Local::now());
    let r = reassurance(&d.alerts[0]);
    assert!(r[0].0 && r[0].1.contains("decoy, not your real passwords"));
    assert!(!r[1].0 && r[1].1.contains("change the passwords"));
    let mut a = d.alerts[0].clone();
    a.autopsy.as_mut().unwrap().answer = crate::alerts::ANSWER_NO_SIGN.into();
    let r = reassurance(&a);
    assert!(r[1].0 && r[1].1.contains("No sign"));
    // No autopsy answer: ABA doesn't claim to know.
    a.autopsy.as_mut().unwrap().answer = crate::alerts::ANSWER_UNKNOWN.into();
    assert!(reassurance(&a)[1].1.contains("can't tell"));
    a.autopsy = None;
    assert!(!reassurance(&a)[1].0);
    // The hero names the program and only the holds still in place.
    assert_eq!(
        hero_line(&d.alerts[0], d.state.as_ref()),
        "NitroGen-Free.exe opened Discord login, a decoy. We froze it and cut its internet."
    );
    assert_eq!(
        hero_line(&d.alerts[0], None),
        "NitroGen-Free.exe opened Discord login, a decoy."
    );
}

#[test]
fn limited_lines_count_every_alert() {
    let (h, s) = limited_lines(3, 1);
    assert_eq!(h, "1 of 3 alerts needs your decision.");
    assert_eq!(
        s,
        "Restart as administrator to see it.\nThe other 2 need nothing from you."
    );
    let (h, s) = limited_lines(2, 1);
    assert_eq!(h, "1 of 2 alerts needs your decision.");
    assert!(s.ends_with("The other one needs nothing from you."));
    assert_eq!(limited_lines(1, 1).0, "1 alert needs your decision.");
    assert_eq!(limited_lines(3, 3).0, "All 3 alerts need your decision.");
    assert_eq!(
        limited_lines(3, 3).1,
        "Restart as administrator to see them."
    );
    assert_eq!(limited_lines(3, 0).0, "All 3 alerts are answered.");
    assert_eq!(limited_lines(4, 2).0, "2 of 4 alerts need your decision.");
}
