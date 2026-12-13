//! Port-only tests: status to badge, new-alert detection, demo data, finding
//! aba.exe. Nothing here reads the real ProgramData or asks the service.

use chrono::{Duration, Local};

use super::*;
use crate::config::{Isolation, TIER_CRITICAL};

fn protected() -> StatusData {
    demo(false, Local::now())
}

#[test]
fn badge_follows_the_dashboard_order() {
    let now = Local::now();
    let mut d = protected();
    assert_eq!(badge(&d, now), (Badge::Protected, "9 baits armed.".into()));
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
        .get_mut("bait-0")
        .unwrap()
        .status = "missing".into();
    assert_eq!(badge(&d, now).0, Badge::Attention);
    // A retired bait doesn't count either way.
    d.state
        .as_mut()
        .unwrap()
        .baits
        .get_mut("bait-0")
        .unwrap()
        .status = "retired".into();
    assert_eq!(badge(&d, now), (Badge::Protected, "8 baits armed.".into()));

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
    assert_eq!(ago(now - Duration::seconds(3), now), "3 s ago");
    assert_eq!(ago(now - Duration::seconds(125), now), "2 min ago");
    assert_eq!(ago(now - Duration::hours(5), now), "5 h ago");
    assert_eq!(ago(now - Duration::days(4), now), "4 days ago");
    assert_eq!(ago(now + Duration::seconds(2), now), "0 s ago");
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
    assert_eq!(body, "free-game-setup.exe touched Chrome Login Data");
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
    let mut d = demo(true, Local::now());
    assert_eq!(s.update(&d), None);
    d.alert_count += 1;
    let (title, body) = s.update(&d).unwrap();
    assert_eq!(title, "ABA: new alert");
    assert!(body.starts_with("Something touched a bait"), "{body}");
    d.alert_count += 2;
    assert!(s.update(&d).unwrap().1.starts_with("2 programs"));
    // Switching between limited and full re-primes instead of notifying.
    assert_eq!(s.update(&protected()), None);
}

#[test]
fn demo_data_is_complete_and_made_up() {
    let now = Local::now();
    let d = demo(false, now);
    assert!(!d.limited && d.err.is_none());
    assert_eq!(d.service, svcctl::State::Running);
    assert_eq!(d.alerts.len(), 3);
    let tiers: Vec<_> = d.alerts.iter().map(|a| a.tier.clone()).collect();
    assert_eq!(tiers, vec![TIER_CRITICAL, TIER_WARN, TIER_INFO]);
    assert!(
        d.alerts.windows(2).all(|w| w[0].time > w[1].time),
        "newest first"
    );
    assert_eq!(bait_counts(d.state.as_ref()), (9, 9));

    let l = demo(true, now);
    assert!(l.limited && l.alerts.is_empty());
    assert_eq!((l.alert_count, l.open_count), (3, 1));
    assert_eq!(badge(&l, now).0, Badge::Protected);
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
