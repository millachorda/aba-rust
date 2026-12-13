//! Pure logic of the service (no Go counterpart: the Go package tests only any_named).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::recorder::fmt_recorder;
use super::service_windows::op_of;
use super::{fnv32a, go_pids, profiles, said_once};
use crate::config::{self, BaitState, Config};
use crate::detect::Op;
use crate::instant::Intent;
use crate::recorder::Status;

#[test]
fn fnv32a_matches_go() {
    // Go: fnv.New32a() of "" and "a".
    assert_eq!(fnv32a(b""), 0x811c_9dc5);
    assert_eq!(fnv32a(b"a"), 0xe40c_292c);
}

#[test]
fn once_throttles() {
    let mut said = HashMap::new();
    let t0 = Instant::now();
    let hour = Duration::from_secs(3600);
    assert!(said_once(&mut said, "k", hour, t0));
    assert!(!said_once(
        &mut said,
        "k",
        hour,
        t0 + Duration::from_secs(60)
    ));
    assert!(said_once(
        &mut said,
        "other",
        hour,
        t0 + Duration::from_secs(60)
    ));
    assert!(said_once(&mut said, "k", hour, t0 + hour));
}

#[test]
fn intents_map_to_ops() {
    assert_eq!(op_of(Intent::Read), Op::Read);
    assert_eq!(op_of(Intent::Write), Op::Write);
    assert_eq!(op_of(Intent::Delete), Op::Delete);
}

#[test]
fn recorder_line() {
    let none = Status::default();
    assert_eq!(
        fmt_recorder(&none),
        "on; ABA found none of your browsers, wallets or keys to watch"
    );
    let some = Status {
        stores: 5,
        watched: 3,
        absent: 1,
        ..Default::default()
    };
    assert_eq!(
        fmt_recorder(&some),
        "on, watching 3 of the 4 places your passwords, cookies, wallets and keys are kept (it never alerts on its own)"
    );
}

#[test]
fn pids_like_go() {
    assert_eq!(go_pids(&[1, 22]), "[1 22]");
    assert_eq!(go_pids(&[]), "[]");
}

/// Only fake profiles inside a real browser ever move; retired baits and
/// baits unknown to the catalog never do.
#[test]
fn profiles_to_move_skips_others() {
    let cfg = Config::default();
    let mut st = config::new_state();
    st.baits.insert(
        "no-such-bait".into(),
        BaitState {
            id: "no-such-bait".into(),
            status: "ok".into(),
            ..Default::default()
        },
    );
    st.baits.insert(
        "gone".into(),
        BaitState {
            id: "gone".into(),
            status: "retired".into(),
            ..Default::default()
        },
    );
    assert!(profiles::profiles_to_move(&cfg, &st).is_empty());
}
