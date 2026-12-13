// times_test.go
use chrono::{Local, TimeZone, Utc};

use super::theme::strip;
use super::*;
use crate::alerts::{self, Alert, BaitHit};
use crate::config::TIER_WARN;

// The event log reports bait reads in UTC; the alert shows them in the same
// local time as its header.
#[test]
fn alert_times_are_local() {
    let at = Utc
        .with_ymd_and_hms(2026, 11, 23, 5, 29, 9)
        .unwrap()
        .with_timezone(&Local)
        + chrono::Duration::milliseconds(898);
    let a = Alert {
        id: "20261123-052909-ab12".into(),
        time: Some(at),
        kind: alerts::KIND_READ.into(),
        tier: TIER_WARN,
        title: "x read a bait".into(),
        baits: vec![BaitHit {
            name: "a bait".into(),
            path: r"C:\x".into(),
            access: "read".into(),
            time: Some(at),
            ..Default::default()
        }],
        ..Default::default()
    };
    let got = strip(&alert_detail(&a));
    let want = at.format("%H:%M:%S%.3f").to_string();
    assert!(
        got.contains(&want) && got.contains(&at.format("%a %b %-d %Y, %H:%M:%S").to_string()),
        "want local {want} in:\n{got}"
    );
}
