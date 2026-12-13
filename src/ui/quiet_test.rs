// quiet_test.go
use chrono::Local;
use regex::Regex;

use super::theme::strip;
use super::*;
use crate::alerts::{self, Alert, BaitHit, Process};
use crate::config::{ACTION_BLOCK_PROGRAM, ACTION_LEFT_RUNNING, Action, TIER_CRITICAL, TIER_INFO};
use crate::provenance::Provenance;

// The list line for the browser you're using, left running and cut off:
// every item says something (it used to show "internet cut ·   · ✓ …").
#[test]
fn alert_list_has_no_empty_item() {
    let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let mut a = Alert {
        id: "20261124-101500-cd34".into(),
        time: Some(Local::now()),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        status: "resolved".into(),
        note: "you gave Chrome its internet back (nothing trusted)".into(),
        title: "Something inside your Chrome read a bait: its internet is cut".into(),
        baits: vec![BaitHit {
            name: "extra profile inside your Chrome".into(),
            access: "read".into(),
            time: Some(Local::now()),
            ..Default::default()
        }],
        process: Some(Process {
            pid: 5532,
            image: chrome.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(ACTION_BLOCK_PROGRAM, None, chrome);
    a.add_action(ACTION_LEFT_RUNNING, None, "it's the Chrome you're using");
    a.add_action(Action("something-new".into()), None, "");
    let plain = strip(&alert_table(&[a], 120));
    assert!(
        !Regex::new(r"·\s+·").unwrap().is_match(&plain),
        "an empty item:\n{plain}"
    );
    assert!(
        plain.contains("internet cut · left running"),
        "list line:\n{plain}"
    );
}

// A read noted quietly is in the list, calmly, and its detail still offers
// to trust it.
#[test]
fn noted_alert_is_calm() {
    let a = Alert {
        id: "20261124-101500-ab12".into(),
        time: Some(Local::now()),
        kind: alerts::KIND_READ.into(),
        tier: TIER_INFO,
        status: alerts::STATUS_NOTED.into(),
        title: "msedge.exe read a bait (looks legitimate)".into(),
        baits: vec![BaitHit {
            name: "passwords.txt on the Desktop".into(),
            access: "read".into(),
            time: Some(Local::now()),
            ..Default::default()
        }],
        process: Some(Process {
            pid: 3000,
            image: r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".into(),
            signature: Provenance {
                signed: true,
                valid: true,
                signer: "Microsoft Corporation".into(),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let got = strip(&alert_table(std::slice::from_ref(&a), 100));
    assert!(got.contains("noted quietly"), "list:\n{got}");
    let got = strip(&alert_detail(&a));
    for want in ["Noted quietly", "aba trust ab12"] {
        assert!(got.contains(want), "missing {want:?} in:\n{got}");
    }
    assert!(
        !got.contains("If you didn't cause this"),
        "no checklist for a read that looks legitimate"
    );
}
