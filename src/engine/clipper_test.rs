//! Go: `clipper_windows_test.go`. The swap is reported, never made: nothing
//! here touches the clipboard.

use super::CLIPBOARD_BAIT;
use super::engine_test::*;
use crate::alerts;
use crate::config::{ACTION_BLOCK_PROGRAM, ACTION_FREEZE, IgnoreRule, TIER_CRITICAL};
use crate::detect::{Access, Op, Swap};

fn swap(pid: u32, image: &str) -> Access {
    Access {
        pid,
        image: image.into(),
        op: Op::Swap,
        time: Some(now()),
        swap: Some(Swap {
            coin: "bitcoin".into(),
            bait: "1FakeBaitAddressxxxxxxxxxxxxxxxxx".into(),
            replacement: "1AttackerAddressyyyyyyyyyyyyyyyyy".into(),
            how: "it took over the clipboard to swap the address".into(),
            latency_ms: 4,
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn clipper_is_caught() {
    let (e, f) = setup("balanced");
    let img = r"C:\Users\bob\AppData\Roaming\svc\update.exe";
    e.handle_access(&swap(500, img));
    let a = only(&f).expect("no alert for a clipper");
    assert!(
        a.kind == alerts::KIND_CLIPPER
            && a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.did(&ACTION_BLOCK_PROGRAM),
        "want a critical clipper alert that froze and blocked it: {a:?}"
    );
    assert!(
        a.title.starts_with("Clipper caught: update.exe"),
        "title: {:?}",
        a.title
    );
    assert!(
        a.baits.len() == 1 && a.baits[0].id == CLIPBOARD_BAIT && a.baits[0].access == "swap",
        "bait hit: {:?}",
        a.baits
    );
    assert!(
        a.verdict
            .reasons
            .join(" | ")
            .contains("1AttackerAddressyyyyyyyyyyyyyyyyy"),
        "the attacker's address should be in the alert: {:?}",
        a.verdict.reasons
    );
    let s = f.s();
    assert!(
        s.phone.len() == 1 && s.desktop.len() == 1,
        "notified: phone {:?} desktop {:?}",
        s.phone,
        s.desktop
    );
}

// No signature and no rule makes swapping a wallet address acceptable.
#[test]
fn clipper_signed_and_trusted_is_still_caught() {
    let (e, f) = setup("balanced");
    let img = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe"; // where injected clippers like to live
    signed(&f, img, "Microsoft Corporation");
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: img.into(),
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());
    e.handle_access(&swap(501, img));
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE)),
        "want it frozen whatever signed it, rule or not: {a:?}"
    );
}

// A program that only looked harmless before (it read a bait the way an app
// might) gets a new, critical alert when it swaps an address.
#[test]
fn clipper_after_warn_gets_its_own_alert() {
    let (e, f) = setup("balanced");
    let img = r"C:\Program Files\Some App\app.exe";
    signed(&f, img, "Some App Ltd");
    e.handle_access(&ev(502, img, DESKTOP_BAIT, 1));
    let first = only(&f).unwrap();
    assert!(
        first.tier != TIER_CRITICAL,
        "setup: want a non-critical first alert, got {first:?}"
    );
    e.handle_access(&swap(502, img));
    let s = f.s();
    assert_eq!(s.saved.len(), 2, "want a second alert for the swap");
    for a in s.saved.values() {
        assert!(
            a.id == first.id || (a.kind == alerts::KIND_CLIPPER && a.tier == TIER_CRITICAL),
            "second alert: {a:?}"
        );
    }
}

#[test]
fn swap_without_details_is_ignored() {
    let (e, f) = setup("balanced");
    e.handle_access(&Access {
        pid: 503,
        image: r"C:\x.exe".into(),
        op: Op::Swap,
        time: Some(now()),
        ..Default::default()
    });
    assert!(
        f.s().saved.is_empty(),
        "a swap report without what was swapped raised an alert"
    );
}
