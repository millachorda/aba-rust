//! Port-only: the window's wording and the catch's timeline, from the demo's
//! made-up data.

use chrono::{Duration, Local};

use super::*;
use crate::alerts::ActionResult;
use crate::app::demo;
use crate::config;

fn caught() -> (Alert, Option<State>) {
    let d = demo(false, false, Local::now());
    (d.alerts[0].clone(), d.state)
}

#[test]
fn home_line_counts_baits_and_quiet_days() {
    let now = Local::now();
    assert_eq!(home_line(14, Some(8)), "14 baits armed. Quiet for 8 days.");
    assert_eq!(home_line(1, Some(1)), "1 bait armed. Quiet for 1 day.");
    assert_eq!(home_line(3, Some(0)), "3 baits armed.");
    assert_eq!(home_line(3, None), "3 baits armed.");
    // Nothing caught yet: quiet since the install.
    assert_eq!(quiet_days(&[], Some(now - Duration::days(3)), now), Some(3));
    assert_eq!(quiet_days(&[], None, now), None);
    // A waiting catch is today.
    let (a, _) = caught();
    assert_eq!(quiet_days(&[a], None, now), Some(0));
}

#[test]
fn program_line_says_who_vouches_and_where() {
    let (a, _) = caught();
    let p = a.process.clone().unwrap();
    assert_eq!(
        program_line(&p),
        "Unsigned. Ran from your Downloads folder."
    );
    let mut s = p.clone();
    s.signature.signed = true;
    s.signature.valid = true;
    s.signature.signer = "Microsoft Windows".into();
    s.image = r"C:\Windows\System32\x.exe".into();
    assert_eq!(
        program_line(&s),
        "Signed by Microsoft Windows. Ran from Windows' own folder."
    );
    s.signature.valid = false;
    s.image = r"D:\tools\x.exe".into();
    assert_eq!(program_line(&s), "Its signature doesn't check out.");
}

#[test]
fn catch_text_says_only_what_holds() {
    let (a, st) = caught();
    let (frozen, cut) = held_now(&a, st.as_ref());
    assert!(frozen && cut);
    let t = catch_text(&a, frozen, cut);
    assert_eq!(t.headline, "Frozen.");
    assert_eq!(
        t.plain(),
        "NitroGen-Free.exe opened your Discord login bait. ABA froze it 0.12 s later and cut its internet."
    );
    assert_eq!(
        catch_text(&a, true, false).plain(),
        "NitroGen-Free.exe opened your Discord login bait. ABA froze it 0.12 s later."
    );
    let mut b = a.clone();
    b.latency_ms = 0;
    assert_eq!(
        catch_text(&b, true, true).how.concat(),
        "ABA froze it and cut its internet."
    );
    assert_eq!(catch_text(&b, true, false).how.concat(), "ABA froze it.");
    assert_eq!(catch_text(&a, false, true).headline, "Cut off.");
    // Alert only: nothing held, and it says so.
    let c = catch_text(&a, false, false);
    assert_eq!(c.headline, "Caught.");
    assert!(c.how.concat().contains("still running"));
    // The state decides what still holds: thawed means not frozen.
    let mut st = st.unwrap();
    st.frozen.clear();
    assert_eq!(held_now(&a, Some(&st)), (false, true));
}

#[test]
fn seconds_read_like_the_screens() {
    assert_eq!(secs(0.12), "0.12 s");
    assert_eq!(secs(1.8), "1.8 s");
    assert_eq!(secs(2.0), "2 s");
    assert_eq!(secs(0.5), "0.5 s");
    assert_eq!(secs(12.4), "12 s");
    assert_eq!(offset(-1.8), "-1.8 s");
    assert_eq!(offset(0.0), "0");
    assert_eq!(offset(0.12), "+0.12 s");
    assert_eq!(amount(310), "310 bytes");
    assert_eq!(amount(4200), "4.2 KB");
}

#[test]
fn answers_offer_unfreeze_and_its_mine_only_when_safe() {
    let (a, _) = caught();
    let mine = |a: &Alert| crate::trust::rule(a).1.is_empty();
    let answers = |a: &Alert| super::answers(a, mine(a));
    let labels = |a: &Alert| answers(a).iter().map(|x| x.label).collect::<Vec<_>>();
    // Unsigned but fingerprinted: "It's mine" pins this exact file.
    assert_eq!(labels(&a), ["Kill it", "Unfreeze once", "It's mine"]);
    assert!(answers(&a)[2].hint.contains("exact file"));
    assert_eq!(
        answers_hint(&answers(&a)),
        "\u{201c}Unfreeze once\u{201d} lets it run this one time. \u{201c}It's mine\u{201d} trusts it from now on."
    );
    // No safe rule: no "It's mine".
    assert_eq!(
        super::answers(&a, false)
            .iter()
            .map(|x| x.label)
            .collect::<Vec<_>>(),
        ["Kill it", "Unfreeze once"]
    );
    let x = super::answers(&a, false);
    assert!(x[0].primary && x[0].args == ["kill", a.id.as_str()]);
    assert_eq!(x[1].args, ["resume", a.id.as_str()]);
    assert_eq!(
        answers_hint(&x),
        "\u{201c}Unfreeze once\u{201d} lets it run this one time. Nothing gets trusted."
    );
    // Signed and installed: all three.
    let mut s = a.clone();
    if let Some(p) = s.process.as_mut() {
        p.image = r"C:\Program Files\Demo\demo.exe".into();
        p.signature.signed = true;
        p.signature.valid = true;
        p.signature.signer = "Demo Corp".into();
    }
    assert_eq!(labels(&s), ["Kill it", "Unfreeze once", "It's mine"]);
    assert_eq!(answers(&s)[2].args[0], "trust");
    assert!(answers_hint(&answers(&s)).contains("It's mine"));
    // Answered: nothing to offer.
    let mut done = a.clone();
    done.status = "resolved".into();
    assert!(answers(&done).is_empty());
    // A browser through a fake profile is never "mine".
    let mut h = s.clone();
    h.verdict.host = true;
    assert_eq!(labels(&h), ["Kill them", "Unfreeze once"]);
    // Isolated, not frozen: the network back.
    let mut i = a.clone();
    i.actions = vec![ActionResult {
        action: config::ACTION_ISOLATE,
        ok: true,
        ..Default::default()
    }];
    assert_eq!(labels(&i), ["Restore the internet"]);
}

#[test]
fn timeline_runs_from_the_first_read_to_the_freeze() {
    let (a, _) = caught();
    let tl = timeline(&a, false);
    let words: Vec<(String, String)> = tl
        .iter()
        .map(|m| (offset(m.offset), m.title.clone()))
        .collect();
    assert_eq!(
        words,
        [
            ("-1.8 s".into(), "Read your real Chrome cookies".into()),
            ("-1.6 s".into(), "Sent 310 bytes to ip-api.com".into()),
            ("0".into(), "Opened the Discord login bait".into()),
            ("+0.12 s".into(), "Frozen".into()),
        ]
    );
    assert_eq!(tl[1].sub, "208.95.112.1:80");
    assert_eq!(tl[3].sub, "Internet cut");
    assert_eq!(ran_free(&tl), Some(2));
    // The report starts with the program starting.
    let full = timeline(&a, true);
    assert_eq!(full[0].mark, Mark::Start);
    assert_eq!(full[0].sub, "NitroGen-Free.exe");
    assert_eq!(span_title(&full), "The 2 seconds that mattered");
}

#[test]
fn timeline_skips_what_has_no_time_and_keeps_the_last_few() {
    let (mut a, _) = caught();
    let ap = a.autopsy.as_mut().unwrap();
    let t0 = ap.bait_at.unwrap();
    // A send without a time, one without an address, and one after the bait.
    ap.sends.push(crate::alerts::NetSend {
        bytes: 9,
        ..Default::default()
    });
    ap.sends.push(crate::alerts::NetSend {
        first: Some(t0 - Duration::milliseconds(500)),
        bytes: 9,
        ..Default::default()
    });
    ap.sends.push(crate::alerts::NetSend {
        to: "1.2.3.4:443".into(),
        first: Some(t0 + Duration::milliseconds(50)),
        bytes: 9,
        ..Default::default()
    });
    for ms in [3000, 2900, 2800] {
        ap.reads.push(crate::alerts::StoreRead {
            name: "your Firefox".into(),
            path: r"C:\x\logins.json".into(),
            at: Some(t0 - Duration::milliseconds(ms)),
            ..Default::default()
        });
    }
    let tl = timeline(&a, false);
    let before: Vec<&str> = tl
        .iter()
        .filter(|m| m.offset < 0.0)
        .map(|m| m.title.as_str())
        .collect();
    assert_eq!(
        before,
        [
            "Read your real Chrome cookies",
            "Sent 310 bytes to ip-api.com",
            "Sent 9 bytes to several addresses"
        ]
    );
    // No freeze, no autopsy: just the bait.
    a.actions.clear();
    a.autopsy = None;
    let tl = timeline(&a, true);
    assert_eq!(tl.len(), 1);
    assert_eq!(tl[0].mark, Mark::Bait);
    assert_eq!(ran_free(&tl), None);
    assert_eq!(span_title(&tl), "The second that mattered");
}

#[test]
fn todo_starts_with_the_kill_while_frozen() {
    let (a, st) = caught();
    let (frozen, _) = held_now(&a, st.as_ref());
    let t = todo(&a, frozen);
    assert_eq!(t.len(), 3);
    assert!(t[0].kill);
    assert_eq!(t[0].title, "Kill NitroGen-Free.exe");
    assert_eq!(t[1].title, "Sign out of every site in Chrome");
    assert_eq!(
        t[1].sub,
        "Stolen cookies let someone be you without a password. Signing out makes them useless."
    );
    assert_eq!(count_line(t.len()), "Three things to do now.");
    assert_eq!(count_line(1), "One thing to do now.");
    // Killed already: the steps only.
    assert!(!todo(&a, false)[0].kill);
    assert_eq!(
        split_step("Keep this PC offline. Don't log in."),
        ("Keep this PC offline".into(), "Don't log in.".into())
    );
    assert_eq!(split_step("One thing"), ("One thing".into(), String::new()));
}

#[test]
fn sending_names_the_thiefs_mailbox() {
    let (mut a, _) = caught();
    let s = sending(&a);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].title, "A Discord webhook");
    assert_eq!(s[0].found, "Found in its memory");
    assert!(s[0].value.ends_with("EXAMPLE-not-real"));
    // Without addresses: where it was seen sending.
    a.autopsy.as_mut().unwrap().addresses.clear();
    let s = sending(&a);
    assert_eq!(s[0].title, "ip-api.com");
    assert_eq!(s[0].value, "208.95.112.1:80");
    assert_eq!(s[0].sub, "It sent 310 bytes here.");
}

#[test]
fn level_reads_the_preset() {
    let mut c = config::default();
    assert_eq!(
        level(&c),
        (
            Some(1),
            "Balanced",
            "On a catch: freeze it, cut its internet".to_string()
        )
    );
    c.apply_preset("alert").unwrap();
    assert_eq!(level(&c).0, Some(0));
    assert_eq!(level(&c).2, "On a catch: tell you, touch nothing");
    c.apply_preset("strict").unwrap();
    assert_eq!(level(&c).0, Some(2));
    assert!(level(&c).2.ends_with("isolate the PC"));
    c.preset = "mine".into();
    assert_eq!(level(&c).1, "Custom");
}

#[test]
fn history_lines() {
    let d = demo(false, true, Local::now());
    assert_eq!(
        history_line(&d.alerts[0], false),
        "Password list. Looked legitimate. Noted quietly."
    );
    assert_eq!(
        history_line(&d.alerts[2], false),
        "Discord login. You ended it."
    );
    let (a, _) = caught();
    assert_eq!(
        history_line(&a, true),
        "Discord login. Frozen, waiting for you."
    );
}
