use super::*;
use crate::alerts::{BaitHit, KIND_READ, Process};
use crate::classify::Verdict;
use crate::config::{ACTION_LEFT_RUNNING, Action, STARTER_BLOCKED};

const KEPT_SUMMARY: &str = "Chrome opened a fake profile that only a stealer would open: something is running inside the Chrome you're using (an add-on, or code a stealer put into it). ABA left it running, since it's the browser you're using, and cut the internet of every Chrome window instead";

fn browser_alert(v: Verdict, summary: &str, acts: &[Action]) -> Alert {
    let mut a = Alert {
        id: "20261123-101500-ab12".into(),
        tier: TIER_CRITICAL,
        kind: KIND_READ.into(),
        verdict: v,
        summary: summary.into(),
        baits: vec![BaitHit {
            name: "extra profile inside your Chrome".into(),
            path: r"C:\Users\you\AppData\Local\Google\Chrome\User Data\Profile 23\Login Data"
                .into(),
            access: "read".into(),
            ..Default::default()
        }],
        process: Some(Process {
            pid: 4242,
            image: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    for act in acts {
        a.add_action(act.clone(), None, "");
    }
    a
}

/// The browser you're using, left running with its internet cut: Yes gives
/// it back (`aba resume`, nothing trusted), No keeps it cut. Never "trust",
/// and "left it running" said once.
#[test]
fn popup_for_the_browser_youre_using() {
    let kept = Verdict {
        host: true,
        keep_running: true,
        ..Default::default()
    };
    let a = browser_alert(
        kept.clone(),
        KEPT_SUMMARY,
        &[ACTION_BLOCK_PROGRAM, ACTION_LEFT_RUNNING],
    );
    let (text, flags, yes, no) = browser_popup(&a, &details(&a));
    for want in [
        "left it running",
        "cut the internet of every Chrome window",
        "Yes = Restore it now (nothing gets trusted)",
        "No = Keep it cut",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    assert_eq!(text.matches("left it running").count(), 1, "{text}");
    assert!(
        flags & 0xF == MB_YES_NO
            && yes.join(" ") == format!("resume {}", a.id)
            && no.is_empty()
            && !text.to_lowercase().contains("trust it"),
        "buttons {flags:x}, yes {yes:?}, no {no:?}:\n{text}"
    );

    // Alert only: nothing was cut, nothing to answer.
    let a = browser_alert(
        kept,
        "Chrome opened a fake profile. ABA left it running: it's the browser you're using",
        &[],
    );
    let (text, flags, yes, _) = browser_popup(&a, &details(&a));
    assert!(
        flags & 0xF == MB_OK && yes.is_empty() && !text.contains("cut the internet"),
        "alert only:\n{text}"
    );
}

/// A browser a stealer started, frozen: kill it, or unfreeze it once. What
/// was frozen and cut off is said as it is: the browser and what started it,
/// and only the starter's internet.
#[test]
fn popup_for_a_frozen_browser() {
    let host = Verdict {
        host: true,
        ..Default::default()
    };
    let mut a = browser_alert(
        host.clone(),
        "Chrome was started suspended by ghost.exe",
        &[],
    );
    a.add_action(ACTION_FREEZE, None, "4 process(es) frozen: that whole Chrome (from its main process, pid 9120) and what started it: ghost.exe (pid 9088), the moment it opened the bait");
    a.add_action(
        ACTION_BLOCK_PROGRAM,
        None,
        &format!(r"{STARTER_BLOCKED}C:\Users\you\Downloads\ghost.exe"),
    );
    let (text, flags, yes, no) = browser_popup(&a, &details(&a));
    assert!(
        flags & 0xF == MB_YES_NO_CANCEL
            && yes.join(" ") == format!("kill {}", a.id)
            && no.join(" ") == format!("resume {}", a.id),
        "buttons {flags:x}, yes {yes:?}, no {no:?}"
    );
    for want in [
        "ABA froze that Chrome",
        "nothing gets trusted",
        "✓ Froze that whole Chrome (from its main process, pid 9120) and what started it: ghost.exe",
        "✓ Cut the internet of what started it (ghost.exe)",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    for wrong in [
        "process(es) it started",
        "✓ Cut its internet",
        "you're using",
    ] {
        assert!(!text.contains(wrong), "{wrong:?} in:\n{text}");
    }

    // Gone before ABA could look: nothing to answer.
    let mut a = browser_alert(
        host,
        "Chrome opened a fake profile and had already exited",
        &[],
    );
    a.process.as_mut().unwrap().exited = true;
    let (text, flags, yes, _) = browser_popup(&a, &details(&a));
    assert!(
        flags & 0xF == MB_OK && yes.is_empty() && text.contains("left to stop"),
        "gone:\n{text}"
    );
}
