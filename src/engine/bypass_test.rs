//! Go: `bypass_windows_test.go`. Each test here is a way around ABA that used
//! to work.

use super::engine_test::*;
use crate::alerts::{self, Alert};
use crate::config::{ACTION_FREEZE, IgnoreRule, TIER_CRITICAL, TIER_WARN};
use crate::procinfo::Ancestor;

fn ancestor(pid: u32, image: &str) -> Ancestor {
    Ancestor {
        pid,
        image: image.into(),
        ..Default::default()
    }
}

// Calling your stealer svchost.exe (or explorer.exe, or conhost.exe) used to
// make it untouchable: "protected system processes" were recognised by name.
#[test]
fn impostor_system_process_is_frozen() {
    for img in [
        r"C:\Users\bob\AppData\Local\Temp\svchost.exe",
        r"C:\Users\bob\Downloads\explorer.exe",
        r"C:\Users\bob\AppData\Roaming\x\conhost.exe",
        r"C:\Windows\Tasks\svchost.exe", // a part of the Windows folder anyone can write to
    ] {
        let (e, f) = setup("balanced");
        e.handle_access(&ev(100, img, DESKTOP_BAIT, 1));
        let a = only(&f);
        assert!(
            a.as_ref()
                .is_some_and(|a| a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE))
                && f.s().suspended.len() == 1,
            "{img}: {a:?} suspended={:?}",
            f.s().suspended
        );
        image(&f, 101, img);
        instant_freeze(&e);
        assert!(
            e.decide_instant(101, DISCORD_BAIT),
            "{img} must be frozen mid-open too"
        );
    }
    // The real ones stay off limits.
    let (e, f) = setup("strict");
    for (i, img) in [
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\csrss.exe",
    ]
    .into_iter()
    .enumerate()
    {
        signed(&f, img, "Microsoft Windows");
        e.handle_access(&ev(200 + i as u32, img, DESKTOP_BAIT, 1));
    }
    assert!(
        f.s().suspended.is_empty(),
        "froze a real system process: {:?}",
        f.s().suspended
    );
}

// An unsigned program inside the Windows folder used to be only "suspicious".
#[test]
fn unsigned_in_windows_folder_is_critical() {
    let (e, f) = setup("balanced");
    e.handle_access(&ev(100, r"C:\Windows\tracing\helper.exe", DESKTOP_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE)),
        "{a:?}"
    );
}

// A copy of ABA's own program was ignored whatever it did (recognised by its
// hash): start one, inject into it, read everything unseen.
#[test]
fn abas_own_program_is_no_disguise() {
    let (e, f) = setup("balanced");
    let img = r"C:\Users\bob\AppData\Local\Temp\aba.exe";
    e.handle_access(&ev(100, img, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE) && a.summary.contains("disguise"),
        "an unelevated copy of ABA reading a bait: {a:?}"
    );
    let (rule, why) = trust_rule(&a);
    assert!(
        !why.is_empty(),
        "that must never be trusted permanently: {rule:?}"
    );
    instant_freeze(&e);
    image(&f, 101, r"C:\Program Files\File Access Monitor\aba.exe");
    assert!(
        e.decide_instant(101, DISCORD_BAIT),
        "even the installed aba.exe, when it isn't running as administrator"
    );
    // Running as administrator it's ABA's own tooling: nothing running as you
    // can get inside that.
    let (e2, f2) = setup("balanced");
    f2.s().elevated.insert(200, true);
    e2.handle_access(&ev(
        200,
        r"C:\Program Files\File Access Monitor\aba.exe",
        DESKTOP_BAIT,
        1,
    ));
    assert!(
        f2.s().saved.is_empty() && f2.s().suspended.is_empty(),
        "ABA's elevated tooling alerted: {:?}",
        only(&f2)
    );
}

// Opening a bait so that Windows doesn't pause you (a "ghost open") dodged
// instant freeze. It's now marked as evasion: critical, whoever does it.
#[test]
fn evasion_mark_makes_any_reader_critical() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f, code, "Microsoft Corporation");
    image(&f, 200, code);
    assert!(
        !e.decide_instant(200, DESKTOP_BAIT),
        "a signed app opening a bait normally is only a warning"
    );
    e.note_evasion(
        200,
        "it opened the bait in a way that keeps Windows from pausing it",
    );
    assert!(
        e.decide_instant(200, DISCORD_BAIT),
        "after a ghost open it must be frozen"
    );
    e.handle_open(200, DISCORD_BAIT, now(), &[200]);
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.verdict.evasion && a.summary.contains("pausing"),
        "{a:?}"
    );
    assert!(
        !trust_rule(&a).1.is_empty(),
        "evasion must never be trusted permanently"
    );
    // Even a program you trusted for this bait.
    let (e2, f2) = setup("balanced");
    signed(&f2, code, "Microsoft Corporation");
    cfg(&e2, |c| {
        c.ignore = vec![IgnoreRule {
            path: code.into(),
            signer: "Microsoft".into(),
            baits: vec!["desktop-passwords".into()],
            ..Default::default()
        }]
    });
    reconfigure(&e2, &state_with_all());
    e2.handle_access(&ev(300, code, DESKTOP_BAIT, 1));
    assert!(f2.s().saved.is_empty(), "trusted read should be silent");
    e2.note_evasion(301, "ghost");
    e2.handle_access(&ev(301, code, DESKTOP_BAIT, 1));
    let a = only(&f2);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL),
        "trusted, but evading: {a:?}"
    );
    // Not Defender, though.
    let def = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe";
    signed(&f2, def, "Microsoft Corporation");
    e2.note_evasion(5, "ghost");
    let before = f2.s().saved.len();
    e2.handle_access(&ev(5, def, DESKTOP_BAIT, 1));
    assert_eq!(f2.s().saved.len(), before, "Defender is never escalated");
}

// A hard link gives a bait a second name; reading it by that name used to
// produce an event ABA didn't recognise. The service now resolves it, and the
// engine treats the trick as what it is.
#[test]
fn read_through_a_hard_link_is_critical() {
    let (e, f) = setup("balanced");
    let tool = r"C:\Program Files\Tool\tool.exe";
    signed(&f, tool, "Tool Inc");
    let mut x = ev(100, tool, DESKTOP_BAIT, 1);
    x.alias = r"C:\Users\bob\AppData\Local\Temp\cache.dat".into();
    e.handle_access(&x);
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.summary.contains("hard link")),
        "{a:?}"
    );
}

// Reading a file through an execute-only memory mapping never asks for read
// access. Windows logs that as "execute"; it's a read.
#[test]
fn execute_access_counts_as_a_read() {
    let (e, f) = setup("balanced");
    e.handle_access(&ev(
        100,
        r"C:\Users\bob\Downloads\crack.exe",
        DESKTOP_BAIT,
        0x20,
    ));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.kind == alerts::KIND_READ
            && a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)),
        "{a:?}"
    );
}

// A running program can rename its own file and put a signed one in its
// place, so that "its" signature is someone else's.
#[test]
fn renamed_program_is_judged_by_what_runs() {
    let (e, f) = setup("balanced");
    let started_as = r"C:\Users\bob\AppData\Local\Temp\setup.exe";
    let running = r"C:\Users\bob\AppData\Local\Temp\setup.tmp";
    signed(&f, started_as, "Microsoft Corporation"); // the signed file planted at the old path
    image(&f, 100, running); // what Windows says is really running
    e.handle_access(&ev(100, started_as, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.process.as_ref().is_some_and(|p| p.image == running),
        "{a:?}"
    );
    assert!(
        f.s().blocked == [running],
        "the running file's internet must be cut, not the planted one's: {:?}",
        f.s().blocked
    );
    assert!(
        a.verdict.reasons.join(" ").contains("renamed"),
        "reasons: {:?}",
        a.verdict.reasons
    );
}

// DLL sideloading: a genuine signed program, started from a folder the
// attacker controls, loads the stealer as a DLL. It used to be "a signed
// program in a user folder": a warning, not frozen.
#[test]
fn sideloaded_signed_program_is_critical() {
    let (e, f) = setup("balanced");
    let img = r"C:\Users\bob\Downloads\Setup\VendorUpdater.exe";
    signed(&f, img, "Vendor Inc");
    f.s()
        .side_dll
        .insert(100, r"C:\Users\bob\Downloads\Setup\version.dll".into());
    e.handle_access(&ev(100, img, DESKTOP_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.summary.contains("version.dll")),
        "{a:?}"
    );
    // The same program without a stray DLL stays a warning.
    let (e2, f2) = setup("balanced");
    signed(&f2, img, "Vendor Inc");
    e2.handle_access(&ev(100, img, DESKTOP_BAIT, 1));
    let a = only(&f2).unwrap();
    assert!(
        a.tier == TIER_WARN && f2.st().frozen.is_empty(),
        "clean signed program: {a:?}"
    );
}

// "The real app read its own decoy" retires the decoy. The real app's name and
// signature used to be enough: copy the genuine Discord.exe anywhere, or put a
// DLL next to it, and ABA removed its own bait.
#[test]
fn only_the_installed_app_retires_its_decoy() {
    let (e, f) = setup("balanced");
    let elsewhere = r"C:\Users\bob\Downloads\d\Discord.exe";
    signed(&f, elsewhere, "Discord Inc.");
    e.handle_access(&ev(100, elsewhere, DISCORD_BAIT, 1));
    let a = only(&f);
    assert!(
        f.s().retired.is_empty()
            && a.as_ref()
                .is_some_and(|a| a.kind != alerts::KIND_DECOY_RETIRED),
        "a copy of the genuine app outside its install folder retired the decoy: {a:?}"
    );
    let (e2, f2) = setup("balanced");
    let installed = r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe";
    signed(&f2, installed, "Discord Inc.");
    f2.s().side_dll.insert(
        200,
        r"C:\Users\bob\AppData\Local\Discord\app-1.0.9172\dwmapi.dll".into(),
    );
    e2.handle_access(&ev(200, installed, DISCORD_BAIT, 1));
    let a = only(&f2);
    assert!(
        f2.s().retired.is_empty()
            && a.as_ref()
                .is_some_and(|a| a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE)),
        "the genuine app with an unsigned DLL in its folder: {a:?} retired={:?}",
        f2.s().retired
    );
    // The plain, installed, genuine app still does, and you hear about it.
    let (e3, f3) = setup("balanced");
    signed(&f3, installed, "Discord Inc.");
    e3.handle_access(&ev(300, installed, DISCORD_BAIT, 1));
    let a = only(&f3).unwrap();
    let s = f3.s();
    assert!(
        s.retired.len() == 1
            && a.kind == alerts::KIND_DECOY_RETIRED
            && a.tier == TIER_WARN
            && s.phone.len() == 1,
        "genuine install: {a:?} retired={:?} phone={:?}",
        s.retired,
        s.phone
    );
}

// Sweep detection counted per process: use a new process (or a different
// Windows tool) for each app's data and none of them ever read three.
#[test]
fn sweep_split_over_several_processes() {
    let (e, f) = setup("balanced");
    let tools = [
        r"C:\Windows\System32\find.exe",
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\System32\wermgr.exe",
    ];
    for t in tools {
        signed(&f, t, "Microsoft Windows");
    }
    e.handle_access(&ev(100, tools[0], DESKTOP_BAIT, 1));
    e.handle_access(&ev(101, tools[1], DISCORD_BAIT, 1));
    for a in f.s().saved.values() {
        assert!(
            a.tier != TIER_CRITICAL,
            "two apps' data by two programs isn't a sweep yet: {a:?}"
        );
    }
    e.handle_access(&ev(102, tools[2], CHROME_BAIT, 1));
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL
            && a.verdict.swept.len() == 3
            && a.summary.contains("3 programs together"),
        "third app by a third program: {a:?}"
    );
    // All three are stopped, not just the last one.
    {
        let s = f.s();
        for pid in [100, 101, 102] {
            assert!(
                has(&s.suspended, pid),
                "pid {pid} not frozen: {:?}",
                s.suspended
            );
        }
        assert_eq!(
            s.blocked.len(),
            3,
            "all three programs' internet should be cut: {:?}",
            s.blocked
        );
    }
    // Frozen mid-open as well.
    let (e2, f2) = setup("balanced");
    instant_freeze(&e2);
    for (i, tool) in tools.into_iter().enumerate() {
        signed(&f2, tool, "Microsoft Windows");
        image(&f2, 200 + i as u32, tool);
    }
    assert!(
        !(e2.decide_instant(200, DESKTOP_BAIT) || e2.decide_instant(201, DISCORD_BAIT)),
        "not a sweep yet"
    );
    assert!(
        e2.decide_instant(202, CHROME_BAIT),
        "the program completing a split-up sweep must be frozen as it opens the bait"
    );
}

// ...but programs you trusted for all baits, Defender, services and
// administrators' tools are never part of a "team".
#[test]
fn split_sweep_leaves_exempt_programs_out() {
    let (e, f) = setup("balanced");
    let bb = r"C:\Program Files\Backblaze\bztransmit64.exe";
    signed(&f, bb, "Backblaze, Inc.");
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: bb.into(),
            signer: "Backblaze".into(),
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());
    let adm = r"C:\Program Files\Tool\tool.exe";
    signed(&f, adm, "Tool Inc");
    f.s().elevated.insert(1001, true);
    let np = r"C:\Windows\System32\notepad.exe";
    signed(&f, np, "Microsoft Windows");
    e.handle_access(&ev(1000, bb, DISCORD_BAIT, 1));
    e.handle_access(&ev(1001, adm, CHROME_BAIT, 1));
    e.handle_access(&ev(1002, np, DESKTOP_BAIT, 1)); // you, opening your own file
    for a in f.s().saved.values() {
        assert!(
            a.tier != TIER_CRITICAL,
            "a backup tool, an admin tool and Notepad are not a team: {a:?}"
        );
    }
}

// Freezing only the process that touched the bait left the rest of the
// stealer running: the loader that started it, other copies of it.
#[test]
fn the_whole_stealer_is_frozen() {
    let (e, f) = setup("balanced");
    let loader = r"C:\Users\bob\AppData\Local\Temp\loader.exe";
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let explorer = r"C:\Windows\explorer.exe";
    signed(&f, ps, "Microsoft Windows");
    signed(&f, explorer, "Microsoft Windows");
    {
        let mut s = f.s();
        s.parents.insert(
            100,
            vec![
                ancestor(90, loader),
                ancestor(80, ps),
                ancestor(70, explorer),
                ancestor(60, loader),
            ],
        );
        s.running.insert(STEALER.into(), vec![100, 110]); // a second copy of it, not a child
    }
    e.handle_access(&ev(100, STEALER, DESKTOP_BAIT, 1));
    let a = only(&f).unwrap();
    {
        let s = f.s();
        for pid in [100, 90, 80, 110] {
            assert!(
                has(&s.suspended, pid),
                "pid {pid} should be frozen: {:?}",
                s.suspended
            );
        }
        assert!(
            !has(&s.suspended, 70) && !has(&s.suspended, 60),
            "the chain stops at Explorer: {:?}",
            s.suspended
        );
        // the stealer and its (unsigned) loader; not PowerShell
        assert_eq!(s.blocked.len(), 2, "blocked {:?}", s.blocked);
        let on_record: Vec<u32> = f.st().frozen.iter().map(|x| x.pid).collect();
        for pid in [100, 90, 80, 110] {
            assert!(
                has(&on_record, pid) && has(&s.held, pid),
                "pid {pid} must be on record and held (so `aba resume`/`kill` cover it): record={on_record:?} held={:?}",
                s.held
            );
        }
    }
    assert!(
        a.actions[0].detail.contains("loader.exe"),
        "the alert should say what else was frozen: {:?}",
        a.actions[0].detail
    );
    // A signed app's reader doesn't take its parents down with it.
    let (e2, f2) = setup("strict");
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f2, code, "Microsoft Corporation");
    signed(&f2, ps, "Microsoft Windows");
    f2.s().parents.insert(200, vec![ancestor(190, ps)]);
    e2.handle_access(&ev(200, code, DESKTOP_BAIT, 1));
    assert!(
        !has(&f2.s().suspended, 190),
        "only a critical reader's relatives are frozen"
    );
}

// What's frozen is held, so no other program running as you can resume it.
#[test]
fn frozen_processes_are_held() {
    let (e, f) = setup("balanced");
    e.handle_access(&ev(
        100,
        r"C:\Users\bob\Downloads\crack.exe",
        DESKTOP_BAIT,
        1,
    ));
    assert!(
        f.s().held.len() == 2 && f.st().frozen.len() == 2,
        "held {:?}, frozen {:?}",
        f.s().held,
        f.st().frozen
    );
    // Not what was only paused while its signature was checked.
    let (e2, f2) = setup("balanced");
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    signed(&f2, code, "Microsoft Corporation");
    e2.handle_access(&ev(200, code, DESKTOP_BAIT, 1));
    assert!(
        f2.s().held.is_empty(),
        "a program that was let go again must not be held: {:?}",
        f2.s().held
    );
}

// A ghost opener that the instant path didn't freeze (alert-only setups) still
// gets its alert through the ordinary path.
#[test]
fn evasion_survives_into_the_event_log_path() {
    let (e, f) = setup("alert");
    let np = r"C:\Windows\System32\notepad.exe";
    signed(&f, np, "Microsoft Windows");
    e.note_evasion(
        100,
        "it opened the bait in a way that keeps Windows from pausing it",
    );
    e.handle_access(&ev(100, np, DESKTOP_BAIT, 1));
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.actions.is_empty())
            && f.s().phone.len() == 1,
        "{a:?}"
    );
}

// A backup or security tool that really opens files without waiting, or keeps
// hard-linked snapshots, would otherwise be critical on every run with no way
// to allow it. An administrator can: a rule made with --allow-tricks covers
// it. Nothing else does, and no rule covers a copy of ABA.
#[test]
fn an_admin_rule_can_allow_tricks() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let tool = r"C:\Users\bob\AppData\Local\Programs\SyncTool\sync.exe";
    signed(&f, tool, "Sync Tool GmbH");
    image(&f, 100, tool);
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: tool.into(),
            signer: "Sync Tool".into(),
            tricks: true,
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());

    e.note_evasion(100, "ghost");
    assert!(
        !e.decide_instant(100, DESKTOP_BAIT),
        "allowed by an admin rule: must not be frozen at the open"
    );
    e.handle_access(&ev(100, tool, DESKTOP_BAIT, 1));
    let mut x = ev(100, tool, DISCORD_BAIT, 1);
    x.alias = r"D:\snapshots\2026-01-01\000005.ldb".into();
    e.handle_access(&x);
    // (Its publisher is checked after the first, split-second freeze, like any
    // program trusted by publisher: it's let go again at once.)
    {
        let s = f.s();
        assert!(
            s.saved.is_empty() && f.st().frozen.is_empty() && s.resumed.len() >= s.suspended.len(),
            "allowed by an admin rule: no alert, nothing left frozen: alerts={} suspended={:?} resumed={:?}",
            s.saved.len(),
            s.suspended,
            s.resumed
        );
    }

    // The same program under another publisher isn't that program.
    let other = r"C:\Users\bob\AppData\Local\Programs\SyncTool\sync2.exe";
    signed(&f, other, "Somebody Else");
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: other.into(),
            signer: "Sync Tool".into(),
            tricks: true,
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());
    let mut y = ev(101, other, DESKTOP_BAIT, 1);
    y.alias = r"C:\Users\bob\AppData\Local\Temp\cache.dat".into();
    e.handle_access(&y);
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.verdict.evasion),
        "wrong publisher, reading through a hard link: {a:?}"
    );
}

/// trustRule mirrors what module trust decides for an alert (Go's test kept
/// its own copy to dodge an import cycle; kept the same here).
fn trust_rule(a: &Alert) -> (IgnoreRule, String) {
    if a.verdict.evasion {
        return (IgnoreRule::default(), "evasion is never trusted".into());
    }
    (
        IgnoreRule {
            path: a
                .process
                .as_ref()
                .map(|p| p.image.clone())
                .unwrap_or_default(),
            ..Default::default()
        },
        String::new(),
    )
}

// A rule that needs no signature (an unsigned program trusted by its
// fingerprint) is matched before the signature check. Evasion must still get
// through that shortcut.
#[test]
fn evasion_is_not_covered_by_a_fingerprint_rule() {
    let (e, f) = setup("balanced");
    let tool = r"C:\Users\bob\tools\mytool.exe";
    f.s().hashes.insert(tool.into(), "abc123".into());
    cfg(&e, |c| {
        c.ignore = vec![IgnoreRule {
            path: tool.into(),
            sha256: "abc123".into(),
            baits: vec!["desktop-passwords".into()],
            ..Default::default()
        }]
    });
    reconfigure(&e, &state_with_all());
    e.handle_access(&ev(100, tool, DESKTOP_BAIT, 1));
    assert!(
        f.s().saved.is_empty() && f.s().suspended.is_empty(),
        "the trusted read should be silent: {:?}",
        only(&f)
    );
    let mut x = ev(101, tool, DESKTOP_BAIT, 1);
    x.alias = r"C:\Users\bob\AppData\Local\Temp\cache.dat".into();
    e.handle_access(&x);
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE)),
        "trusted by fingerprint, but reading through a hard link: {a:?}"
    );
}
