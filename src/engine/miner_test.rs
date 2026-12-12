//! Go: `miner_windows_test.go`. Pool names and the miner's name are built at
//! run time (see minertrap's pool_names_not_compiled_in): nothing here
//! connects anywhere.

use std::time::Duration;

use super::engine_test::*;
use super::{MINER_TRAP, mine_place, mine_verdict};
use crate::alerts;
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_ISOLATE, IgnoreRule, TIER_CRITICAL,
};
use crate::detect::{Access, Mine, Op};

const CONHOST: &str = r"C:\Windows\System32\conhost.exe";

fn pool() -> String {
    format!("pool.{}.pro", "hashvault")
}

fn wallet() -> String {
    format!("43iNancbm{}kv43M", "DEMO")
}

fn agent() -> String {
    format!("{}Rig/6.24.0 (Windows NT 10.0; Win64; x64)", "XM")
}

fn mine(pid: u32, image: &str) -> Access {
    Access {
        pid,
        image: image.into(),
        op: Op::Mine,
        time: Some(now()),
        mine: Some(Mine {
            pool: pool(),
            pool_sure: true,
            port: 443,
            tls: true,
            method: "login".into(),
            wallet: wallet(),
            pass: "RealBigTonka#".into(),
            agent: agent(),
            algo: vec!["rx/0".into()],
        }),
        ..Default::default()
    }
}

fn wait_autopsy(f: &Fake) {
    for _ in 0..100 {
        if !f.s().cases.is_empty() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// The real case: a miner hollowed out conhost.exe, a program Microsoft
// signed. Its login at the fake pool is the evidence; the signature and the
// system folder change nothing.
#[test]
fn miner_inside_signed_system_program_is_caught() {
    let (e, f) = setup("balanced");
    signed(&f, CONHOST, "Microsoft Windows");
    e.handle_access(&mine(600, CONHOST));
    let a = only(&f).expect("no alert for a miner");
    assert!(
        a.kind == alerts::KIND_MINER && a.tier == TIER_CRITICAL && a.did(&ACTION_FREEZE),
        "want a critical miner alert that froze it: {a:?}"
    );
    assert_eq!(
        a.title,
        "Crypto miner caught: conhost.exe tried to mine on your PC"
    );
    assert!(
        a.baits.len() == 1
            && a.baits[0].id == MINER_TRAP
            && a.baits[0].access == "mine"
            && a.baits[0].path == format!("{}:443", pool()),
        "bait hit: {:?}",
        a.baits
    );
    let why = a.verdict.reasons.join(" | ");
    let agent_name = format!("{}Rig/6.24.0", "XM");
    for want in [
        "tried to mine cryptocurrency",
        &wallet(),
        &agent_name,
        &pool(),
        "conhost.exe is part of Windows, and Windows' own programs never mine",
        "aba miners off",
        "ABA sent nothing anywhere",
    ] {
        assert!(
            why.contains(want),
            "the alert should say {want:?}: {:?}",
            a.verdict.reasons
        );
    }
    {
        let s = f.s();
        assert!(
            s.phone.len() == 1 && s.desktop.len() == 1,
            "notified: phone {:?} desktop {:?}",
            s.phone,
            s.desktop
        );
    }
    assert!(
        a.mine
            .as_ref()
            .is_some_and(|m| m.wallet == wallet() && m.pool == pool()),
        "the popup's facts: {:?}",
        a.mine
    );
    // Looked into while frozen, with the wallet it mines for.
    wait_autopsy(&f);
    let s = f.s();
    assert!(
        s.cases.len() == 1 && s.cases[0].wallet == wallet() && !s.cases[0].wallet_note.is_empty(),
        "autopsy cases: {}",
        s.cases.len()
    );
}

// A rule that trusts the program (from an earlier alert, or by hand) doesn't
// let it mine.
#[test]
fn miner_trusted_by_rule_is_still_caught() {
    let (e, f) = setup("balanced");
    let img = format!(r"C:\Users\bob\AppData\Local\Programs\miner\{}rig.exe", "xm");
    signed(&f, &img, "Some Publisher");
    cfg(&e, |c| {
        c.ignore = vec![
            IgnoreRule {
                path: img.clone(),
                ..Default::default()
            },
            IgnoreRule {
                signer: "Some Publisher".into(),
                ..Default::default()
            },
        ]
    });
    reconfigure(&e, &state_with_all());
    e.handle_access(&mine(601, &img));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.did(&ACTION_BLOCK_PROGRAM)),
        "want it frozen and cut off whatever the rules say: {a:?}"
    );
}

// Alert only: told, nothing touched.
#[test]
fn miner_alert_only() {
    let (e, f) = setup("alert");
    e.handle_access(&mine(602, r"C:\Users\bob\Downloads\game\launcher.exe"));
    let a = only(&f);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.kind == alerts::KIND_MINER && a.actions.is_empty())
            && f.s().suspended.is_empty(),
        "want an alert and nothing else: {a:?} suspended {:?}",
        f.s().suspended
    );
}

// The same miner connecting again (its next pool, its retry) joins the alert.
#[test]
fn miner_again_joins_the_alert() {
    let (e, f) = setup("balanced");
    let img = r"C:\Users\bob\AppData\Local\Temp\m\svc.exe";
    e.handle_access(&mine(603, img));
    let mut again = mine(603, img);
    if let Some(m) = again.mine.as_mut() {
        m.pool = format!("gulf.{}.stream", "moneroocean");
        m.port = 10128;
    }
    e.handle_access(&again);
    e.handle_access(&mine(603, img));
    assert_eq!(f.s().saved.len(), 1, "alerts");
    let a = only(&f).unwrap();
    assert_eq!(a.baits.len(), 2, "baits: {:?}", a.baits);
}

// `aba miners test`: frozen, reported as a test, then ended.
#[test]
fn miner_test() {
    let (e, f) = setup("strict");
    let img = r"C:\Users\bob\AppData\Local\Temp\aba-test-0011223344556677.exe";
    f.s().test = Some(super::TestRequest {
        pid: 604,
        miner: true,
        since: Some(now()),
        ..Default::default()
    });
    e.handle_access(&mine(604, img));
    let a = only(&f).unwrap();
    assert!(
        a.kind == alerts::KIND_TEST && a.did(&ACTION_FREEZE) && !a.did(&ACTION_ISOLATE),
        "test alert: {a:?}"
    );
    assert!(
        a.title.contains("caught trying to mine"),
        "title {:?}",
        a.title
    );
    let s = f.s();
    assert!(
        s.killed.first() == Some(&604) && s.isolated == 0,
        "killed {:?} isolated {}",
        s.killed,
        s.isolated
    );
}

#[test]
fn mine_without_details_is_ignored() {
    let (e, f) = setup("balanced");
    e.handle_access(&Access {
        pid: 605,
        image: r"C:\x.exe".into(),
        op: Op::Mine,
        time: Some(now()),
        ..Default::default()
    });
    assert!(
        f.s().saved.is_empty(),
        "a mine report without details raised an alert"
    );
}

// What the miner sent is shown as it was, never trusted as text to act on.
#[test]
fn mine_verdict_without_pool() {
    let v = mine_verdict(
        Some(&Mine {
            port: 3333,
            ..Default::default()
        }),
        r"C:\Users\bob\x.exe",
        false,
    );
    assert!(
        v.tier == TIER_CRITICAL && v.reasons[0].contains("a mining pool,"),
        "{v:?}"
    );
    assert!(
        !v.reasons.join(" ").contains("part of Windows"),
        "an ordinary program called part of Windows"
    );
    assert_eq!(mine_place(None), "a mining pool");
    assert_eq!(
        mine_place(Some(&Mine {
            port: 80,
            ..Default::default()
        })),
        "a mining pool (port 80)"
    );
}
