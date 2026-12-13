//! Go: `internal/integration/integration_windows_test.go`. Tests that need
//! administrator rights: real audit rules, the real Security log, real WFP
//! filters. Go runs them when ABA_INTEGRATION=1; here they are also ignored,
//! because they change system state (audit policy, WFP).

mod common;

use aba::{evtlog, gofs, netguard, winsec};
use std::process::Command;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

// The whole detection path: audit policy + SACL -> 4663 in the Security log ->
// our subscription -> parsed ObjectAccess with the right process.
#[test]
#[ignore = "VM only"]
fn bait_read_is_detected() {
    if !common::require_admin() {
        return;
    }
    let _audit = common::audit_on();

    let dir = tempfile::tempdir().unwrap();
    let bait = gofs::j(&[dir.path().to_str().unwrap(), "passwords.txt"]);
    std::fs::write(&bait, "hunter2").unwrap();
    winsec::set_bait_audit(&bait).unwrap();
    match winsec::has_bait_audit(&bait) {
        Ok(true) => {}
        r => panic!("has_bait_audit = {r:?}"),
    }

    let (tx, got) = channel();
    let b = bait.clone();
    let _s = common::stream(evtlog::BAIT_QUERY, move |x| {
        if let Ok(e) = evtlog::parse(x)
            && let Some(oa) = e.as_object_access()
            && common::equal_fold(&oa.object_name, &b)
        {
            let _ = tx.send(oa);
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    let out = Command::new("cmd.exe")
        .args(["/c", "type", &bait])
        .output()
        .unwrap();
    assert!(out.status.success(), "type: {out:?}");
    let oa = got
        .recv_timeout(Duration::from_secs(20))
        .expect("no 4663 event for the bait read");
    eprintln!(
        "detected read by {} (pid {}) in {:?}",
        oa.process_name,
        oa.process_id,
        start.elapsed()
    );
    assert!(
        oa.process_name.to_lowercase().ends_with(r"\cmd.exe")
            && winsec::access_mask_is_read(oa.access_mask),
        "unexpected event: {oa:?}"
    );

    winsec::clear_audit(&bait).unwrap();
    assert!(
        !winsec::has_bait_audit(&bait).unwrap_or(false),
        "audit rule still present after clear_audit"
    );
}

/// Go: `defer netguard.RemoveAll()`.
struct RemoveAll;

impl Drop for RemoveAll {
    fn drop(&mut self) {
        let _ = netguard::remove_all();
    }
}

// Per-program blocking through WFP, on a private copy of curl.exe so nothing
// else on the machine is affected.
#[test]
#[ignore = "VM only"]
fn block_program() {
    if !common::require_admin() {
        return;
    }
    let root = std::env::var("SystemRoot").unwrap_or_default();
    let Ok(b) = std::fs::read(gofs::j(&[&root, r"System32\curl.exe"])) else {
        eprintln!("no curl.exe");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let curl = gofs::j(&[dir.path().to_str().unwrap(), "aba-curl.exe"]);
    std::fs::write(&curl, b).unwrap();
    let get = || {
        Command::new(&curl)
            .args([
                "-sS",
                "-o",
                "NUL",
                "--max-time",
                "8",
                "https://www.microsoft.com",
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if !get() {
        eprintln!("no internet on this runner");
        return;
    }
    netguard::block_program(&curl).unwrap();
    let _cleanup = RemoveAll;
    assert!(!get(), "blocked program still reached the internet");
    netguard::unblock_program(&curl).unwrap();
    // The internet itself can hiccup on CI runners: allow a few attempts.
    for _ in 0..3 {
        if get() {
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    panic!("unblocked program still can't connect after 3 tries");
}
