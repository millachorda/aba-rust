//! Go: `keeper_windows_test.go`.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::guard_windows::FLAG_NO_CLOUD;
use super::guard_windows::FLAG_NO_HISTORY;
use super::guard_windows_test::{
    TestGuard, get, new_guard, on_private_station, put, start, test_desk_path,
};
use super::*;
use crate::session::{self, Helper};

/// Go's `TestMain` role switch for `clipboard-keeper save|restore`: this test
/// binary as the keeper. Only on a private window station.
fn keeper_child(op: &str) {
    if !on_private_station() {
        return; // never on the real clipboard
    }
    let r = run_keeper(op, std::io::stdin(), std::io::stdout());
    std::process::exit(if r.is_ok() { 0 } else { 1 }); // before the test harness writes more
}

#[test]
#[ignore = "VM only"]
fn keeper_child_save() {
    keeper_child("save");
}

#[test]
#[ignore = "VM only"]
fn keeper_child_restore() {
    keeper_child("restore");
}

/// Reads the test harness's own first line ("running 1 test") off the
/// keeper's output, so what's left is the keeper's answer.
/// shortcut: assumes `-q` output (blank line, then "running 1 test"); unverified outside a VM.
fn skip_harness_line(h: &mut Helper) -> anyhow::Result<()> {
    let mut seen = Vec::new();
    let mut b = [0u8; 1];
    while !seen.ends_with(b"running 1 test\n") && !seen.ends_with(b"running 1 test\r\n") {
        if h.out.read(&mut b)? == 0 || seen.len() > 4096 {
            anyhow::bail!("the keeper said {:?}", String::from_utf8_lossy(&seen));
        }
        seen.push(b[0]);
    }
    Ok(())
}

/// A Guard that saves and puts back the clipboard through the keeper, a copy
/// of this test binary in the private window station (as ABA does, but as
/// this account rather than the person's: tests aren't SYSTEM). The count is
/// how many keepers it started.
fn keeper_guard() -> (TestGuard, Arc<AtomicUsize>) {
    let started = Arc::new(AtomicUsize::new(0));
    let n = started.clone();
    let mut g = Guard::default();
    g.as_user = Some(Arc::new(move |args: &[&str]| {
        n.fetch_add(1, Ordering::SeqCst);
        let exe = std::env::current_exe()?;
        let test = format!("clipbait::keeper_windows_test::keeper_child_{}", args[1]);
        let mut h = session::start_on(
            &test_desk_path(),
            &exe.to_string_lossy(),
            &[
                &test,
                "--exact",
                "--ignored",
                "--nocapture",
                "-q",
                "--test-threads=1",
            ],
        )?;
        skip_harness_line(&mut h)?;
        Ok(h)
    }));
    (new_guard(g), started)
}

fn keeper_used(started: &AtomicUsize) {
    assert!(
        started.load(Ordering::SeqCst) > 0,
        "the keeper was never used"
    );
}

#[test]
#[ignore = "VM only"]
fn keeper_puts_back_what_was_copied() {
    let (g, started) = keeper_guard();
    // What a browser leaves, plus OLE's bookkeeping (the new Notepad's).
    put(
        &g,
        "notes from yesterday",
        &["HTML Format", "DataObject", "Ole Private Data"],
    );
    let r = g.cycle(&BITCOIN);
    assert!(
        matches!(r, Ok(None)),
        "Cycle = {r:?}; want a bait out and nothing found"
    );
    let s = get(&g);
    assert!(
        s.text == "notes from yesterday" && s.has("HTML Format"),
        "clipboard not put back: {s:?}"
    );
    assert!(
        !s.has("DataObject") && !s.has("Ole Private Data"),
        "OLE's bookkeeping should be left out: {:?}",
        s.formats
    );
    assert!(
        s.has(FLAG_NO_HISTORY) && s.has(FLAG_NO_CLOUD),
        "the copy put back should be kept out of clipboard history: {:?}",
        s.formats
    );
    keeper_used(&started);
}

#[test]
#[ignore = "VM only"]
fn keeper_catch_and_put_back() {
    let (mut g, started) = keeper_guard();
    let cs = start(&["reader", "nowindow"]);
    g.candidates = Some(cs.pids());
    put(&g, "a shopping list", &["HTML Format"]);
    let f = match g.cycle(&ETHEREUM) {
        Ok(Some(f)) => f,
        r => panic!("Cycle = {r:?}; want a finding"),
    };
    assert_eq!(
        f.pid, cs.cs[1].pid,
        "blamed the wrong pid; want the clipper"
    );
    g.finish();
    let s = get(&g);
    assert!(
        s.text == "a shopping list" && s.has("HTML Format"),
        "clipboard not put back after the catch: {s:?}"
    );
    keeper_used(&started);
}

#[test]
#[ignore = "VM only"]
fn keeper_leaves_something_else_alone() {
    let (g, started) = keeper_guard();
    put(&g, "a photo", &["Some Private App Format"]);
    let r = g.cycle(&BITCOIN);
    assert!(
        r.as_ref()
            .is_err_and(|e| e.downcast_ref::<Skipped>().is_some()),
        "Cycle = {r:?}; want it skipped"
    );
    let s = get(&g);
    assert!(
        s.text == "a photo" && s.has("Some Private App Format"),
        "clipboard changed: {s:?}"
    );
    keeper_used(&started);
}

/// The keeper's messages are Go's JSON: `[]byte` as base64, nil as null.
#[test]
fn keeper_message_json() {
    let m = keeper_windows::KeeperMsg {
        seq: 7,
        formats: vec![
            keeper_windows::KeeperFormat {
                id: 13,
                name: String::new(),
                data: b"a<b>".to_vec(),
            },
            keeper_windows::KeeperFormat {
                id: 49_161,
                name: "HTML Format".into(),
                data: Vec::new(),
            },
        ],
        done: true,
        ..Default::default()
    };
    let s = crate::gojson::marshal(&m).unwrap();
    assert_eq!(
        s,
        r#"{"seq":7,"formats":[{"id":13,"data":"YTxiPg=="},{"id":49161,"name":"HTML Format","data":null}],"done":true}"#
    );
    let back: keeper_windows::KeeperMsg = serde_json::from_str(&s).unwrap();
    assert_eq!(back, m);
    let empty: keeper_windows::KeeperMsg =
        serde_json::from_str(r#"{"formats":null,"baits":null}"#).unwrap();
    assert_eq!(empty, keeper_windows::KeeperMsg::default());
}
