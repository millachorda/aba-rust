//! Go: `internal/integration/oplock_windows_test.go`. Needs admin and the
//! real Security log, and freezes a process: ignored here.
//!
//! Rewritten bit: Go's `holdOplock` hand-rolls FSCTL_REQUEST_OPLOCK
//! (read/write/handle, request flag); this uses `instant::arm`, which makes
//! the same request.

mod common;

use aba::{evtlog, gofs, instant, procinfo, winsec};
use std::process::{Child, Command};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::System::Threading::WaitForSingleObject;

struct Seen {
    id: i64,
    pid: u32,
    at: Instant,
}

/// Go: `defer reader.Process.Kill()`.
struct Reader(Child);

impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Reader {
    fn done(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(Some(_)))
    }
}

// Experiment: "freeze before it reads". While we hold an exclusive oplock on
// a bait, a reader's open is paused inside Windows. Does the audit event that
// names the reader arrive while it's paused, so we can freeze it before it
// gets a single byte?
#[test]
#[ignore = "VM only"]
fn oplock_freeze_before_read() {
    if !common::require_admin() {
        return;
    }
    let _audit = common::audit_on();

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let bait = gofs::j(&[d, "passwords.txt"]);
    std::fs::write(&bait, "email / hunter2\r\n").unwrap();
    winsec::set_bait_audit(&bait).unwrap();
    let stolen = gofs::j(&[d, "stolen.txt"]);

    let (tx, events) = channel();
    let b = bait.clone();
    let _s = common::stream("*[System[(EventID=4656 or EventID=4663)]]", move |x| {
        let Ok(e) = evtlog::parse(x) else {
            return;
        };
        let get = |k: &str| e.data.get(k).cloned().unwrap_or_default();
        if !common::equal_fold(&get("ObjectName"), &b) {
            return;
        }
        let pid = get("ProcessId").to_lowercase();
        let pid = u32::from_str_radix(pid.trim_start_matches("0x"), 16).unwrap_or(0);
        let _ = tx.send(Seen {
            id: e.id,
            pid,
            at: Instant::now(),
        });
    });
    std::thread::sleep(Duration::from_millis(300));

    let mut guard = instant::arm(&bait).expect("oplock not granted");

    let start = Instant::now();
    let mut reader = Reader(
        Command::new("cmd.exe")
            .args(["/c", "type", &bait, ">", &stolen])
            .spawn()
            .unwrap(),
    );
    let reader_pid = reader.0.id();

    // SAFETY: the guard's event handle is valid while the guard lives.
    let r = unsafe { WaitForSingleObject(guard.event(), 10_000) };
    assert!(
        r == WAIT_OBJECT_0,
        "no oplock break: the reader's open didn't touch our oplock"
    );
    eprintln!("oplock break after {:?}", start.elapsed());

    // While the reader is paused, wait for an audit event that names it.
    // (cmd.exe may hand the read to a child; accept any PID in its tree.)
    let mut hit = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(s) = events.recv_timeout(Duration::from_millis(100)) {
            let snap = procinfo::snapshot().unwrap_or_default();
            if procinfo::tree(&snap, reader_pid).contains(&s.pid) {
                hit = Some(s);
                break;
            }
            eprintln!("event {} from pid {} (not the reader)", s.id, s.pid);
        }
        assert!(!reader.done(), "reader finished while we held the oplock");
    }
    let Some(hit) = hit else {
        // Known result: Windows writes the audit record when data is read, not at
        // open, so a reader paused on the oplock can't be named this way.
        eprintln!("RESULT: no audit event while the reader is paused (expected; see design notes)");
        return;
    };
    let n = std::fs::read(&stolen).map(|b| b.len()).unwrap_or(0);
    eprintln!(
        "RESULT: event {} named the reader (pid {}) {:?} after start, while it was still paused with {n} bytes read",
        hit.id,
        hit.pid,
        hit.at - start
    );

    // Freeze it, then let go of the oplock: it must not get the data.
    let (frozen, err) = procinfo::suspend_tree(hit.pid);
    if let Some(e) = err {
        panic!("suspend: {e}");
    }
    guard.release();
    std::thread::sleep(Duration::from_secs(2));
    let n = std::fs::read(&stolen).map(|b| b.len()).unwrap_or(0);
    assert_eq!(n, 0, "frozen reader still got {n} bytes");
    eprintln!(
        "RESULT: frozen before reading; 2s after releasing the oplock it still has {n} bytes"
    );
    for p in frozen {
        let _ = procinfo::resume(p);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !reader.done() {
        assert!(
            Instant::now() < deadline,
            "reader didn't finish after resume"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
