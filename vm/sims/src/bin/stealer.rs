//! Harmless fake stealer for the VM test kit.
//!
//! Reads the first 512 bytes of each bait it is given (and keeps nothing), then
//! tries a bare TCP connect every 200 ms, the way an upload would start. The
//! connect sends no byte and is closed at once. Then it waits, so ABA has a
//! live process to freeze, block and kill.
//!
//!   stealer --out FILE [--state state.json] [--connect HOST:PORT] [--no-connect]
//!           [--wait-secs N] [bait...]
//!
//! FILE gets: `pid N`, `NET-BEFORE ...`, per bait `OPEN path t=ms` then
//! `READ path bytes t=ms` or `ERR path error`, and `DONE`. `FILE.net` holds the latest connect
//! result after the reads (`n OK|FAIL code ms kind`): it stops changing once
//! the process is frozen.

use aba_vm_sims::{baits_from_state, default_target, now_ms, set_file, try_connect, Log};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

fn main() {
    let mut out = None;
    let mut state = None;
    let mut target = Some(default_target());
    let mut wait = 120u64;
    let mut files = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => out = args.next(),
            "--state" => state = args.next(),
            "--connect" => target = args.next(),
            "--no-connect" => target = None,
            "--wait-secs" => wait = args.next().and_then(|v| v.parse().ok()).unwrap_or(wait),
            _ => files.push(a),
        }
    }
    let Some(out) = out else {
        eprintln!("usage: stealer --out FILE [--state state.json] [--connect HOST:PORT] [--no-connect] [--wait-secs N] [bait...]");
        std::process::exit(2);
    };
    let mut log = match Log::create(&out) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("stealer: {out}: {e}");
            std::process::exit(1);
        }
    };
    if let Some(s) = state {
        match baits_from_state(Path::new(&s)) {
            Ok(found) => files.extend(found),
            Err(e) => log.line(&format!("ERR state {s} {e}")),
        }
    }
    let started = Instant::now();
    // Like Go's `aba test-reader`: give the test a moment to note the PID.
    std::thread::sleep(Duration::from_millis(700));
    if let Some(t) = &target {
        log.line(&format!(
            "NET-BEFORE {}",
            try_connect(t, Duration::from_secs(2))
        ));
    }
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            // Like Go's test-reader: a short gap between files.
            std::thread::sleep(Duration::from_millis(300));
        }
        let t = now_ms();
        // Logged before the open: a reader frozen inside the open logs nothing after.
        log.line(&format!("OPEN {f} t={t}"));
        let mut buf = [0u8; 512];
        match std::fs::File::open(f).and_then(|mut h| h.read(&mut buf)) {
            Ok(n) => log.line(&format!("READ {f} {n} t={t}")),
            Err(e) => log.line(&format!("ERR {f} {e} t={t}")),
        }
    }
    log.line("DONE");
    let net = format!("{out}.net");
    let mut n = 0u64;
    while started.elapsed() < Duration::from_secs(wait) {
        if let Some(t) = &target {
            n += 1;
            set_file(
                &net,
                &format!("{n} {}", try_connect(t, Duration::from_secs(2))),
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
