//! Harmless "flash" reader for the VM test kit: opens one bait, reads 16
//! bytes, closes it and exits, all in well under 50 ms. Checks that ABA still
//! notices (and reports) a program that is gone before it can be frozen.
//!
//!   flash bait --out FILE
//!
//! FILE gets `pid N`, `OPEN path t=ms`, `READ path bytes t=ms` (or `ERR ...`),
//! `open_us N` and `total_us N` (time from main() to just before exit). With
//! ABA's instant freeze on, the process is frozen inside the open and only the
//! first two lines appear.

use aba_vm_sims::{now_ms, Log};
use std::io::Read;
use std::time::Instant;

fn main() {
    let t0 = Instant::now();
    let mut out = None;
    let mut bait = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--out" {
            out = args.next();
        } else {
            bait = Some(a);
        }
    }
    let (Some(out), Some(bait)) = (out, bait) else {
        eprintln!("usage: flash bait --out FILE");
        std::process::exit(2);
    };
    // Log first (with the open time) so a reader frozen inside the open still
    // says when it tried.
    let mut log = Log::create(&out).ok();
    let t = now_ms();
    if let Some(l) = log.as_mut() {
        l.line(&format!("OPEN {bait} t={t}"));
    }
    let mut buf = [0u8; 16];
    let res = std::fs::File::open(&bait).and_then(|mut h| h.read(&mut buf));
    let open_us = t0.elapsed().as_micros();
    if let Some(l) = log.as_mut() {
        match res {
            Ok(n) => l.line(&format!("READ {bait} {n} t={t}")),
            Err(e) => l.line(&format!("ERR {bait} {e} t={t}")),
        }
        l.line(&format!("open_us {open_us}"));
        l.line(&format!("total_us {}", t0.elapsed().as_micros()));
    }
}
