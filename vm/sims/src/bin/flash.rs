//! Harmless "flash" reader for the VM test kit: opens one bait, reads 16
//! bytes, closes it and exits, all in well under 50 ms. Checks that ABA still
//! notices (and reports) a program that is gone before it can be frozen.
//!
//!   flash bait --out FILE
//!
//! FILE gets `pid N`, `READ path bytes t=ms` (or `ERR ...`), `open_us N` and
//! `total_us N` (time from main() to just before exit). Written after the
//! read, so the read itself is as early as possible.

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
    let t = now_ms();
    let mut buf = [0u8; 16];
    let res = std::fs::File::open(&bait).and_then(|mut h| h.read(&mut buf));
    let open_us = t0.elapsed().as_micros();
    let line = match res {
        Ok(n) => format!("READ {bait} {n} t={t}"),
        Err(e) => format!("ERR {bait} {e} t={t}"),
    };
    if let Ok(mut log) = Log::create(&out) {
        log.line(&line);
        log.line(&format!("open_us {open_us}"));
        log.line(&format!("total_us {}", t0.elapsed().as_micros()));
    }
}
