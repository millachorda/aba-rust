//! Harmless fake ransomware for the VM test kit. It only ever touches files it
//! created itself, in a folder it created itself:
//!
//!   ransomware prepare <dir> [--count N]     make <dir> (must not exist yet)
//!                                            and N sample files in it, plus a
//!                                            manifest naming them
//!   ransomware encrypt <dir> --out FILE [--wait-secs N]
//!                                            for each file in the manifest:
//!                                            open it write-only, write its
//!                                            content XOR-ed over it, rename it
//!                                            to *.locked; then wait
//!
//! run-round.ps1 turns one of the sample files into an ABA bait
//! (`aba bait add`) between the two steps: ABA only judges writes to baits, so
//! that is the file whose write-open must get the process frozen.
//!
//! Like Go's `aba test-reader --do overwrite`, the write needs no read first:
//! the content is regenerated from the file name, so the open asks for write
//! access only.
//!
//! FILE gets `pid N`, per file `OPEN name t=ms` then `ENC name t=ms` (or
//! `ERR name error`), and `DONE`.

use aba_vm_sims::{now_ms, Log};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

const MARKER: &str = "aba-vm-sims ransomware manifest v1";
const MANIFEST: &str = "sim-manifest.txt";

fn content(name: &str) -> Vec<u8> {
    format!("Sample document {name} for the ABA VM test kit. Nothing real here.\r\n")
        .repeat(40)
        .into_bytes()
}

fn usage() -> ! {
    eprintln!(
        "usage: ransomware prepare <dir> [--count N] | encrypt <dir> --out FILE [--wait-secs N]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("prepare"), Some(dir)) => {
            let n = flag("--count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(12usize);
            if let Err(e) = prepare(Path::new(dir), n) {
                eprintln!("ransomware prepare: {e}");
                std::process::exit(1);
            }
        }
        (Some("encrypt"), Some(dir)) => {
            let Some(out) = flag("--out") else { usage() };
            let wait = flag("--wait-secs")
                .and_then(|v| v.parse().ok())
                .unwrap_or(120u64);
            if let Err(e) = encrypt(Path::new(dir), &out, wait) {
                eprintln!("ransomware encrypt: {e}");
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}

fn prepare(dir: &Path, n: usize) -> std::io::Result<()> {
    // create_dir, not create_dir_all: refuse a folder that already exists, so
    // nothing in it can be someone else's.
    std::fs::create_dir(dir)?;
    let mut manifest = format!("{MARKER}\r\n");
    for i in 1..=n {
        let name = format!("doc-{i:02}.txt");
        std::fs::write(dir.join(&name), content(&name))?;
        manifest.push_str(&name);
        manifest.push_str("\r\n");
        println!("{}", dir.join(&name).display());
    }
    std::fs::write(dir.join(MANIFEST), manifest)
}

fn encrypt(dir: &Path, out: &str, wait: u64) -> std::io::Result<()> {
    let started = Instant::now();
    let manifest = std::fs::read_to_string(dir.join(MANIFEST))?;
    let mut lines = manifest.lines();
    if lines.next() != Some(MARKER) {
        return Err(std::io::Error::other("not a folder this sim prepared"));
    }
    let mut log = Log::create(out)?;
    std::thread::sleep(Duration::from_millis(700));
    for name in lines.filter(|l| !l.is_empty()) {
        // Only plain names from our own manifest: never a path elsewhere.
        if name.contains(['\\', '/', ':']) || name.contains("..") {
            log.line(&format!("ERR {name} refused"));
            continue;
        }
        let path = dir.join(name);
        let t = now_ms();
        log.line(&format!("OPEN {name} t={t}"));
        let res = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut f| {
                let enc: Vec<u8> = content(name).iter().map(|b| b ^ 0x5A).collect();
                f.write_all(&enc)
            })
            .and_then(|_| std::fs::rename(&path, dir.join(format!("{name}.locked"))));
        match res {
            Ok(()) => log.line(&format!("ENC {name} t={t}")),
            Err(e) => log.line(&format!("ERR {name} {e} t={t}")),
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    log.line("DONE");
    let left = Duration::from_secs(wait).saturating_sub(started.elapsed());
    std::thread::sleep(left);
    Ok(())
}
