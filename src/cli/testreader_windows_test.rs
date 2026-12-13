//! Go: `testreader_windows_test.go`.

use std::path::Path;
use std::time::Duration;

use super::*;

/// The fake stealer for `aba test` is written into Temp by a process running
/// as administrator. Until it has started, nothing may be able to change it.
#[test]
#[ignore = "VM only"] // starts a copy of ping.exe from Temp: a "test reader"
fn test_reader_cant_be_swapped() {
    let root = std::env::var("SystemRoot").unwrap_or_default();
    let self_ = match std::fs::read(paths::join(&[&root, r"System32\ping.exe"])) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("skipped: {e}");
            return;
        }
    };
    // ping treats "test-reader" as a host name, fails to resolve it and exits:
    // enough to see that it was started.
    let mut r = start_test_reader(&self_, "-n").unwrap();
    assert_ne!(r.pid, 0, "not started");
    if let Ok(lvl) = procinfo::integrity_level(r.pid) {
        assert!(
            lvl < procinfo::INTEGRITY_HIGH,
            "the fake stealer runs with admin rights (integrity 0x{lvl:x}, started {})",
            r.r#as
        );
    }
    // While it's held: no writing, no replacing, no deleting, no renaming.
    assert!(
        std::fs::write(&r.path, b"something else").is_err(),
        "the file could be overwritten"
    );
    assert!(
        std::fs::remove_file(&r.path).is_err(),
        "the file could be deleted"
    );
    assert!(
        std::fs::rename(&r.path, format!("{}.moved", r.path)).is_err(),
        "the file could be renamed"
    );
    let path = r.path.clone();
    r.close();
    for _ in 0..40 {
        if !Path::new(&path).exists() {
            return;
        }
        let _ = std::fs::remove_file(&path);
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the fake stealer's file was left behind");
}
