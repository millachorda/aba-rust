use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

use super::install_windows::delete_dir_after_exit;
use crate::gofs;

/// `aba uninstall` run from the installed copy can't delete its own folder, so
/// it leaves that to a helper that waits for it to exit. The folder name has
/// spaces, and the window may sit at "Press Enter to close" for a while first.
#[test]
fn delete_dir_after_exit_waits_for_the_folder_to_be_free() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = gofs::j(&[&tmp.path().to_string_lossy(), "File Access Monitor"]);
    fs::create_dir_all(gofs::j(&[&dir, "updates"])).unwrap();
    for name in ["aba.exe", "famsvc.exe", r"updates\rollback.exe"] {
        fs::write(gofs::j(&[&dir, name]), b"x").unwrap();
    }
    // Like a program that is still running: its file can't be deleted yet.
    // (Go's os.Open doesn't share delete; Rust's default does.)
    let busy = fs::OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .open(gofs::j(&[&dir, "aba.exe"]))
        .unwrap();
    delete_dir_after_exit(&dir).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        fs::metadata(gofs::j(&[&dir, "aba.exe"])).is_ok(),
        "the file in use should still be there"
    );
    drop(busy);

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if fs::metadata(&dir).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("{dir} is still there 20 s after it became free");
}

#[test]
fn delete_dir_after_exit_refuses_odd_paths() {
    // The path goes into a cmd.exe command line. Program Files never has these
    // characters in it; anything that does is not deleted that way.
    for dir in [r#"C:\x" & calc & ""#, r"C:\100%", r"C:\a&b"] {
        assert!(delete_dir_after_exit(dir).is_err(), "{dir}: want a refusal");
    }
}
