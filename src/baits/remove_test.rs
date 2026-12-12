//! remove_windows_test.go

use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::time::Duration;

use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

use super::baits_test::*;
use super::*;
use crate::config::{BaitFile, BaitState};
use crate::gofs::j;

/// plant writes a file and returns it as a file ABA created, unchanged since.
fn plant(path: &str) -> BaitFile {
    fs::write(path, b"bait").unwrap();
    stat_file(path)
}

/// holdNoDelete opens path the way most programs do (Go's and C's plain opens):
/// without letting anyone delete it meanwhile.
fn hold_no_delete(path: &str) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .open(path)
        .unwrap()
}

/// A reader that has only just let go of the bait (one that was frozen, then
/// resumed or killed) used to make the removal fail, silently, leaving a decoy
/// behind that ABA no longer knew about.
#[test]
fn test_remove_waits_for_a_reader_to_let_go() {
    let tmp = temp_dir();
    let f = plant(&j(&[tmp.path(), "bank logins.txt"]));
    let h = hold_no_delete(&f.path);
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        drop(h);
    });
    let mut bs = BaitState {
        id: "custom-x".into(),
        files: vec![f.clone()],
        ..Default::default()
    };
    remove(&mut bs).expect("Remove");
    assert!(gone(&f.path), "bait still there after Remove");
    t.join().unwrap();
}

/// One that keeps it open makes Remove fail (so it's reported and the bait stays
/// on record), and the record keeps only what's still there: a file that was
/// deleted must not look like one someone else deleted.
#[test]
fn test_remove_that_fails_keeps_what_is_left() {
    let tmp = temp_dir();
    let gone_f = plant(&j(&[tmp.path(), "a.txt"]));
    let held = plant(&j(&[tmp.path(), "b.txt"]));
    let h = hold_no_delete(&held.path);
    let mut bs = BaitState {
        id: "decoy-x".into(),
        files: vec![gone_f.clone(), held.clone()],
        ..Default::default()
    };
    assert!(
        remove(&mut bs).is_err(),
        "Remove succeeded while a program kept the file open without sharing delete"
    );
    assert!(
        bs.files.len() == 1 && bs.files[0].path == held.path,
        "files on record after a failed remove: {:?}",
        bs.files
    );
    assert!(
        gone(&gone_f.path),
        "{} should have been deleted",
        gone_f.path
    );
    drop(h);
}
