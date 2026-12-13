//! Go: retire_test.go.

use std::collections::HashMap;

use super::retire::any_named;
use crate::procinfo::Entry;

fn entry(pid: u32, exe: &str) -> Entry {
    Entry {
        pid,
        exe: exe.into(),
        ..Default::default()
    }
}

/// A decoy waits for its real app to close before it's retired: found by the
/// program's name, whatever its case.
#[test]
fn any_named_test() {
    let snap = HashMap::from([(1, entry(1, "Brave.exe")), (2, entry(2, "explorer.exe"))]);
    assert!(any_named(&snap, &["brave.exe".into()]), "Brave runs");
    assert!(
        !any_named(&snap, &["vivaldi.exe".into()]) && !any_named(&snap, &[]),
        "Vivaldi doesn't"
    );
}
