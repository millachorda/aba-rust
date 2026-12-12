//! syncnote_test.go

use std::sync::Arc;

use super::*;

#[test]
fn test_sync_note() {
    let synced: PathFn = Arc::new(|_: &UserInfo| "this syncs".to_string());
    let a = |id: &str, synced: Option<PathFn>, available: bool| Availability {
        spec: Spec {
            id: id.into(),
            synced,
            ..Default::default()
        },
        available,
        reason: String::new(),
    };
    let plan = vec![
        a("desk", Some(synced.clone()), true),
        a("wallet", None, true),
        a("gone", Some(synced), false),
        a("docs", Some(Arc::new(|_: &UserInfo| String::new())), true),
    ];
    let ids = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (note, got) = sync_note(
        &plan,
        &UserInfo::default(),
        &ids(&["desk", "wallet", "gone", "docs"]),
    );
    assert!(note == "this syncs" && got == ["desk"], "{note:?} {got:?}");
    let (note, got) = sync_note(&plan, &UserInfo::default(), &ids(&["wallet"]));
    assert!(
        note.is_empty() && got.is_empty(),
        "nothing chosen syncs: {note:?} {got:?}"
    );
}
