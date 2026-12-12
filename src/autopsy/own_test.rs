use std::collections::BTreeMap;

use chrono::Local;

use super::without_own;
use crate::recorder::{Answer, Doubt, Read};

fn read(store: &str, pid: u32) -> Read {
    let now = Local::now();
    Read {
        store: store.into(),
        store_name: String::new(),
        kind: String::new(),
        path: String::new(),
        first: now,
        last: now,
        count: 0,
        pid,
        image: String::new(),
        via: String::new(),
    }
}

fn doubt(store: &str, pid: u32) -> Doubt {
    Doubt {
        store: store.into(),
        store_name: String::new(),
        path: String::new(),
        at: Local::now(),
        pid,
        why: String::new(),
    }
}

/// A real browser frozen for something else opens its own profiles all day:
/// those opens aren't counted as taken. Its opens of another app's data, and
/// anyone else's opens of its data, still are.
#[test]
fn own_apps_opens_of_its_own_data_dont_count() {
    let res = Answer {
        reads: vec![
            read("edge-profile", 1116),   // Edge reading Edge: its own
            read("chrome-profile", 1116), // Edge reading Chrome: not its own
            read("edge-profile", 777),    // a stealer reading Edge
        ],
        doubts: vec![doubt("edge-profile", 1116), doubt("edge-profile", 777)],
        ..Default::default()
    };
    let got = without_own(
        res.clone(),
        &BTreeMap::from([(1116, "edge-profile".to_string())]),
    );
    assert!(
        got.reads.len() == 2 && got.reads[0].store == "chrome-profile" && got.reads[1].pid == 777,
        "reads: {:?}",
        got.reads
    );
    assert!(
        got.doubts.len() == 1 && got.doubts[0].pid == 777,
        "doubts: {:?}",
        got.doubts
    );
    assert_eq!(
        without_own(res, &BTreeMap::new()).reads.len(),
        3,
        "nothing to leave out"
    );
}
