use chrono::Local;

use super::autopsy_test::temp_dir;
use super::bundle::prune_evidence;
use crate::gofs;

/// Old evidence gives way to new: the memory copies of the oldest folders
/// first, never what the autopsy found, and never the folder just written.
#[test]
fn prune_evidence_oldest_big_parts_first() {
    let (_d, root) = temp_dir();
    let now = Local::now();
    let mk = |id: &str, memory: usize, staged: usize| {
        let dir = gofs::j(&[&root, id]);
        let write = |rel: &str, n: usize| {
            let p = gofs::j(&[&dir, rel]);
            std::fs::create_dir_all(gofs::dir(&p)).unwrap();
            std::fs::write(&p, vec![0u8; n]).unwrap();
        };
        write("autopsy.json", 10);
        if memory > 0 {
            write("memory/pid-1.bin", memory);
        }
        if staged > 0 {
            write("staged/00-loot.zip", staged);
        }
        dir
    };
    let oldest = mk("20261101-090000-aaaa", 400, 100);
    let middle = mk("20261102-090000-bbbb", 400, 100);
    let newest = mk("20261103-090000-cccc", 400, 100);
    let has = |dir: &str, rel: &str| std::fs::metadata(gofs::j(&[dir, rel])).is_ok();

    // 1530 bytes in all, 1200 allowed: the oldest memory copy (400) goes.
    let removed = prune_evidence(&root, &newest, 1200, now);
    assert!(
        removed.len() == 1
            && !has(&oldest, "memory")
            && has(&oldest, "staged")
            && has(&middle, "memory"),
        "removed {removed:?}"
    );
    assert!(
        has(&oldest, "autopsy.json") && has(&oldest, "removed.txt"),
        "the oldest folder lost its findings, or says nothing about what went"
    );
    // 500 allowed: both older memory copies and staged folders go; the newest
    // is kept whole even though it alone is over.
    prune_evidence(&root, &newest, 500, now);
    assert!(
        !has(&middle, "memory") && !has(&oldest, "staged") && !has(&middle, "staged"),
        "older folders kept their big parts"
    );
    assert!(
        has(&newest, "memory") && has(&newest, "staged") && has(&middle, "autopsy.json"),
        "the newest folder, or an older one's findings, was touched"
    );
    // Under the limit: nothing happens.
    let r = prune_evidence(&root, &newest, 1 << 20, now);
    assert!(r.is_empty(), "removed {r:?} with room to spare");
}
