//! sqlite_test.go

use std::collections::HashSet;
use std::fs;

use super::baits_test::temp_dir;
use super::content::Gen;
use super::sqlite::*;
use crate::gofs::j;

type Make = fn(&Gen) -> Vec<u8>;

fn fake_dbs() -> Vec<(&'static str, Make)> {
    vec![
        ("Login Data", gen_login_data),
        ("Cookies", gen_cookies),
        ("Web Data", gen_web_data),
        ("key4.db", gen_key4),
        ("cookies.sqlite", gen_moz_cookies),
    ]
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

/// The fake databases must hold up to a look at the folder listing: never the
/// one-page size of an empty database, and not the same size on every install.
#[test]
fn test_fake_databases_look_used() {
    for (name, make) in fake_dbs() {
        let mut sizes = HashSet::new();
        for _ in 0..30 {
            let db = make(&Gen::new());
            assert!(
                db.starts_with(b"SQLite format 3\x00")
                    && db.len() % SQLITE_PAGE == 0
                    && be32(&db, 28) as usize * SQLITE_PAGE == db.len(),
                "{name}: not a well-formed database file ({} bytes)",
                db.len()
            );
            assert!(
                db.len() >= 5 * SQLITE_PAGE,
                "{name}: {} bytes: an empty-looking database gives a decoy away",
                db.len()
            );
            assert_eq!(
                be32(&db, 92),
                be32(&db, 24),
                "{name}: header says its size can't be trusted"
            );
            sizes.insert(db.len());
        }
        assert!(
            sizes.len() >= 4,
            "{name}: only {} different sizes over 30 installs",
            sizes.len()
        );
    }
}

/// Row encoding, against values worked out by hand from the file format.
#[test]
fn test_sqlite_record_encoding() {
    let got = sql_record(&[
        Val::Null,
        Val::Int(0),
        Val::Int(1),
        Val::Int(5),
        Val::Int(300),
        Val::Text("ab".into()),
        Val::Blob(vec![9]),
    ]);
    assert_eq!(
        got,
        [8, 0, 8, 9, 1, 2, 17, 14, 5, 0x01, 0x2c, b'a', b'b', 9]
    );
    for (v, want) in [
        (0u64, vec![0u8]),
        (127, vec![0x7f]),
        (128, vec![0x81, 0x00]),
        (16383, vec![0xff, 0x7f]),
        (16384, vec![0x81, 0x80, 0x00]),
    ] {
        assert_eq!(sql_varint(v), want, "varint({v})");
    }
}

/// The real test: SQLite itself opens them, finds nothing wrong, and a
/// stealer's query returns rows. (Uses Python's sqlite3 where there is one;
/// only on the test's own temporary files.)
#[test]
fn test_fake_databases_open_in_sqlite() {
    let probe = std::process::Command::new("python")
        .args(["-c", "import sqlite3"])
        .output();
    if !probe.is_ok_and(|o| o.status.success()) {
        eprintln!("no python with sqlite3 to check the databases with");
        return;
    }
    let tmp = temp_dir();
    for (name, make) in fake_dbs() {
        for i in 0..5 {
            fs::write(j(&[tmp.path(), &format!("{name}-{i}")]), make(&Gen::new())).unwrap();
        }
    }
    let script = r#"
import sqlite3, sys, os, glob
queries = {
 "Login Data": "SELECT origin_url, username_value, password_value FROM logins",
 "Cookies": "SELECT host_key, name, encrypted_value FROM cookies",
 "Web Data": "SELECT name_on_card, expiration_month, card_number_encrypted FROM credit_cards",
 "key4.db": "SELECT item1, item2 FROM metaData WHERE id = 'password'",
 "cookies.sqlite": "SELECT host, name, value FROM moz_cookies",
}
bad = 0
for path in sorted(glob.glob(os.path.join(sys.argv[1], "*"))):
    name = os.path.basename(path).rsplit("-", 1)[0]
    try:
        con = sqlite3.connect("file:" + path.replace(os.sep, "/") + "?mode=ro", uri=True)
        ok = con.execute("PRAGMA integrity_check").fetchall()
        rows = con.execute(queries[name]).fetchall()
        tables = con.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
        if ok != [("ok",)] or not rows or any(r[0] is None for r in rows):
            bad += 1
            print("BAD", path, ok, rows[:2])
        else:
            print("ok ", name, os.path.getsize(path), "bytes,", tables, "tables,", len(rows), "rows, e.g.", str(rows[0][:2])[:70])
        con.close()
    except Exception as e:
        bad += 1
        print("BAD", path, repr(e))
sys.exit(1 if bad else 0)
"#;
    let out = std::process::Command::new("python")
        .args(["-I", "-c", script, tmp.path()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{text}");
    assert!(
        out.status.success(),
        "SQLite rejected a fake database:\n{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
