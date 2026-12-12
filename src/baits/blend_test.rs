//! blend_windows_test.go

use std::collections::HashSet;
use std::fs;

use chrono::{DateTime, Local, TimeDelta, Timelike};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_FLAGS_AND_ATTRIBUTES, GetFileAttributesExW,
    GetFileAttributesW, GetFileExInfoStandard, SetFileAttributesW, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows::core::HSTRING;

use super::apply::{LEGACY_EMPTY_DB, age_file, age_tree};
use super::baits_test::*;
use super::blend_windows::{indexed_like_folder, set_times};
use super::catalog_windows::pf;
use super::*;
use crate::config::BaitState;
use crate::gofs::{base, dir, j, walk};

/// Creating "Discord\Update.exe" takes no admin rights. An empty or unsigned
/// file there used to make ABA retire its Discord decoy within five minutes:
/// plant a handful of those, wait, and most tripwires removed themselves.
#[test]
fn test_fake_app_marker_is_not_an_install() {
    let (_root, u) = test_user();
    let stub = |f: fn(&str, &str) -> bool| GENUINE_STUB.with(|g| g.set(Some(f)));
    stub(|_, _| false); // nothing here is signed
    let marker = j(&[&u.local_app_data, "Discord", "Update.exe"]);
    mkdir_write(&marker, b"pretend app");
    let discord = by_id("discord").unwrap();

    let (m, genuine) = installed(&discord, &u);
    assert!(
        m == marker && !genuine,
        "Installed = {m:?}, {genuine}; want the marker, not genuine"
    );
    // A decoy that's already planted stays available (it isn't taken away at
    // the next `aba configure`)...
    let a = &plan_of(&u, &set(&["discord"]))["discord"];
    assert!(
        a.available,
        "a fake marker made the planted decoy unavailable: {}",
        a.reason
    );
    // ...but nothing new is planted over what might be a real, unsigned build.
    assert!(
        !plan_of(&u, &set(&[]))["discord"].available,
        "planting over a possible real install"
    );
    // Signed by the publisher: that's the app.
    stub(|_, signer| signer == "Discord");
    let (m, genuine) = installed(&discord, &u);
    assert!(
        m == marker && genuine,
        "genuine install not recognised: {m:?}, {genuine}"
    );
    // Program Files takes admin rights to write to, so anything there counts.
    stub(|_, _| false);
    let fz = by_id("filezilla").unwrap();
    let pf_marker = fz.markers.as_ref().unwrap()(&u)[0].clone();
    assert!(pf_marker.starts_with(&pf()));
    mkdir_write(&pf_marker, b"");
    assert!(
        installed(&fz, &u).1,
        "an app in Program Files should count as installed"
    );
    let dirs = owner_dirs(&discord, &u);
    assert!(
        !dirs.is_empty() && dirs[0] == j(&[&u.local_app_data, "Discord"]),
        "OwnerDirs = {dirs:?}"
    );
}

/// Every marker must be a file with a publisher to check: a folder anyone can
/// create, or an app without a known signer, would bring the bypass back.
#[test]
fn test_every_marker_can_be_verified() {
    let (_root, u) = test_user();
    for s in CATALOG.iter() {
        let Some(markers) = &s.markers else { continue };
        assert!(
            !s.signer.is_empty(),
            "{} has markers but no signer to verify them against",
            s.id
        );
        for m in markers(&u) {
            assert!(
                m.to_lowercase().ends_with(".exe"),
                "{}: marker {m} isn't an executable",
                s.id
            );
        }
    }
}

/// `^[a-z0-9]{8}\.default-release$`
fn looks_like_firefox_profile(p: &str) -> bool {
    p.len() == 24
        && p[..8]
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && &p[8..] == ".default-release"
}

/// Without per-install names, skipping the baits is a list of file names.
#[test]
fn test_bait_names_differ_per_install() {
    let (_root, u) = test_user();
    let paths_of = |u: &UserInfo| {
        let mut out = std::collections::HashMap::new();
        for s in CATALOG.iter() {
            for (i, f) in s.files_for(u).into_iter().enumerate() {
                out.insert(format!("{}/{i}", s.id), f.path);
            }
        }
        out
    };
    // An install from before this existed keeps exactly the names it has.
    let legacy = paths_of(&u);
    for (id, want) in [
        ("desktop-passwords/0", j(&[&u.desktop, "passwords.txt"])),
        (
            "seed-phrase/0",
            j(&[&u.documents, "wallet recovery phrase.txt"]),
        ),
        (
            "backup-codes/0",
            j(&[&u.documents, "google backup codes.txt"]),
        ),
        ("keepass/0", j(&[&u.documents, "Passwords.kdbx"])),
        (
            "discord/0",
            j(&[
                &u.roaming_app_data,
                r"discord\Local Storage\leveldb\000005.ldb",
            ]),
        ),
        (
            "firefox/1",
            j(&[
                &u.roaming_app_data,
                r"Mozilla\Firefox\Profiles\q8m3kx2v.default-release\logins.json",
            ]),
        ),
    ] {
        assert_eq!(
            legacy[id], want,
            "legacy name changed: {id} (an upgrade would orphan the planted bait)"
        );
    }
    // With a variant: stable for that install, different between installs.
    let (mut a, mut b) = (u.clone(), u.clone());
    (a.variant, b.variant) = ("0123456789abcdef".into(), "fedcba9876543210".into());
    let (pa, pa2, pb) = (paths_of(&a), paths_of(&a), paths_of(&b));
    let mut differ = 0;
    for (id, p) in &pa {
        assert_eq!(p, &pa2[id], "{id} isn't stable for one install");
        if *p != pb[id] {
            differ += 1;
        }
    }
    assert!(
        differ >= 4,
        "only {differ} bait paths differ between two installs"
    );
    // Whatever name is picked still has to be something a file grabber takes.
    let tempting = |n: &str| {
        let n = n.to_lowercase();
        [
            "pass", "seed", "wallet", "recovery", "backup", "2fa", "codes", "kdbx",
        ]
        .iter()
        .any(|w| n.contains(w))
    };
    let mut seen = HashSet::new();
    for i in 0..200u8 {
        let mut v = u.clone();
        v.variant = format!(
            "{}{}{}",
            ((b'a' + i % 26) as char).to_string().repeat(3),
            (b'0' + i % 10) as char,
            (b'A' + i / 26) as char
        );
        for id in [
            "home-passwords",
            "documents-passwords",
            "desktop-passwords",
            "seed-phrase",
            "backup-codes",
            "keepass",
        ] {
            let s = by_id(id).unwrap();
            let name = base(&s.files_for(&v)[0].path);
            assert!(
                tempting(&name),
                "{id}: {name:?} isn't a name a grabber looks for"
            );
            seen.insert(format!("{id}|{name}"));
        }
        let ff = by_id("firefox").unwrap();
        let prof = base(&dir(&ff.files_for(&v)[1].path));
        assert!(
            looks_like_firefox_profile(&prof),
            "firefox profile name {prof:?} doesn't look like one"
        );
        let d = by_id("discord").unwrap();
        let n = base(&d.files_for(&v)[0].path);
        assert!(
            n.len() == 10 && n[..6].bytes().all(|c| c.is_ascii_digit()) && n.ends_with(".ldb"),
            "leveldb file name {n:?}"
        );
    }
    assert!(
        seen.len() >= 20,
        "only {} distinct file-bait names over 200 installs",
        seen.len()
    );
}

fn ft(f: windows::Win32::Foundation::FILETIME) -> DateTime<Local> {
    let t = ((f.dwHighDateTime as i64) << 32 | f.dwLowDateTime as i64) - 116_444_736_000_000_000;
    DateTime::from_timestamp_nanos(t * 100).with_timezone(&Local)
}

/// A file's created, last opened and last written times.
fn times(path: &str) -> (DateTime<Local>, DateTime<Local>, DateTime<Local>) {
    let mut d = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: d is what GetFileExInfoStandard fills.
    unsafe {
        GetFileAttributesExW(
            &HSTRING::from(path),
            GetFileExInfoStandard,
            &mut d as *mut _ as *mut _,
        )
    }
    .unwrap();
    (
        ft(d.ftCreationTime),
        ft(d.ftLastAccessTime),
        ft(d.ftLastWriteTime),
    )
}

/// A folder listing shows a file's dates without opening it. A planted bait
/// used to have all three dates identical to the tick, inside a folder created
/// a moment ago: easy to tell from the real thing without tripping anything.
#[test]
fn test_planted_files_look_used() {
    let tmp = temp_dir();
    let root = j(&[tmp.path(), "discord"]);
    let leveldb = j(&[&root, "Local Storage", "leveldb"]);
    fs::create_dir_all(&leveldb).unwrap();
    let files = [
        j(&[&leveldb, "000005.ldb"]),
        j(&[&leveldb, "CURRENT"]),
        j(&[&root, "settings.json"]),
    ];
    let now = Local::now();
    let month = now - TimeDelta::hours(29 * 24);
    for f in &files {
        fs::write(f, b"x").unwrap();
        age_file(f);
        let (c, a, w) = times(f);
        assert!(
            c < month,
            "{f}: created {c}, should be at least a month ago"
        );
        assert!(
            c < w && w <= a && a <= now,
            "{f}: want created < modified <= opened <= now, got {c} / {w} / {a}"
        );
        assert!(
            c != w && w != a,
            "{f}: identical timestamps give a planted file away: {c} / {w} / {a}"
        );
    }
    age_tree(&root, "");
    for d in [root.clone(), j(&[&root, "Local Storage"]), leveldb.clone()] {
        let (dc, _, _) = times(&d);
        walk(&d, &mut |p, _| {
            if p != d {
                let (c, _, _) = times(p);
                assert!(
                    c >= dc,
                    "{p} (created {c}) is older than the folder it's in, {d} (created {dc})"
                );
            }
        });
        assert!(dc < month, "folder {d} looks brand new (created {dc})");
    }
}

fn attrs(p: &str) -> u32 {
    // SAFETY: plain Win32 call.
    let a = unsafe { GetFileAttributesW(&HSTRING::from(p)) };
    assert_ne!(a, u32::MAX);
    a
}

fn set_no_index(p: &str, on: bool) {
    let mut a = attrs(p) & !FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;
    if on {
        a |= FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;
    }
    // SAFETY: plain Win32 call.
    unsafe { SetFileAttributesW(&HSTRING::from(p), FILE_FLAGS_AND_ATTRIBUTES(a)) }.unwrap();
}

/// Baits take the indexing setting of the folder they're in, like any file
/// created there. (They used to be the only "don't index" files in Documents.)
#[test]
fn test_indexing_matches_the_folder() {
    let tmp = temp_dir();
    let d = tmp.path();
    let f = j(&[d, "passwords.txt"]);
    fs::write(&f, b"x").unwrap();
    let no_index = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;
    set_no_index(d, false);
    set_no_index(&f, true); // what older versions did
    indexed_like_folder(&f);
    assert_eq!(
        attrs(&f) & no_index,
        0,
        "a bait in an indexed folder is still marked \"don't index\""
    );
    set_no_index(d, true); // e.g. AppData
    indexed_like_folder(&f);
    assert_ne!(
        attrs(&f) & no_index,
        0,
        "a bait in a non-indexed folder should match it"
    );
}

fn stat(p: &str) -> (u64, std::time::SystemTime) {
    let md = fs::metadata(p).unwrap();
    (md.len(), md.modified().unwrap())
}

/// An install made by an older version, after the upgrade: the baits it
/// planted are brought in line without ABA then thinking someone changed them.
#[test]
fn test_blend_upgrades_an_older_install() {
    let (_root, mut u) = test_user();
    u.decoy_browser = "vivaldi".into();
    let viv = by_id("vivaldi").unwrap();
    let g = Gen::new();
    let mut bs = BaitState {
        id: "vivaldi".into(),
        status: "ok".into(),
        ..Default::default()
    };
    // What v0.5 planted: an empty one-page database (and small text files),
    // every date identical, in folders made that same minute.
    let old = (Local::now() - TimeDelta::hours(90 * 24))
        .with_nanosecond(0)
        .unwrap();
    let mut empty = vec![0u8; LEGACY_EMPTY_DB as usize];
    empty[..16].copy_from_slice(b"SQLite format 3\x00");
    for f in viv.files_for(&u) {
        let db = ["Login Data", "Cookies", "Web Data"]
            .iter()
            .any(|s| f.path.ends_with(s));
        mkdir_write(&f.path, if db { &empty } else { br#"{"profile":{}}"# });
        set_times(&f.path, old, old, old);
        bs.files.push(stat_file(&f.path));
    }
    bs.created_dirs = vec![j(&[&u.local_app_data, "Vivaldi"])];

    assert!(blend(&mut bs, &viv, &u, &g), "nothing was upgraded");
    for f in &bs.files {
        let md = fs::metadata(&f.path).unwrap();
        assert!(
            md.len() as i64 == f.size
                && Some(DateTime::<Local>::from(md.modified().unwrap())) == f.mod_time,
            "{}: the record wasn't updated, so the health check would report it as modified",
            f.path
        );
        let (c, a, w) = times(&f.path);
        assert!(
            c != w && w != a,
            "{}: still has identical timestamps",
            f.path
        );
        if f.path.ends_with("Login Data") {
            assert!(
                md.len() as i64 > LEGACY_EMPTY_DB,
                "Login Data is still an empty database ({} bytes)",
                md.len()
            );
            let b = fs::read(&f.path).unwrap();
            assert!(
                String::from_utf8_lossy(&b).contains("CREATE TABLE logins"),
                "Login Data has no logins table"
            );
        }
    }
    let root = bs.created_dirs[0].clone();
    let (rc, _, _) = times(&root);
    walk(&root, &mut |p, _| {
        if p != root {
            assert!(times(p).0 >= rc, "{p} is older than the decoy's folder");
        }
    });
    // A second pass has nothing left to do, and leaves the files alone.
    let before = stat(&bs.files[1].path);
    assert!(
        !blend(&mut bs, &viv, &u, &g),
        "blending twice changed something again"
    );
    assert_eq!(
        stat(&bs.files[1].path),
        before,
        "a second pass rewrote a file"
    );
    // A file the real app (or you) has written to since is never touched.
    let mine = bs.files[0].path.clone();
    fs::write(&mine, b"the real app's data now").unwrap();
    blend(&mut bs, &viv, &u, &g);
    assert_eq!(
        fs::read(&mine).unwrap(),
        b"the real app's data now",
        "Blend rewrote a file that was no longer ABA's"
    );
}
