use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{Local, TimeDelta};

use super::archive::{IS_BAIT, Known};
use super::autopsy_test::{temp_dir, write, write_zip};
use super::patterns::KIND_URL;
use super::report::{MAX_UNSURE_URLS, visible};
use super::*;
use crate::alerts::{Address, Alert};

/// A self-unpacking stealer (PyInstaller-like): it unpacks its libraries into
/// a folder in Temp and runs code from there, stages what it collects in
/// another, and puts a copy of itself in a startup folder. The report counts
/// the libraries instead of listing them, lists what it collected, and says
/// what it left behind.
#[test]
fn run_counts_its_own_unpacked_code() {
    let (_d, root) = temp_dir();
    let tmp = gofs::j(&[&root, "Temp"]);
    let mei = gofs::j(&[&tmp, "_MEI1234"]);
    let loot = gofs::j(&[&tmp, "\u{200b} \u{200c}"]);
    let startup = gofs::j(&[&root, "Startup"]);
    let downloads = gofs::j(&[&root, "Downloads"]);
    let exe = gofs::j(&[&downloads, "cracked.exe"]);
    write(&exe, b"MZ the stealer itself");
    for n in ["python310.dll", "_ssl.pyd", "select.pyd", "rar.exe"] {
        write(&gofs::j(&[&mei, n]), format!("MZ library {n}").as_bytes());
    }
    write_zip(
        &gofs::j(&[&mei, "base_library.zip"]),
        &[("abc.pyc", b"code"), ("encodings/utf_8.pyc", b"code")],
    );
    write(&gofs::j(&[&mei, "rarreg.key"]), b"not code");
    write(
        &gofs::j(&[&loot, "Wallets", "Exodus", "Location.txt"]),
        br"C:\Users\x\AppData\Roaming\Exodus",
    );
    write(&gofs::j(&[&startup, "svc.scr"]), b"MZ the stealer itself");
    write(
        &gofs::j(&[&downloads, "other-setup.exe"]),
        b"MZ something else the person downloaded",
    );
    std::fs::create_dir_all(gofs::j(&[&root, "evidence"])).unwrap();

    let c = Case {
        alert_id: "20261126-102024-4be9".into(),
        pid: 900,
        image: exe.clone(),
        tree: vec![900, 901],
        bait_at: Some(Local::now()),
        user: UserInfo {
            profile: root.clone(),
            downloads: downloads.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let (exe2, mei2) = (exe.clone(), mei.clone());
    let (tmp2, dl2, startup2) = (tmp.clone(), downloads.clone(), startup.clone());
    let h = Hooks {
        started_at: Some(Arc::new(|_| Ok(Local::now() - TimeDelta::seconds(5)))),
        code_files: Some(Arc::new(move |pid| {
            if pid == 901 {
                return Ok(vec![
                    exe2.clone(),
                    gofs::j(&[&mei2, "python310.dll"]),
                    gofs::j(&[&mei2, "_ssl.pyd"]),
                ]);
            }
            Ok(vec![exe2.clone()])
        })),
        staging_dirs: Some(Arc::new(move |_: &Case| {
            vec![
                Dir {
                    path: tmp2.clone(),
                    depth: 3,
                },
                Dir {
                    path: dl2.clone(),
                    depth: 1,
                },
            ]
        })),
        startup_dirs: Some(Arc::new(move |_: &Case| vec![startup2.clone()])),
        evidence_dir: gofs::j(&[&root, "evidence"]),
        ..Default::default()
    };
    let a = run(c.clone(), &h);

    let listed: Vec<&str> = a.staged.iter().map(|s| s.path.as_str()).collect();
    for s in &a.staged {
        assert!(
            ![".dll", ".pyd", ".zip", "rar.exe"]
                .iter()
                .any(|x| s.path.ends_with(x)),
            "its own code listed as staged: {} ({})",
            s.path,
            s.what
        );
    }
    let has = |suffix: &str| a.staged.iter().find(|s| s.path.ends_with(suffix));
    assert!(
        has("Location.txt").is_some()
            && has("rarreg.key").is_some()
            && has("other-setup.exe").is_some(),
        "what it collected (and a data file beside its code) must stay listed: {listed:?}"
    );
    assert!(
        has("svc.scr").is_some_and(|s| s.what == "a copy of the program itself"),
        "startup copy = {:?}",
        has("svc.scr")
    );
    assert!(
        a.unpacked.len() == 1 && a.unpacked[0].dir == mei && a.unpacked[0].files == 5,
        "unpacked = {:?}",
        a.unpacked
    );
    assert!(
        a.left.len() == 1
            && a.left[0].contains("a copy of itself")
            && a.left[0].contains("svc.scr"),
        "left = {:?}",
        a.left
    );

    let text = plain_text(&Alert {
        id: c.alert_id.clone(),
        autopsy: Some(a),
        ..Default::default()
    });
    for want in [
        "the program's own code, unpacked there",
        "What it left behind",
        "‹U+200B›",
        "‹U+200C›",
        "a copy of the program itself",
    ] {
        assert!(text.contains(want), "report lacks {want:?}:\n{text}");
    }
    assert!(
        !text.contains("python310.dll") && !text.contains("utf_8.pyc"),
        "report lists its libraries:\n{text}"
    );
}

#[test]
fn visible_marks_hidden_characters() {
    for (input, want) in [
        (
            r"C:\Users\x\AppData\Local\Temp\_MEI1\a.pyd",
            r"C:\Users\x\AppData\Local\Temp\_MEI1\a.pyd",
        ),
        (
            "C:\\Temp\\   \u{200b}   \u{200c}  \\Wallets",
            "C:\\Temp\\\"   ‹U+200B›   ‹U+200C›  \"\\Wallets",
        ),
        ("/tmp/ hidden/x", "/tmp/\" hidden\"/x"),
        (
            "/home/me/Documents/budget 2026.txt",
            "/home/me/Documents/budget 2026.txt",
        ),
        (
            "C:\\Users\\x\\AppData\\Local\\Temp\\\u{200e}\\loot.zip",
            "C:\\Users\\x\\AppData\\Local\\Temp\\\"‹U+200E›\"\\loot.zip",
        ),
    ] {
        assert_eq!(visible(input), want, "visible({input:?})");
    }
}

#[test]
fn glued_addresses_are_dropped() {
    let mem: BTreeMap<String, String> = [
        "https://discord.com/login",
        "https://discord.com/loginemailmorgan@outlook.compasswordv10",
        "https://discord.com/login/next",
        "https://discord.com/login?x=1",
        "http://191.44.109.252:8000",
    ]
    .iter()
    .map(|v| (v.to_string(), KIND_URL.to_string()))
    .collect();
    let got: Vec<String> = addresses(&mem, &BTreeMap::new())
        .into_iter()
        .map(|a| a.value)
        .collect();
    assert!(
        !got.contains(&"https://discord.com/loginemailmorgan@outlook.compasswordv10".to_string()),
        "an address with the next field run on is kept"
    );
    for v in [
        "https://discord.com/login",
        "https://discord.com/login/next",
        "https://discord.com/login?x=1",
        "http://191.44.109.252:8000",
    ] {
        assert!(got.contains(&v.to_string()), "{v} dropped");
    }
}

#[test]
fn report_shows_only_a_few_memory_only_addresses() {
    let mut ap = Autopsy {
        headline: "x".into(),
        evidence: "/e".into(),
        ..Default::default()
    };
    ap.addresses.push(Address {
        kind: KIND_DISCORD.into(),
        value: super::patterns_test::webhook("1/abc"),
        r#where: "memory".into(),
    });
    for i in 0..30 {
        ap.addresses.push(Address {
            kind: KIND_URL.into(),
            value: format!("https://docs.example.org/page{}", "x".repeat(i)),
            r#where: "memory".into(),
        });
    }
    let text = plain_text(&Alert {
        id: "a".into(),
        autopsy: Some(ap),
        ..Default::default()
    });
    assert!(
        text.contains(&super::patterns_test::webhook("1/abc"))
            && text.contains("… and 22 more web addresses found only in its memory"),
        "report:\n{text}"
    );
    let n = text.matches("docs.example.org").count();
    assert_eq!(n, MAX_UNSURE_URLS, "{n} memory-only addresses shown");
}

#[test]
fn an_empty_file_is_no_copy_of_an_empty_bait() {
    let (_d, root) = temp_dir();
    let bait = gofs::j(&[&root, "Vivaldi", "LOCK"]);
    write(&bait, b"");
    let mut k = Known::new(
        &BTreeMap::from([(bait, "MetaMask wallet".to_string())]),
        &[],
        &BTreeMap::new(),
    );
    let (v, what) = k.classify(
        &gofs::j(&[&root, "Temp", "wct53BD.tmp"]),
        0,
        Some(&mut || Some(0)),
    );
    assert_ne!(
        v, IS_BAIT,
        "an empty temp file was taken for a bait: {what}"
    );
}

/// Not a Go test: archives that aren't what they say they are give an error
/// (and what was listed before it), never a panic.
#[test]
fn malformed_archives_dont_panic() {
    let (_d, root) = temp_dir();
    let mut k = Known::new(&BTreeMap::new(), &[], &BTreeMap::new());
    let zip = gofs::j(&[&root, "bad.zip"]);
    write(&zip, b"PK\x03\x04 not really a zip");
    let tgz = gofs::j(&[&root, "bad.tgz"]);
    write(&tgz, b"\x1f\x8b\x08\x00 not really gzip");
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    let tarp = gofs::j(&[&root, "bad.tar"]);
    write(&tarp, &tar);
    for (p, kind) in [(&zip, "zip"), (&tgz, "tar.gz"), (&tarp, "tar")] {
        assert_eq!(archive::archive_kind(p), kind);
        let (entries, _, err) = k.list_archive(p, kind);
        assert!(
            entries.is_empty() && err.is_some(),
            "{kind}: {entries:?} {err:?}"
        );
    }
}

/// Not a Go test: a tar.gz is listed, and an entry with a bait's bytes is
/// known by them (a tar keeps no checksums: the entry itself is read).
#[test]
fn tar_gz_entries_are_checked() {
    let (_d, root) = temp_dir();
    let bait = gofs::j(&[&root, "Chrome", "Profile 23", "Login Data"]);
    write(&bait, b"SQLite format 3\x00 fake passwords");
    let mut k = Known::new(
        &BTreeMap::from([(bait.clone(), "extra profile".to_string())]),
        &[],
        &BTreeMap::new(),
    );
    let p = gofs::j(&[&root, "out.tgz"]);
    let gz =
        flate2::write::GzEncoder::new(File::create(&p).unwrap(), flate2::Compression::default());
    let mut tb = tar::Builder::new(gz);
    for (name, b) in [
        ("loot/copied", &std::fs::read(&bait).unwrap()[..]),
        ("loot/System.txt", b"os: test"),
    ] {
        let mut h = tar::Header::new_ustar();
        h.set_size(b.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tb.append_data(&mut h, name, b).unwrap();
    }
    tb.into_inner().unwrap().finish().unwrap();
    assert_eq!(archive::archive_kind(&p), "tar.gz");
    let (entries, more, err) = k.list_archive(&p, "tar.gz");
    assert!(
        err.is_none() && more == 0 && entries.len() == 2,
        "{entries:?} {err:?}"
    );
    assert!(
        entries[0].what.starts_with("a bait (extra profile)"),
        "{entries:?}"
    );
    assert!(entries[1].what.is_empty(), "{entries:?}");
}

/// Not a Go test: a deflated zip (what stealers make; this one by Python's
/// zipfile) is listed and checked by its CRC, with the zip crate built
/// without any decompressor, as it ships.
#[test]
fn deflated_zip_is_listed() {
    const ZIP: &[u8] = &[
        0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x8d, 0x66, 0x8c, 0x5d, 0x59,
        0x56, 0x51, 0xb9, 0x25, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00,
        0x6c, 0x6f, 0x6f, 0x74, 0x2f, 0x4c, 0x6f, 0x67, 0x69, 0x6e, 0x20, 0x44, 0x61, 0x74, 0x61,
        0x0b, 0x0e, 0xf4, 0xc9, 0x2c, 0x49, 0x55, 0x48, 0xcb, 0x2f, 0xca, 0x4d, 0x2c, 0x51, 0x30,
        0x66, 0x50, 0x48, 0x4b, 0xcc, 0x4e, 0x55, 0x28, 0x48, 0x2c, 0x2e, 0x2e, 0xcf, 0x2f, 0x4a,
        0x29, 0x56, 0x08, 0x1e, 0xe6, 0xf2, 0x00, 0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x8d, 0x66, 0x8c, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x6c, 0x6f, 0x6f, 0x74, 0x2f, 0x03, 0x00, 0x50,
        0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x8d, 0x66, 0x8c, 0x5d,
        0x59, 0x56, 0x51, 0xb9, 0x25, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x6c, 0x6f, 0x6f, 0x74, 0x2f, 0x4c, 0x6f, 0x67, 0x69, 0x6e, 0x20, 0x44, 0x61, 0x74, 0x61,
        0x50, 0x4b, 0x01, 0x02, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x8d, 0x66, 0x8c,
        0x5d, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0xfd, 0x41, 0x52, 0x00, 0x00,
        0x00, 0x6c, 0x6f, 0x6f, 0x74, 0x2f, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x02, 0x00, 0x70, 0x00, 0x00, 0x00, 0x77, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let (_d, root) = temp_dir();
    let bait = gofs::j(&[&root, "Chrome", "Profile 23", "Login Data"]);
    write(&bait, &b"SQLite format 3\x00 fake passwords ".repeat(8));
    let p = gofs::j(&[&root, "out.zip"]);
    write(&p, ZIP);
    let mut k = Known::new(
        &BTreeMap::from([(bait, "extra profile".to_string())]),
        &[],
        &BTreeMap::new(),
    );
    assert_eq!(archive::archive_kind(&p), "zip");
    let (entries, more, err) = k.list_archive(&p, "zip");
    assert!(
        err.is_none() && more == 0 && entries.len() == 1,
        "{entries:?} {err:?}"
    );
    assert!(
        entries[0].name == "loot/Login Data"
            && entries[0].size == 256
            && entries[0].what.starts_with("a bait (extra profile)"),
        "{entries:?}"
    );
}
