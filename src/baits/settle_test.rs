//! settle_test.go

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::Arc;

use super::apply::{LEGACY_MARKERS, create_inner};
use super::baits_test::*;
use super::content::{Gen, gen_passwords_txt};
use super::gofs::{base, dir, j};
use super::*;
use crate::paths;

/// A bait the way the catalog's document baits are made: one file in d,
/// named from a pool.
fn pooled(d: &str) -> Spec {
    let d = d.to_string();
    Spec {
        id: "doc".into(),
        name: "a document".into(),
        kind: KIND_FILE.into(),
        files: Some(Arc::new(move |u: &UserInfo| {
            let (name, alt) = vary_file(
                u,
                "doc",
                &["Passwords.kdbx", "Database.kdbx", "keepass.kdbx"],
            );
            vec![
                FileSpec::new(j(&[&d, &name]), false, gen_passwords_txt)
                    .alt(alt)
                    .text(),
            ]
        })),
        ..Default::default()
    }
}

const YOURS: &str = "my real passwords, not a bait";

fn write(path: &str, text: &str) {
    fs::write(path, text).unwrap();
}

fn user() -> UserInfo {
    UserInfo {
        variant: "a1b2c3".into(),
        ..Default::default()
    }
}

/// The name this install would use is already a file of yours: the bait gets
/// another name of its pool, the choice sticks, and your file is not touched.
#[test]
fn test_bait_takes_another_name_when_yours_is_there() {
    let tmp = temp_dir();
    let s = pooled(tmp.path());
    let mut u = user();
    let mine = s.files_for(&u)[0].path.clone();
    write(&mine, YOURS);

    let shared = UserInfo {
        variant: u.variant.clone(),
        names: BTreeMap::from([("other".into(), "x".into())]),
        ..Default::default()
    };
    let inw = settle(&s, &mut u, &HashSet::new());
    assert!(inw.is_empty(), "still in the way: {inw:?}");
    let got = s.files_for(&u)[0].path.clone();
    assert_ne!(got, mine, "the bait would still be your file");
    assert!(gone(&got), "{got} is there already");
    assert_eq!(
        u.names["doc"],
        base(&got),
        "the name isn't kept: {:?}",
        u.names
    );
    // Settling again changes nothing: the new name is free.
    settle(&s, &mut u, &HashSet::new());
    assert_eq!(s.files_for(&u)[0].path, got, "the name moved again");

    // Planting it leaves your file as it was.
    let (bs, err) = create_inner(&s, &u, &Gen::new());
    assert!(
        err.is_ok() && bs.files.len() == 1 && bs.files[0].created && bs.files[0].path == got,
        "create: {err:?}, {bs:?}"
    );
    assert_eq!(
        fs::read_to_string(&mine).unwrap(),
        YOURS,
        "your file was changed"
    );

    // A config's map isn't written to through a copy of its user (Plan
    // settles on a copy to see whether a bait fits).
    let mut cp = shared.clone();
    write(&s.files_for(&cp)[0].path, YOURS);
    settle(&s, &mut cp, &HashSet::new());
    assert!(
        !shared.names.contains_key("doc")
            && !cp.names["doc"].is_empty()
            && cp.names["other"] == "x",
        "copy {:?}, original {:?}",
        cp.names,
        shared.names
    );
}

/// Every name of the pool is a file of yours: the bait isn't planted at all.
#[test]
fn test_bait_is_left_out_when_every_name_is_yours() {
    let tmp = temp_dir();
    let s = pooled(tmp.path());
    let mut u = user();
    for n in &s.files_for(&u)[0].alt.as_ref().unwrap().pool {
        write(&j(&[tmp.path(), n]), YOURS);
    }
    let inw = settle(&s, &mut u, &HashSet::new());
    assert!(
        inw.len() == 1 && u.names.is_empty(),
        "in the way {inw:?}, names {:?}",
        u.names
    );
    // And if it comes to planting all the same, your file is not taken over:
    // no bait on record, nothing written, nothing of it kept.
    let (bs, err) = create_inner(&s, &u, &Gen::new());
    assert!(
        err.is_err() && bs.files.is_empty(),
        "your file became a bait: {err:?}, {bs:?}"
    );
    assert_eq!(
        fs::read_to_string(&inw[0]).unwrap(),
        YOURS,
        "your file was changed"
    );
}

/// What's not in the way: ABA's own baits (a rename looks at names while the
/// old baits are still there). Settle never opens a file to tell (it might be a
/// bait), so a file of the original honeypot script is in the way like any
/// other, and left as it is.
#[test]
fn test_own_baits_are_not_in_the_way() {
    let tmp = temp_dir();
    let s = pooled(tmp.path());
    let mut u = user();
    let p = s.files_for(&u)[0].path.clone();
    write(&p, "an ABA bait");
    let inw = settle(&s, &mut u, &HashSet::from([paths::key(&p)]));
    assert!(
        inw.is_empty() && u.names.is_empty(),
        "ABA's own bait counted as yours: {inw:?} {:?}",
        u.names
    );

    let legacy = format!("login: {}", LEGACY_MARKERS[0]);
    write(&p, &legacy);
    let inw = settle(&s, &mut u, &HashSet::new());
    assert!(
        inw.is_empty() && !u.names["doc"].is_empty(),
        "a file of the old script wasn't stepped around: {inw:?} {:?}",
        u.names
    );
    assert_eq!(
        fs::read_to_string(&p).unwrap(),
        legacy,
        "the old script's file was changed"
    );
}

/// A bait you added yourself is the file you named, as it is.
#[test]
fn test_a_bait_you_added_takes_your_file() {
    let tmp = temp_dir();
    let p = j(&[tmp.path(), "notes.txt"]);
    write(&p, YOURS);
    let mut s = custom_spec("custom-x", &p);
    let mut u = user();
    let inw = settle(&s, &mut u, &HashSet::new());
    assert!(inw.is_empty(), "in the way: {inw:?}");
    // (Without the audit rule, which needs administrator rights.)
    let pp = p.clone();
    s.files = Some(Arc::new(move |_: &UserInfo| {
        vec![FileSpec::new(pp.clone(), false, gen_passwords_txt).text()]
    }));
    let (bs, err) = create_inner(&s, &u, &Gen::new());
    assert!(
        err.is_ok() && bs.files.len() == 1 && !bs.files[0].created && bs.files[0].text == YOURS,
        "create: {err:?}, {bs:?}"
    );
}

/// The catalog: with a file of yours under every name a document bait could
/// get, setup doesn't offer that bait; with one name free, it does, and under
/// that name.
#[test]
fn test_plan_keeps_catalog_baits_off_your_files() {
    let tmp = temp_dir();
    // Go runs this against the real Program Files; here it's the temporary one.
    isolate_program_files(tmp.path());
    let home = tmp.path();
    let mut u = UserInfo {
        variant: "a1b2c3".into(),
        profile: home.into(),
        desktop: j(&[home, "Desktop"]),
        documents: j(&[home, "Documents"]),
        downloads: j(&[home, "Downloads"]),
        local_app_data: j(&[home, "AppData", "Local"]),
        roaming_app_data: j(&[home, "AppData", "Roaming"]),
        ..Default::default()
    };
    for d in [
        &u.desktop,
        &u.documents,
        &u.downloads,
        &u.local_app_data,
        &u.roaming_app_data,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    let spec = CATALOG
        .iter()
        .find(|s| {
            s.kind == KIND_FILE && s.files.is_some() && s.inside.is_none() && {
                let f = s.files_for(&u);
                f.len() == 1 && f[0].alt.is_some() && dir(&f[0].path) == u.documents
            }
        })
        .cloned()
        .expect("no document bait with a pool of names in this catalog");
    let fits = |u: &UserInfo| {
        plan(u, &HashSet::new())
            .into_iter()
            .find(|a| a.spec.id == spec.id)
            .unwrap()
    };
    let a = fits(&u);
    assert!(
        a.available,
        "{} doesn't fit an empty home: {}",
        spec.id, a.reason
    );

    let pool = spec.files_for(&u)[0].alt.as_ref().unwrap().pool.clone();
    for n in &pool {
        write(&j(&[&u.documents, n]), YOURS);
    }
    let a = fits(&u);
    assert!(
        !a.available && a.reason.contains("already have a file"),
        "offered on top of your files: {a:?}"
    );

    let last = pool.last().unwrap();
    fs::remove_file(j(&[&u.documents, last])).unwrap();
    let a = fits(&u);
    assert!(a.available, "one name is free, but: {}", a.reason);
    settle(&spec, &mut u, &HashSet::new());
    assert_eq!(
        base(&spec.files_for(&u)[0].path),
        *last,
        "want the free name"
    );
}
