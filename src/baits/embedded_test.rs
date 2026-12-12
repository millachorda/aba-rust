//! embedded_windows_test.go

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

use super::baits_test::*;
use super::catalog_windows::pf;
use super::content::Gen;
use super::*;
use crate::config::BaitState;
use crate::gofs::{base, dir, j};

/// realBrowser makes u look like someone who uses Chrome: the program in
/// Program Files and a User Data folder with the given profiles registered.
fn real_browser(u: &UserInfo, local_state: &str, folders: &[&str]) -> String {
    mkdir_write(&j(&[&pf(), r"Google\Chrome\Application\chrome.exe"]), b"");
    let ud = j(&[&u.local_app_data, r"Google\Chrome\User Data"]);
    for f in folders {
        fs::create_dir_all(j(&[&ud, f])).unwrap();
    }
    mkdir_write(&j(&[&ud, "Local State"]), local_state.as_bytes());
    ud
}

fn profile_number(name: &str) -> Option<i64> {
    let n = name.strip_prefix("Profile ")?;
    if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// A stealer that checks "is this browser really installed?" before touching
/// its data never opens a decoy. A fake profile inside the real browser passes
/// that check, so it's only planted where the real browser is.
#[test]
fn test_profile_bait_needs_the_real_browser() {
    let (_root, mut u) = test_user();
    assert!(
        !plan_of(&u, &set(&[]))["chrome-profile"].available,
        "no Chrome here: nothing to plant a profile into"
    );
    // The program without any data (never started) isn't enough either.
    let exe = j(&[&pf(), r"Google\Chrome\Application\chrome.exe"]);
    mkdir_write(&exe, b"");
    assert!(
        !plan_of(&u, &set(&[]))["chrome-profile"].available,
        "Chrome was never used: there's no profile data to sit next to"
    );
    let ud = real_browser(
        &u,
        r#"{"profile":{"info_cache":{"Default":{},"Profile 1":{}},"profiles_created":2}}"#,
        &["Default", "Profile 1"],
    );
    let got = plan_of(&u, &set(&[]));
    assert!(
        got["chrome-profile"].available,
        "Chrome is installed and used: {:?}",
        got["chrome-profile"]
    );
    assert!(
        !got["edge-profile"].available && !got["brave-profile"].available,
        "only Chrome is here"
    );
    // ABA's own fake Brave isn't a real browser to plant a profile into.
    u.decoy_browser = "brave".into();
    for f in by_id("brave").unwrap().files_for(&u) {
        mkdir_write(&f.path, b"{}");
    }
    assert!(
        !plan_of(&u, &set(&["brave"]))["brave-profile"].available,
        "a profile bait was offered inside ABA's own decoy browser"
    );

    let spec = by_id("chrome-profile").unwrap();
    u.embedded = BTreeMap::from([("chrome-profile".to_string(), free_profile(&spec, &u))]);
    let files = spec.files_for(&u);
    assert!(
        files[0].path.starts_with(&format!(r"{ud}\Profile "))
            && base(&files[0].path) == "Login Data",
        "files: {}",
        files[0].path
    );
    let dirs = owner_dirs(&spec, &u);
    assert!(
        dirs.len() == 3 && dirs[0] == dir(&exe),
        "the real Chrome's folders: {dirs:?}"
    );
}

/// The folder must be one the browser isn't using and won't get to soon:
/// Chrome names a new profile after how many it has ever created.
#[test]
fn test_profile_bait_keeps_out_of_the_browsers_way() {
    let (_root, u) = test_user();
    let ud = real_browser(
        &u,
        r#"{"profile":{"info_cache":{"Default":{},"Profile 1":{},"Profile 14":{}},"profiles_created":15}}"#,
        &["Default", "Profile 1", "Profile 14"],
    );
    let spec = by_id("chrome-profile").unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let name = free_profile(&spec, &u);
        let n =
            profile_number(&name).unwrap_or_else(|| panic!("not a profile folder name: {name:?}"));
        assert!(
            n >= 15 + 8,
            "{name:?} is one of the next profiles Chrome would create (it has made 15)"
        );
        assert!(
            fs::metadata(j(&[&ud, &name])).is_err(),
            "{name:?} already exists"
        );
        seen.insert(name);
    }
    assert!(
        seen.len() >= 8,
        "only {} different folders over 200 picks: not a fixed name",
        seen.len()
    );
    // A browser that has only ever had "Default" (no counter in Local State).
    let (_root2, u2) = test_user();
    real_browser(
        &u2,
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
        &["Default"],
    );
    let m = profile_number(&free_profile(&spec, &u2));
    assert!(m.is_some_and(|n| n >= 12), "fresh browser: {m:?}");
}

/// The browser counts every profile ever added; when that count comes near the
/// fake's number, the fake is to be moved before the browser walks into it.
#[test]
fn test_crowded_profile_bait() {
    let (_root, mut u) = test_user();
    let ud = real_browser(
        &u,
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
        &["Default"],
    );
    let spec = by_id("chrome-profile").unwrap();
    u.embedded = BTreeMap::from([("chrome-profile".to_string(), "Profile 13".to_string())]);
    assert!(!crowded(&spec, &u), "no counter yet (1): far from 13");
    for (created, want) in [(5, false), (8, false), (9, true), (13, true), (20, true)] {
        fs::write(
            j(&[&ud, "Local State"]),
            format!(
                r#"{{"profile":{{"info_cache":{{"Default":{{}}}},"profiles_created":{created}}}}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            crowded(&spec, &u),
            want,
            "profiles_created {created}, fake Profile 13"
        );
    }
    // A fresh pick is never crowded.
    let fresh = free_profile(&spec, &u);
    u.embedded.insert("chrome-profile".into(), fresh.clone());
    assert!(
        !crowded(&spec, &u),
        "FreeProfile picked {fresh}, already crowded"
    );
    // Firefox picks names at random; an unreadable Local State says nothing.
    assert!(!crowded(&by_id("firefox-profile").unwrap(), &u), "firefox");
    fs::write(j(&[&ud, "Local State"]), r#"{"profile":"#).unwrap();
    u.embedded
        .insert("chrome-profile".into(), "Profile 13".into());
    assert!(!crowded(&spec, &u), "unreadable Local State");
}

/// The browser wiping the fake profile and making the folder a real one:
/// seen on disk before it lists the folder in Local State.
#[test]
fn test_taken_over_profile_bait() {
    let (_root, mut u) = test_user();
    let ud = real_browser(
        &u,
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
        &["Default"],
    );
    let spec = by_id("chrome-profile").unwrap();
    u.embedded = BTreeMap::from([("chrome-profile".to_string(), "Profile 13".to_string())]);
    let prof = j(&[&ud, "Profile 13"]);
    assert!(!taken_over(&spec, &u), "no folder at all");
    for f in spec.files_for(&u) {
        mkdir_write(&f.path, b"x");
    }
    fs::write(j(&[&prof, "Login Data-journal"]), b"").unwrap();
    assert!(
        !taken_over(&spec, &u),
        "only the fake profile (and a journal a reader left)"
    );
    fs::write(j(&[&prof, "Secure Preferences"]), b"{}").unwrap();
    fs::create_dir_all(j(&[&prof, "Sessions"])).unwrap();
    assert!(
        taken_over(&spec, &u),
        "the browser is making it a profile of its own"
    );
}

/// If the browser does reach that folder and takes it as a profile of its own,
/// ABA has to notice (and then gets out of its way).
#[test]
fn test_adopted_profile_is_noticed() {
    let (_root, mut u) = test_user();
    let ud = real_browser(
        &u,
        r#"{"profile":{"info_cache":{"Default":{}}}}"#,
        &["Default"],
    );
    let spec = by_id("chrome-profile").unwrap();
    u.embedded = BTreeMap::from([("chrome-profile".to_string(), "Profile 23".to_string())]);
    assert!(!adopted(&spec, &u), "Chrome doesn't know Profile 23");
    fs::write(
        j(&[&ud, "Local State"]),
        r#"{"profile":{"info_cache":{"Default":{},"Profile 23":{"name":"Work"}},"profiles_created":24}}"#,
    )
    .unwrap();
    assert!(adopted(&spec, &u), "Chrome now lists Profile 23 as its own");
    // A decoy for an app you don't have is never "adopted" this way.
    assert!(
        !adopted(&by_id("discord").unwrap(), &u),
        "only baits inside a real app can be adopted"
    );
    // Half-written or missing Local State: not adopted, no panic.
    fs::write(j(&[&ud, "Local State"]), r#"{"profile":{"info_ca"#).unwrap();
    assert!(!adopted(&spec, &u), "unreadable Local State");
}

/// `aba bait rename` replants exactly the baits whose files moved.
#[test]
fn test_moved_tells_which_baits_to_replant() {
    let (_root, mut u) = test_user();
    u.variant = "0123456789abcdef".into();
    u.embedded = BTreeMap::from([("chrome-profile".to_string(), "Profile 23".to_string())]);
    let state = |id: &str| {
        let s = by_id(id).unwrap();
        let bs = BaitState {
            id: id.into(),
            files: s
                .files_for(&u)
                .into_iter()
                .map(|f| crate::config::BaitFile {
                    path: f.path,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        (bs, s)
    };
    let mut renamed = u.clone();
    renamed.variant = "fedcba9876543210".into();
    let mut n = 0;
    for id in [
        "home-passwords",
        "documents-passwords",
        "desktop-passwords",
        "seed-phrase",
        "backup-codes",
        "keepass",
        "discord",
    ] {
        let (bs, s) = state(id);
        assert!(
            !moved(&bs, &s, &u),
            "{id}: nothing changed, yet it counts as moved"
        );
        if moved(&bs, &s, &renamed) {
            n += 1;
        }
    }
    assert!(n >= 3, "only {n} of 7 baits got a new name");
    // Baits whose place doesn't depend on the names stay put.
    for id in ["chrome-profile", "vivaldi", "telegram", "aws"] {
        let (bs, s) = state(id);
        assert!(
            !moved(&bs, &s, &renamed),
            "{id} would be replanted for nothing"
        );
    }
}

/// On Windows, Firefox lists its profiles in profiles.ini but keeps them one
/// folder down, in Profiles: the fake one goes there, next to the real ones.
#[test]
fn test_firefox_profile_inside_on_windows() {
    let (_root, mut u) = test_user();
    let s = by_id("firefox-profile").expect("no firefox-profile bait");
    assert!(
        !plan_of(&u, &set(&[]))["firefox-profile"].available,
        "no Firefox here: nothing to plant a profile into"
    );
    mkdir_write(&j(&[&pf(), "Mozilla Firefox", "firefox.exe"]), b"");
    let root = j(&[&u.roaming_app_data, "Mozilla", "Firefox"]);
    fs::create_dir_all(j(&[&root, "Profiles", "abcd1234.default-release"])).unwrap();
    fs::write(
        j(&[&root, "profiles.ini"]),
        "[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/abcd1234.default-release\r\nDefault=1\r\n",
    )
    .unwrap();
    let a = &plan_of(&u, &set(&[]))["firefox-profile"];
    assert!(a.available, "Firefox is installed and used: {a:?}");
    let name = free_profile(&s, &u);
    assert!(
        name.ends_with(".default-release-1"),
        "FreeProfile = {name:?}"
    );
    u.embedded.insert(s.id.clone(), name.clone());
    for f in s.files_for(&u) {
        assert_eq!(
            dir(&f.path),
            j(&[&root, "Profiles", &name]),
            "{} isn't in the profile folder",
            f.path
        );
    }
    assert!(!adopted(&s, &u), "adopted before profiles.ini lists it");
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(j(&[&root, "profiles.ini"]))
        .unwrap();
    write!(
        f,
        "\r\n[Profile1]\r\nName=work\r\nIsRelative=1\r\nPath=Profiles/{name}\r\n"
    )
    .unwrap();
    drop(f);
    assert!(
        adopted(&s, &u),
        "profiles.ini lists it, but it isn't seen as adopted"
    );
}

#[test]
fn test_git_credentials_decoy() {
    let (_root, u) = test_user();
    let a = &plan_of(&u, &set(&[]))["git-credentials"];
    assert!(a.available, "no git store here: {a:?}");
    fs::write(
        j(&[&u.profile, ".git-credentials"]),
        b"https://me:tok@github.com\n",
    )
    .unwrap();
    assert!(
        !plan_of(&u, &set(&[]))["git-credentials"].available,
        "offered over the real git store"
    );
    let b = String::from_utf8(content::gen_git_credentials(&Gen::new())).unwrap();
    // ^https://[^:]+:glpat-\w{20}@gitlab\.
    let rest = b.strip_prefix("https://").unwrap();
    let (user, rest) = rest.split_once(':').unwrap();
    let tok = rest.strip_prefix("glpat-").unwrap();
    assert!(
        !user.is_empty()
            && tok.len() > 21
            && tok[..20]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && tok[20..].starts_with("@gitlab."),
        "content: {b:?}"
    );
}
