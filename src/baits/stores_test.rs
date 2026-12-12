//! stores_test.go (the Windows branch of it).

use std::collections::HashMap;

use super::baits_test::*;
use super::gofs::j;
use super::stores::match_rel;
use super::*;

fn store_user() -> (TempDir, UserInfo) {
    let home = temp_dir();
    isolate_program_files(home.path());
    let h = home.path();
    let u = UserInfo {
        name: "u".into(),
        profile: h.into(),
        desktop: j(&[h, "Desktop"]),
        documents: j(&[h, "Documents"]),
        downloads: j(&[h, "Downloads"]),
        variant: "0123456789abcdef".into(),
        roaming_app_data: j(&[h, "AppData", "Roaming"]),
        local_app_data: j(&[h, "AppData", "Local"]),
        ..Default::default()
    };
    (home, u)
}

fn find(stores: &[Store], id: &str) -> Option<Store> {
    stores.iter().find(|s| s.id == id).cloned()
}

fn touch(p: &str) {
    mkdir_write(p, b"x");
}

#[test]
fn test_real_browser_store_skips_the_bait_profile() {
    let (_h, u) = store_user();
    let stores = real_stores(&u, &set(&[]));
    let chrome = find(&stores, "chrome-profile").expect("no real Chrome store");
    assert!(
        chrome.kind == STORE_BROWSER && chrome.name == "your Chrome",
        "chrome store = {chrome:?}"
    );
    let ud = by_id("chrome-profile").unwrap().inside.unwrap()(&u);
    let real = j(&[&ud, "Default", "Login Data"]);
    assert!(chrome.matches(&real), "real Login Data not matched: {real}");
    assert!(
        chrome.matches(&j(&[&ud, "Profile 1", "Network", "Cookies"])),
        "cookies of a second profile not matched"
    );
    assert!(
        chrome.matches(&j(&[&ud, "Local State"])),
        "Local State (the key) not matched"
    );
    let bait = j(&[&ud, &profile_folder(&u, "chrome-profile"), "Login Data"]);
    assert!(
        !chrome.matches(&bait),
        "the bait profile's Login Data counts as real: {bait}"
    );
    assert!(
        !chrome.matches(&j(&[&ud, "Default", "History"])),
        "History isn't one of the secrets"
    );
    assert!(
        !chrome.matches(&j(&[&ud, "Default", "Login Data-journal"])),
        "a journal file isn't the store"
    );

    touch(&real);
    touch(&bait);
    touch(&j(&[&ud, "Default", "History"]));
    assert_eq!(
        chrome.resolve(),
        vec![real.clone()],
        "Resolve, want only {real}"
    );
}

#[test]
fn test_planted_decoy_is_not_a_real_store() {
    let (_h, u) = store_user();
    assert!(
        find(&real_stores(&u, &set(&["exodus"])), "exodus").is_none(),
        "a planted Exodus decoy was listed as your real wallet"
    );
    let ex = find(&real_stores(&u, &set(&[])), "exodus")
        .expect("real Exodus not listed when no decoy is planted");
    assert_eq!(ex.kind, STORE_WALLET);
    assert!(
        ex.matches(&j(&[&ex.root, "exodus.wallet", "seed.seco"])),
        "seed.seco not matched; files {:?}",
        ex.files
    );
}

#[test]
fn test_level_db_names_are_left_open() {
    let (_h, u) = store_user();
    let d = find(&real_stores(&u, &set(&[])), "discord").expect("no real Discord store");
    assert_eq!(d.kind, STORE_SESSION);
    assert!(
        d.matches(&j(&[&d.root, "Local Storage", "leveldb", "000137.ldb"])),
        "a real LevelDB file isn't matched; files {:?}",
        d.files
    );
}

#[test]
fn test_ssh_public_keys_are_not_secrets() {
    let (_h, u) = store_user();
    let s = find(&real_stores(&u, &set(&[])), "ssh").expect("no ssh store");
    assert!(
        s.matches(&j(&[&u.profile, ".ssh", "id_ed25519"])),
        "private key not matched"
    );
    assert!(
        !s.matches(&j(&[&u.profile, ".ssh", "id_ed25519.pub"])),
        "public key matched"
    );
    assert!(
        !s.matches(&j(&[&u.profile, ".ssh", "known_hosts"])),
        "known_hosts matched"
    );
}

#[test]
fn test_store_for_and_dedupe() {
    let (_h, u) = store_user();
    let stores = real_stores(&u, &set(&[]));
    let mut seen: HashMap<String, usize> = HashMap::new();
    for s in &stores {
        *seen.entry(s.root.to_lowercase()).or_default() += 1;
        assert!(!s.files.is_empty(), "store {} has no files", s.id);
    }
    for (r, n) in seen {
        assert!(n <= 1, "{n} stores for {r}");
    }
    assert!(
        store_for(&stores, &j(&[&u.profile, "Documents", "notes.txt"])).is_none(),
        "an ordinary document is a store"
    );
}

#[test]
fn test_match_rel() {
    for (pat, rel, prefix, want) in [
        ("*/Login Data", "Default/Login Data", false, true),
        ("*/Login Data", "Login Data", false, false),
        ("*/Login Data", "Default/x/Login Data", false, false),
        ("Profile 23", "Profile 23/Login Data", true, true),
        ("Profile 23", "Profile 2/Login Data", true, false),
        ("*.pub", "id_rsa.pub", true, true),
    ] {
        assert_eq!(
            match_rel(pat, rel, prefix),
            want,
            "matchRel({pat:?}, {rel:?}, {prefix})"
        );
    }
}

#[test]
fn test_prefixes() {
    let s = Store {
        root: r"\u\Library".into(),
        files: vec![
            "Cookies/Cookies.binarycookies".into(),
            "Containers/com.apple.Safari/*/Cookies".into(),
            "Keychains/login.keychain-db".into(),
        ],
        ..Default::default()
    };
    assert_eq!(
        s.prefixes(),
        vec![
            r"\u\Library\Containers\com.apple.Safari\".to_string(),
            r"\u\Library\Cookies\Cookies.binarycookies".into(),
            r"\u\Library\Keychains\login.keychain-db".into()
        ]
    );
    let c = Store {
        root: r"\u\Chrome".into(),
        files: vec![
            "Local State".into(),
            "*/Login Data".into(),
            "*/Network/Cookies".into(),
        ],
        ..Default::default()
    };
    assert_eq!(c.prefixes(), vec![r"\u\Chrome\".to_string()], "chrome");
}

#[test]
fn test_dirs_leave_out_bait_folders() {
    let (_h, u) = store_user();
    let chrome = find(&real_stores(&u, &set(&[])), "chrome-profile").unwrap();
    let ud = by_id("chrome-profile").unwrap().inside.unwrap()(&u);
    touch(&j(&[&ud, "Local State"]));
    touch(&j(&[&ud, "Default", "Network", "Cookies"]));
    touch(&j(&[
        &ud,
        &profile_folder(&u, "chrome-profile"),
        "Login Data",
    ]));
    assert_eq!(
        chrome.dirs(),
        vec![
            ud.clone(),
            j(&[&ud, "Default"]),
            j(&[&ud, "Default", "Network"])
        ]
    );
}
