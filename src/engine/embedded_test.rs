//! Go: `embedded_windows_test.go`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tempfile::TempDir;

use super::Engine;
use super::engine_test::*;
use super::host_test::{CHROME_EXE, EXPLORER_EXE, browser_user};
use crate::alerts;
use crate::config::{ACTION_FREEZE, TIER_CRITICAL};

pub(super) fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// chromeUser sets the engine up for someone who really uses Chrome, with
/// ABA's fake profile ("Profile 23") inside Chrome's data. It returns the
/// bait's path and Chrome's Local State file (and the temporary folder they
/// live in, removed when dropped).
pub(super) fn chrome_user(e: &Engine) -> (String, String, TempDir) {
    let dir = TempDir::new().unwrap();
    let local = dir.path().join("AppData").join("Local");
    let ud = local.join(r"Google\Chrome\User Data");
    fs::create_dir_all(&ud).unwrap();
    let local_state = ud.join("Local State");
    fs::write(&local_state, r#"{"profile":{"info_cache":{"Default":{}}}}"#).unwrap();
    cfg(e, |c| {
        c.user.local_app_data = s(&local);
        c.user.embedded =
            BTreeMap::from([("chrome-profile".to_string(), "Profile 23".to_string())]);
    });
    let bait = s(&ud.join("Profile 23").join("Login Data"));
    let mut st = state_with_all();
    st.baits.insert(
        "chrome-profile".into(),
        bait_state(
            "chrome-profile",
            "extra profile inside your Chrome",
            &[&bait],
        ),
    );
    reconfigure(e, &st);
    (bait, s(&local_state), dir)
}

// The bypass this bait is for: a stealer that checks the browser is really
// installed before touching its data, so that it never opens a decoy. Chrome
// *is* installed here, and the fake profile sits among the real ones.
#[test]
fn fake_profile_inside_the_real_browser() {
    let (e, f) = setup("balanced");
    let (bait, _, _d) = chrome_user(&e);
    e.handle_access(&ev(100, STEALER, &bait, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.tier == TIER_CRITICAL
            && a.did(&ACTION_FREEZE)
            && a.baits[0].name == "extra profile inside your Chrome"),
        "a stealer going through Chrome's profiles: {a:?}"
    );
}

// Chrome itself only opens the profiles it knows. The real chrome.exe reading
// the fake one is therefore not "the app reading its own data" (which would
// retire the bait): it's something inside Chrome going through its profiles.
// Only once Chrome has taken the folder as a profile is it Chrome's. (What's
// done about it depends on which Chrome: see host_test.rs.)
#[test]
fn the_browser_reading_a_profile_it_doesnt_know() {
    let (e, f, bait, _, _d) = browser_user("balanced", 4410, EXPLORER_EXE, |_| {});
    f.s().visible.insert(1000, true);
    e.handle_access(&ev(1000, CHROME_EXE, &bait, 1));
    let a = only(&f);
    assert!(
        a.as_ref().is_some_and(|a| a.kind == alerts::KIND_READ
            && a.tier == TIER_CRITICAL
            && a.verdict.reasons.join(" ").contains("isn't one of its own"))
            && f.s().retired.is_empty(),
        "chrome.exe opening a profile Chrome doesn't know: {a:?} retired={:?}",
        f.s().retired
    );
    assert_eq!(
        f.s().desktop.len(),
        1,
        "that deserves a popup, not a quiet note"
    );
    let chrome = CHROME_EXE;
    // You created profiles until Chrome reached that folder and adopted it.
    let (e2, f2) = setup("balanced");
    let (bait2, ls2, _d2) = chrome_user(&e2);
    fs::write(
        &ls2,
        r#"{"profile":{"info_cache":{"Default":{},"Profile 23":{"name":"Work"}}}}"#,
    )
    .unwrap();
    signed(&f2, chrome, "Google LLC");
    e2.handle_access(&ev(300, chrome, &bait2, 1));
    let a = only(&f2);
    assert!(
        a.as_ref()
            .is_some_and(|a| a.kind == alerts::KIND_DECOY_RETIRED)
            && f2.s().retired.len() == 1,
        "Chrome using the folder as its own profile should retire the bait: {a:?} retired={:?}",
        f2.s().retired
    );
    // A copy of chrome.exe somewhere else is never the owner.
    let (e3, f3) = setup("balanced");
    let (bait3, ls3, _d3) = chrome_user(&e3);
    fs::write(
        &ls3,
        r#"{"profile":{"info_cache":{"Default":{},"Profile 23":{}}}}"#,
    )
    .unwrap();
    let elsewhere = r"C:\Users\bob\Downloads\c\chrome.exe";
    signed(&f3, elsewhere, "Google LLC");
    e3.handle_access(&ev(400, elsewhere, &bait3, 1));
    assert!(
        f3.s().retired.is_empty(),
        "a copy of the genuine chrome.exe outside its install folder retired the bait"
    );
}

// The fake profile counts as an app of its own in a sweep, so the two
// browsers nearly everyone has are already two of the three.
#[test]
fn browser_profiles_count_in_a_sweep() {
    let (e, f) = setup("balanced");
    let (bait, _, _d) = chrome_user(&e);
    let np = r"C:\Windows\System32\notepad.exe"; // stands for any program that looks harmless by itself
    signed(&f, np, "Microsoft Windows");
    for b in [bait.as_str(), DISCORD_BAIT, DESKTOP_BAIT] {
        e.handle_access(&ev(500, np, b, 1));
    }
    let a = last_alert(&f).unwrap();
    assert!(
        a.tier == TIER_CRITICAL && a.verdict.swept.len() == 3,
        "Chrome's fake profile + Discord + your files: {a:?}"
    );
}
