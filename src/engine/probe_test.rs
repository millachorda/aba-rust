//! Go: `probe_test.go` and `probe_windows_test.go`.

use std::path::Path;

use super::probe::local_state_probe;
use crate::baits;

fn j(parts: &[&str]) -> String {
    let mut p = Path::new(parts[0]).to_path_buf();
    for x in &parts[1..] {
        p.push(x);
    }
    p.to_string_lossy().into_owned()
}

// What a browser's import probe opens: a fake browser's `Local State`, and
// nothing else of it (every system has the fake Vivaldi).
#[test]
fn local_state_probe_paths() {
    if baits::by_id("vivaldi").is_none() {
        eprintln!("no fake Vivaldi here");
        return;
    }
    let dir = j(&["home", "bob", "vivaldi", "User Data"]);
    for (path, want) in [
        (j(&[&dir, "Local State"]), true),
        (j(&[&dir, "local state"]), true),
        (j(&[&dir, "Default", "Login Data"]), false),
        (j(&[&dir, "Default", "Cookies"]), false),
    ] {
        assert_eq!(local_state_probe("vivaldi", &path), want, "{path}");
    }
    assert!(
        !local_state_probe("desktop-passwords", &j(&["x", "Local State"])),
        "only a fake browser's Local State"
    );
    for s in baits::CATALOG.iter() {
        assert!(
            s.inside.is_none() || !local_state_probe(&s.id, &j(&["x", "Local State"])),
            "{}: a fake profile inside a real browser has no Local State of its own",
            s.id
        );
    }
}

use super::Engine;
use super::engine_test::*;
use super::host_test::BRAVE_EXE;
use crate::config::TIER_CRITICAL;

const VIVALDI_LS: &str = r"C:\Users\bob\AppData\Local\Vivaldi\User Data\Local State";
const OPERA_LS: &str = r"C:\Users\bob\AppData\Roaming\Opera Software\Opera Stable\Local State";
const YANDEX_LS: &str = r"C:\Users\bob\AppData\Local\Yandex\YandexBrowser\User Data\Local State";
const VIVALDI_LD: &str = r"C:\Users\bob\AppData\Local\Vivaldi\User Data\Default\Login Data";
const OPERA_LD: &str = r"C:\Users\bob\AppData\Roaming\Opera Software\Opera Stable\Login Data";
const YANDEX_LD: &str =
    r"C:\Users\bob\AppData\Local\Yandex\YandexBrowser\User Data\Default\Ya Passman Data";
const BRAVE_DECOY: &str =
    r"C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State";
const BRAVE_MM: &str = r"C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log";

/// fakeBrowsers is setup with the fake Vivaldi, Opera, Yandex and Brave
/// profiles (MetaMask inside the fake Brave), and the real Brave installed.
fn fake_browsers() -> (Engine, std::sync::Arc<Fake>) {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let mut st = state_with_all();
    for (id, files) in [
        ("vivaldi", vec![VIVALDI_LS, VIVALDI_LD]),
        ("opera", vec![OPERA_LS, OPERA_LD]),
        ("yandex", vec![YANDEX_LS, YANDEX_LD]),
        ("brave", vec![BRAVE_DECOY]),
        ("metamask", vec![BRAVE_MM]),
    ] {
        st.baits
            .insert(id.into(), bait_state(id, &format!("{id} profile"), &files));
    }
    reconfigure(&e, &st);
    image(&f, 4000, BRAVE_EXE);
    signed(&f, BRAVE_EXE, "Brave Software Inc");
    (e, f)
}

// The cost test's VM: Brave, installed the normal way, opened the fake
// Vivaldi, Opera and Yandex `Local State` files on its first start (as it
// does on every start, looking for browsers to import from), and was frozen
// as a stealer sweeping three apps' data, its internet cut.
#[test]
fn browser_import_probe_is_not_a_sweep() {
    let (e, f) = fake_browsers();
    for p in [VIVALDI_LS, OPERA_LS, YANDEX_LS] {
        let (ok, why) = e.decide_instant_why(4000, p);
        assert!(!ok, "Brave opening {p} was frozen: {why}");
        e.handle_access(&ev(4000, BRAVE_EXE, p, 1));
    }
    {
        let s = f.s();
        for a in s.saved.values() {
            assert!(
                a.tier != TIER_CRITICAL && a.actions.is_empty(),
                "an import probe was handled as a stealer: {a:?}"
            );
        }
        assert!(
            s.suspended.is_empty() && s.blocked.is_empty(),
            "frozen {:?}, blocked {:?}",
            s.suspended,
            s.blocked
        );
    }

    // The same Brave going on to the passwords of three browsers is a sweep,
    // stopped inside the open of the third.
    assert!(
        !(e.decide_instant(4000, VIVALDI_LD) || e.decide_instant(4000, OPERA_LD)),
        "one or two apps' data is no sweep yet"
    );
    assert!(
        e.decide_instant(4000, YANDEX_LD),
        "a third browser's passwords: a sweep, whatever program it is"
    );
}

// A program that isn't a genuine browser opening three browsers' `Local
// State` is a sweep as before: that's where a stealer gets each browser's key.
#[test]
fn local_state_sweep_by_anything_else() {
    let (e, f) = fake_browsers();
    let code = r"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe";
    image(&f, 200, code);
    signed(&f, code, "Microsoft Corporation");
    assert!(
        !(e.decide_instant(200, VIVALDI_LS) || e.decide_instant(200, OPERA_LS)),
        "one or two apps' data is no sweep yet"
    );
    assert!(
        e.decide_instant(200, YANDEX_LS),
        "three browsers' Local State by a program that isn't a browser: a sweep"
    );
    // A copy of brave.exe outside where Brave installs isn't the genuine browser.
    let fake = r"C:\Users\bob\AppData\Local\Temp\x\brave.exe";
    image(&f, 201, fake);
    signed(&f, fake, "Brave Software Inc");
    assert!(
        e.decide_instant(201, VIVALDI_LS)
            || e.decide_instant(201, OPERA_LS)
            || e.decide_instant(201, YANDEX_LS),
        "brave.exe run from Temp is not the genuine browser"
    );
}

// The real Brave moved into the fake Brave profile (ABA retires it): its own
// reads and writes there, MetaMask's files inside it included, aren't counted
// toward a sweep, and a write to them isn't ransomware.
#[test]
fn genuine_app_at_home_in_its_decoy() {
    let (e, f) = fake_browsers();
    let (ok, why) = e.decide_instant_why(4000, BRAVE_MM);
    assert!(
        !ok,
        "Brave opening MetaMask's files in its own folder was frozen: {why}"
    );
    e.handle_access(&ev(4000, BRAVE_EXE, BRAVE_MM, 2));
    assert!(
        f.s().saved.is_empty(),
        "Brave writing its own folder made an alert: {:?}",
        only(&f)
    );
    e.handle_access(&ev(4000, BRAVE_EXE, BRAVE_DECOY, 1));
    e.handle_access(&ev(4000, BRAVE_EXE, VIVALDI_LS, 1));
    e.handle_access(&ev(4000, BRAVE_EXE, OPERA_LS, 1));
    {
        let s = f.s();
        for a in s.saved.values() {
            assert!(
                a.tier != TIER_CRITICAL && a.verdict.swept.is_empty(),
                "not a sweep: {a:?}"
            );
        }
        assert!(
            s.retired.len() == 1 && s.desktop.len() == 1,
            "Brave reading its own decoy retires it, and you're told: retired {:?}, told {:?}",
            s.retired,
            s.desktop
        );
    }
    // The decoy waits for Brave to close; Brave started again reads it again:
    // asked to retire once more, but you aren't told twice.
    image(&f, 4001, BRAVE_EXE);
    e.handle_access(&ev(4001, BRAVE_EXE, BRAVE_DECOY, 1));
    let s = f.s();
    assert!(
        s.retired.len() == 2 && s.desktop.len() == 1,
        "again: retired {:?}, told {:?}",
        s.retired,
        s.desktop
    );
}
