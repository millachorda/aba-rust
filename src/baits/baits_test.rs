//! baits_windows_test.go, plus the helpers the other test files share.
//!
//! Every test works in a fresh temporary folder, with Program Files pointed
//! there too (TEST_PF): nothing here looks at the real user's folders or the
//! apps installed on this PC.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::catalog_windows::TEST_PF;
use super::content::*;
use super::gofs::{dir, j};
use super::sqlite::gen_login_data;
use super::*;
use crate::config::{BaitFile, BaitState, UserInfo, new_state};

/// A temporary folder, deleted when dropped (Go: t.TempDir()).
pub(super) struct TempDir(pub String);

impl TempDir {
    pub fn path(&self) -> &str {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn temp_dir() -> TempDir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "aba-baits-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        chrono::Local::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::create_dir_all(&d).unwrap();
    TempDir(d.to_string_lossy().into_owned())
}

/// Points Program Files at root for this test's thread.
pub(super) fn isolate_program_files(root: &str) {
    TEST_PF.with(|t| *t.borrow_mut() = Some((j(&[root, "pf"]), j(&[root, "pf86"]))));
}

pub(super) fn test_user() -> (TempDir, UserInfo) {
    let root = temp_dir();
    // Isolate from the real machine: markers under Program Files must not leak in.
    isolate_program_files(root.path());
    let r = root.path();
    let u = UserInfo {
        profile: j(&[r, "bob"]),
        desktop: j(&[r, "bob", "Desktop"]),
        documents: j(&[r, "bob", "Documents"]),
        local_app_data: j(&[r, "bob", "AppData", "Local"]),
        roaming_app_data: j(&[r, "bob", "AppData", "Roaming"]),
        ..Default::default()
    };
    for d in [
        &u.desktop,
        &u.documents,
        &u.local_app_data,
        &u.roaming_app_data,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    (root, u)
}

pub(super) fn set(ids: &[&str]) -> HashSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

pub(super) fn mkdir_write(p: &str, data: &[u8]) {
    fs::create_dir_all(dir(p)).unwrap();
    fs::write(p, data).unwrap();
}

pub(super) fn gone(p: &str) -> bool {
    matches!(fs::metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

pub(super) fn plan_of(u: &UserInfo, ours: &HashSet<String>) -> HashMap<String, Availability> {
    plan(u, ours)
        .into_iter()
        .map(|a| (a.spec.id.clone(), a))
        .collect()
}

/// A planted file as the state records it.
pub(super) fn stat_file(p: &str) -> BaitFile {
    let md = fs::metadata(p).unwrap();
    BaitFile {
        path: p.into(),
        created: true,
        size: md.len() as i64,
        mod_time: Some(md.modified().unwrap().into()),
        ..Default::default()
    }
}

#[test]
fn test_plan() {
    let (_root, u) = test_user();
    // Pretend Discord is installed and Exodus was used before.
    mkdir_write(&j(&[&u.local_app_data, "Discord", "Update.exe"]), b"");
    fs::create_dir_all(j(&[&u.roaming_app_data, "Exodus"])).unwrap();

    let got = plan_of(&u, &set(&[]));
    assert!(
        !got["discord"].available && got["discord"].reason.contains("installed"),
        "discord should be unavailable: {:?}",
        got["discord"]
    );
    assert!(
        !got["exodus"].available,
        "exodus should be unavailable (data folder exists)"
    );
    for id in [
        "brave",
        "metamask",
        "telegram",
        "desktop-passwords",
        "keepass",
        "aws",
    ] {
        assert!(got[id].available, "{id} should be available: {:?}", got[id]);
    }
    // Our own decoy folder existing must not count as "installed".
    fs::create_dir_all(j(&[&u.local_app_data, r"BraveSoftware\Brave-Browser"])).unwrap();
    let a = &plan_of(&u, &set(&["brave"]))["brave"];
    assert!(
        a.available,
        "brave decoy we created reported unavailable: {}",
        a.reason
    );
}

#[test]
fn test_generators_produce_tempting_content() {
    let mut g = Gen::new();
    g.canary.insert(
        "aws_keys".into(),
        [
            ("id".to_string(), "AKIATESTCANARY000001".to_string()),
            ("secret".into(), "s3cr3t".into()),
        ]
        .into(),
    );
    let s = String::from_utf8(gen_passwords_txt(&g)).unwrap();
    assert!(
        s.contains(&g.email) && s.matches('/').count() >= 5,
        "passwords.txt: {s:?}"
    );
    let s = String::from_utf8(gen_aws_credentials(&g)).unwrap();
    assert!(
        s.contains("AKIATESTCANARY000001"),
        "aws creds should use canary keys: {s:?}"
    );
    let db = gen_login_data(&g);
    let has = |n: &str| db.windows(n.len()).any(|w| w == n.as_bytes());
    assert!(
        db.len() > 4096
            && db.starts_with(b"SQLite format 3\x00")
            && db[100] == 0x0D
            && (has(&g.email) || has(&g.user)),
        "fake Login Data should be a database holding the persona's logins"
    );
    let k = gen_kdbx(&g);
    assert_eq!(
        k[..8],
        [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5],
        "kdbx magic wrong"
    );
    // Persona survives a round trip so repairs stay consistent.
    let g2 = gen_from_persona(&g.persona());
    assert!(
        g2.email == g.email && g2.year == g.year,
        "persona round trip: {g2:?} vs {g:?}"
    );
}

#[test]
fn test_every_spec_has_files() {
    let (_root, u) = test_user();
    let mut ids = HashSet::new();
    for s in CATALOG.iter() {
        assert!(ids.insert(s.id.clone()), "duplicate id {}", s.id);
        let fs_ = s.files_for(&u);
        for f in &fs_ {
            assert!(!f.path.is_empty(), "{}: incomplete file spec {f:?}", s.id);
        }
        assert!(
            fs_.iter().any(|f| f.audit),
            "{}: no audited file, it could never trip",
            s.id
        );
        for r in &s.requires_any {
            assert!(
                ids.contains(r),
                "{} requires {r} which must come earlier in the catalog",
                s.id
            );
        }
    }
}

/// makeShortcut creates a real .lnk with Windows' own shell, like Explorer does.
/// (Inside the test's temporary folder only.) None: can't here, skip.
fn make_shortcut(lnk: &str, target: &str) -> Option<()> {
    let script = format!(
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{lnk}'); $s.TargetPath='{target}'; $s.Save()"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "can't create shortcuts here: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(())
}

/// The Copilot false alarm came from a Recent-files shortcut to a bait:
/// CleanRecent must find and delete exactly those, and nothing else.
#[test]
fn test_clean_recent_removes_only_bait_shortcuts() {
    let root = temp_dir();
    let r = root.path();
    let bait = j(&[r, "Desktop", "passwords.txt"]);
    let other = j(&[r, "Desktop", "holiday.txt"]);
    mkdir_write(&bait, b"x");
    fs::write(&other, b"x").unwrap();
    let recent = j(&[r, "Roaming", r"Microsoft\Windows\Recent"]);
    fs::create_dir_all(&recent).unwrap();
    let (bait_lnk, other_lnk) = (j(&[&recent, "passwords.lnk"]), j(&[&recent, "holiday.lnk"]));
    if make_shortcut(&bait_lnk, &bait).is_none() || make_shortcut(&other_lnk, &other).is_none() {
        return;
    }

    let b = fs::read(&bait_lnk).unwrap();
    let got = lnk_target(&b);
    assert_eq!(
        crate::paths::key(&got),
        crate::paths::key(&bait),
        "LnkTarget"
    );
    let removed = clean_recent(
        &j(&[r, "Roaming"]),
        &HashMap::from([(bait.to_lowercase(), "desktop-passwords".to_string())]),
    );
    assert_eq!(removed.len(), 1, "removed {removed:?}");
    assert!(gone(&bait_lnk), "shortcut to the bait was not removed");
    assert!(
        fs::metadata(&other_lnk).is_ok(),
        "unrelated shortcut was removed"
    );
}

#[test]
fn test_lnk_target_ignores_garbage() {
    for b in [vec![], b"not a shortcut".to_vec(), vec![0u8; 0x4C]] {
        assert_eq!(lnk_target(&b), "", "LnkTarget({b:?})");
    }
}

#[test]
fn test_metamask_follows_host_browser() {
    let (_root, mut u) = test_user();
    // Brave + Vivaldi installed for real: MetaMask must go into the Yandex decoy.
    mkdir_write(
        &j(&[
            &u.local_app_data,
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ]),
        b"",
    );
    mkdir_write(
        &j(&[&u.local_app_data, r"Vivaldi\Application\vivaldi.exe"]),
        b"",
    );
    let sel: HashSet<String> = plan(&u, &set(&[]))
        .into_iter()
        .filter(|a| a.available)
        .map(|a| a.spec.id)
        .collect();
    assert!(
        sel.contains("metamask")
            && !sel.contains("brave")
            && !sel.contains("vivaldi")
            && sel.contains("yandex"),
        "unexpected availability: {sel:?}"
    );
    u.decoy_browser = choose_host(&sel);
    let mm = by_id("metamask").unwrap();
    let got = &mm.files_for(&u)[0].path;
    assert!(
        got.contains(r"Yandex\YandexBrowser\User Data\Default\Local Extension Settings"),
        "metamask path = {got}"
    );
}

/// When a real app moves into a decoy's folder and saves its own data over our
/// fake files, retiring the decoy must not delete that data.
#[test]
fn test_remove_keeps_files_the_real_app_rewrote() {
    let root = temp_dir();
    let d = j(&[root.path(), "Telegram Desktop"]);
    let ours = j(&[&d, "tdata", "D877F783D5D3EF8Cs"]);
    let theirs = j(&[&d, "tdata", "key_datas"]);
    mkdir_write(&ours, b"TDF$fake");
    fs::write(&theirs, b"TDF$fake").unwrap();
    let mut bs = BaitState {
        files: vec![stat_file(&ours), stat_file(&theirs)],
        created_dirs: vec![d.clone()],
        ..Default::default()
    };

    // The real Telegram overwrites key_datas with the user's session.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&theirs, b"TDF$the user's real logged-in session").unwrap();

    let _ = remove(&mut bs);
    assert!(gone(&ours), "untouched decoy file should be deleted");
    let b = fs::read_to_string(&theirs).expect("real app data was deleted");
    assert!(b.contains("real"), "real app data was damaged");
}

#[test]
fn test_retire_takes_dependents_with_it() {
    let (_root, mut u) = test_user();
    u.decoy_browser = "vivaldi".into();
    let viv = by_id("vivaldi").unwrap();
    let mm = by_id("metamask").unwrap();
    let mk = |s: &Spec| {
        let mut bs = BaitState {
            id: s.id.clone(),
            status: "ok".into(),
            ..Default::default()
        };
        for f in s.files_for(&u) {
            mkdir_write(&f.path, b"x");
            bs.files.push(stat_file(&f.path));
        }
        bs
    };
    let mut st = new_state();
    st.baits.insert("vivaldi".into(), mk(&viv));
    st.baits.insert("metamask".into(), mk(&mm));
    st.baits.insert(
        "desktop-passwords".into(),
        BaitState {
            id: "desktop-passwords".into(),
            status: "ok".into(),
            files: vec![BaitFile {
                path: j(&[&u.desktop, "passwords.txt"]),
                ..Default::default()
            }],
            ..Default::default()
        },
    );

    let got = retire(&mut st, &u, "vivaldi", "real app installed");
    assert!(
        got.len() == 2
            && st.baits["metamask"].status == "retired"
            && st.baits["desktop-passwords"].status == "ok",
        "retired {got:?}; metamask={} desktop={}",
        st.baits["metamask"].status,
        st.baits["desktop-passwords"].status
    );
    assert!(
        gone(&mm.files_for(&u)[0].path),
        "metamask decoy file left behind inside the real browser's folder"
    );
}

/// A real app that moved into a decoy's folder keeps its files, including its
/// own database LOCK file, when the decoy is removed.
#[test]
fn test_remove_keeps_the_real_apps_lock_file() {
    let root = temp_dir();
    let d = j(&[root.path(), "discord", "Local Storage", "leveldb"]);
    let ours = j(&[&d, "000005.ldb"]);
    mkdir_write(&ours, b"fake");
    let mut bs = BaitState {
        files: vec![stat_file(&ours)],
        created_dirs: vec![dir(&dir(&d))],
        ..Default::default()
    };
    let their_lock = j(&[&d, "LOCK"]); // created by the real Discord, not us
    fs::write(&their_lock, b"").unwrap();

    let _ = remove(&mut bs);
    assert!(
        fs::metadata(&their_lock).is_ok(),
        "deleted the real app's LOCK file"
    );
    assert!(gone(&ours), "our decoy file should be gone");
}

/// Known answers for the per-install names: they fix where existing installs'
/// baits are, so they must never change. (Worked out independently with
/// Python's hashlib from the Go formula.)
#[test]
fn test_variant_known_answers() {
    let u = UserInfo {
        variant: "0123456789abcdef".into(),
        ..Default::default()
    };
    assert_eq!(variant_n(&u, "passwords-desktop", 8), VN_DESKTOP);
    assert_eq!(variant_n(&u, "chrome-profile", 18), VN_CHROME);
    assert_eq!(
        vary_chars(
            &u,
            "firefox",
            "q8m3kx2v",
            8,
            "abcdefghijklmnopqrstuvwxyz0123456789"
        ),
        VC_FIREFOX
    );
    assert_eq!(ldb_name(&u, "discord", "000005.ldb", ".ldb"), VC_DISCORD);
}

const VN_DESKTOP: usize = 7;
const VN_CHROME: usize = 0;
const VC_FIREFOX: &str = "0wekxrwn";
const VC_DISCORD: &str = "000006.ldb";
