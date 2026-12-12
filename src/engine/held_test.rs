//! Go: `held_windows_test.go`. The held bait is a file in a temporary folder.

use std::fs;
use std::sync::mpsc;
use std::time::Duration;

use tempfile::TempDir;

use super::embedded_test::s;
use super::engine_test::*;
use crate::instant;

// CI, right after a service restart: find.exe read the Desktop passwords,
// then Discord's data, then went for the fake Brave's `Local State`. It was a
// known sweeper by then, so the instant path decided about it while it was
// still paused inside that open, the bait's oplock held. Deciding asked
// whether a real Brave had taken ABA's fake profile inside it as its own,
// which meant reading Brave's `Local State`: the very bait being held. ABA's
// read waited for the oplock, the oplock for the decision. find.exe stayed
// paused for good, the bait went unguarded, and no sweep was ever reported.
#[test]
fn sweep_decided_while_the_bait_is_held() {
    let (e, f) = setup("balanced");
    instant_freeze(&e);
    let dir = TempDir::new().unwrap();
    let local = dir.path().join("AppData").join("Local");
    let ud = local.join(r"BraveSoftware\Brave-Browser\User Data");
    fs::create_dir_all(&ud).unwrap();
    let brave_ls = s(&ud.join("Local State"));
    fs::write(&brave_ls, r#"{"profile":{"info_cache":{"Default":{}}}}"#).unwrap();
    cfg(&e, |c| c.user.local_app_data = s(&local));
    let mut st = state_with_all();
    st.baits.insert(
        "brave".into(),
        bait_state("brave", "Brave browser profile", &[&brave_ls]),
    );
    reconfigure(&e, &st);

    let find = r"C:\Windows\System32\find.exe";
    image(&f, 300, find);
    signed(&f, find, "Microsoft Windows");
    assert!(
        !(e.decide_instant(300, DESKTOP_BAIT) || e.decide_instant(300, DISCORD_BAIT)),
        "a Windows program reading one or two apps' data is only a warning"
    );
    assert_eq!(
        e.sweep_suspect(&brave_ls, &[300]),
        300,
        "find.exe has read two apps' data: the suspect"
    );

    // The guard on the bait: ABA's own open of it now waits until it's let go.
    // (A file just written can be busy for a moment, e.g. while an antivirus
    // looks at it: retried like the instant module's own tests.)
    let mut g = None;
    for _ in 0..50 {
        match instant::arm(&brave_ls) {
            Ok(x) => {
                g = Some(x);
                break;
            }
            Err(err) if err.is::<instant::NotGranted>() => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(err) => panic!("arm: {err:#}"),
        }
    }
    let mut g = g.expect("the bait's oplock was never granted");
    let (tx, rx) = mpsc::channel();
    let r = std::thread::scope(|sc| {
        sc.spawn(|| {
            let _ = tx.send(e.decide_instant_why(300, &brave_ls));
        });
        let r = rx.recv_timeout(Duration::from_secs(5));
        g.release();
        r
    });
    let (ok, why) = r.expect(
        "deciding about a program paused in a held bait hung: it opened the held bait itself",
    );
    assert!(ok, "a third app's data: frozen inside the open, got {why}");
}
