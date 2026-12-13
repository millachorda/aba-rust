// limited_windows_test.go
use chrono::{Duration, Local};

use super::theme::strip;
use super::*;
use crate::config::{self, BaitFile, BaitState, FrozenProcess, HealthItem};
use crate::svcctl;

// Without admin rights ABA's own files can't be read (they list every bait).
// The dashboard must still say whether you're protected, from the summary the
// service publishes, and must not show what it can't know.
#[test]
fn dashboard_without_admin_rights() {
    let cfg = config::default();
    let mut st = config::new_state();
    st.heartbeat = Some(Local::now() - Duration::seconds(20));
    st.health = vec![HealthItem {
        name: "File auditing".into(),
        ok: true,
        detail: "on".into(),
    }];
    st.baits.insert(
        "discord".into(),
        BaitState {
            id: "discord".into(),
            name: "Discord token store".into(),
            status: "ok".into(),
            files: vec![BaitFile {
                path: r"C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000041.ldb"
                    .into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    st.baits.insert(
        "desktop-passwords".into(),
        BaitState {
            id: "desktop-passwords".into(),
            name: "password list on the Desktop".into(),
            status: "ok".into(),
            ..Default::default()
        },
    );
    st.frozen = vec![FrozenProcess {
        pid: 7712,
        image: r"C:\Users\bob\Downloads\crack.exe".into(),
        ..Default::default()
    }];
    let public = config::make_public(&cfg, Some(&st), "v1.2.3", 5, 1);

    let (c2, s2) = public.view();
    let out = strip(&render_status(&StatusData {
        cfg: Some(c2),
        state: Some(s2),
        service: svcctl::State::Running,
        limited: true,
        alert_count: public.alerts,
        open_count: public.open_alerts,
        ..Default::default()
    }));
    for want in [
        "RESPONSE ACTIVE",
        "1 process frozen",
        "2 of 2 baits healthy",
        "1 alert is waiting",
        "aba alerts",
        "v1.2.3",
        "File auditing",
    ] {
        assert!(out.contains(want), "dashboard missing {want:?}:\n{out}");
    }
    for secret in [
        "discord",
        "Discord",
        "crack.exe",
        "bob",
        "ldb",
        "Balanced",
        "alert only",
        "frozen +",
        "internet cut",
    ] {
        assert!(
            !out.contains(secret),
            "the summary dashboard shows {secret:?}"
        );
    }
}

// The second half of the Go test: end to end, against a locked folder,
// LoadStatus falls back to the summary. Rewritten as its own test: it points
// the whole process's %ProgramData% at a temp folder, locks it with an ACL and
// asks the SCM for the real service's state.
#[test]
#[ignore = "VM only"]
fn load_status_without_admin_rights() {
    if crate::winsec::is_elevated() {
        return; // this is about running without admin rights
    }
    let root = tempfile::tempdir().unwrap();
    // SAFETY: VM-only test, run on its own (`--ignored --test-threads=1`).
    unsafe { std::env::set_var("ProgramData", root.path()) };
    let cfg = config::default();
    let mut st = config::new_state();
    for id in ["a", "b"] {
        st.baits.insert(
            id.into(),
            BaitState {
                status: "ok".into(),
                ..Default::default()
            },
        );
    }
    let public = config::make_public(&cfg, Some(&st), "v1.2.3", 5, 1);
    std::fs::create_dir_all(crate::paths::public_dir()).unwrap();
    config::save_config(&cfg).unwrap();
    config::save_public(&public).unwrap();
    std::fs::create_dir_all(crate::paths::alerts_dir()).unwrap();
    crate::alerts::save(&crate::alerts::Alert {
        id: "20260101-000000-abcd".into(),
        title: "secret alert".into(),
        status: "open".into(),
        ..Default::default()
    })
    .unwrap();
    // hand the folders back so the temp dir can be removed, even on failure
    struct Unlock;
    impl Drop for Unlock {
        fn drop(&mut self) {
            for dir in [crate::paths::data_dir(), crate::paths::public_dir()] {
                let _ =
                    config::set_sddl(&dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)");
            }
        }
    }
    let _unlock = Unlock;
    config::lock_data_dir().unwrap();
    let err = std::fs::read(crate::paths::config_file()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let d = load_status();
    assert!(
        d.err.is_none()
            && d.limited
            && d.cfg.is_some()
            && d.state.is_some()
            && d.alerts.is_empty()
            && d.open_count == 1,
        "LoadStatus without access: {d:?}"
    );
    let out = strip(&render_status(&d));
    assert!(
        !out.contains("secret alert") && out.contains("2 of 2 baits healthy"),
        "limited dashboard:\n{out}"
    );
}
