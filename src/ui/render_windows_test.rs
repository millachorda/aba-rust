// render_windows_test.go
use chrono::{Duration, Local};

use super::theme::strip;
use super::*;
use crate::alerts::{self, Alert, BaitHit, Process};
use crate::classify::Verdict;
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, BaitState, BlockedProgram, FrozenProcess,
    HealthItem, TIER_CRITICAL, TIER_INFO,
};
use crate::procinfo::{Conn, Parent};
use crate::svcctl;

fn sample_alert() -> Alert {
    let image = r"C:\Users\bob\AppData\Local\Temp\x7f3\svch0st.exe";
    let mut a = Alert {
        id: "20261116-151253-9f3a".into(),
        time: Some(Local::now() - Duration::minutes(3)),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        title: "Possible stealer: svch0st.exe read your bait".into(),
        status: "open".into(),
        latency_ms: 4,
        summary: r"unsigned program running from a user-writable folder (C:\Users\bob\AppData\Local\Temp\x7f3): typical of stealers".into(),
        baits: vec![
            BaitHit {
                name: "passwords.txt on the Desktop".into(),
                path: r"C:\Users\bob\Desktop\passwords.txt".into(),
                access: "read".into(),
                time: Some(Local::now()),
                ..Default::default()
            },
            BaitHit {
                name: "Exodus wallet".into(),
                path: r"C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco".into(),
                access: "read".into(),
                time: Some(Local::now()),
                ..Default::default()
            },
        ],
        process: Some(Process {
            pid: 7712,
            image: image.into(),
            command_line: format!("\"{image}\" --silent"),
            user: r"PC\bob".into(),
            sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            parents: vec![
                Parent {
                    pid: 6620,
                    image: r"C:\Windows\System32\cmd.exe".into(),
                    ..Default::default()
                },
                Parent {
                    pid: 4410,
                    image: r"C:\Windows\explorer.exe".into(),
                    ..Default::default()
                },
            ],
            connections: vec![Conn {
                proto: "tcp".into(),
                local: "192.168.1.20:51544".into(),
                remote: "185.234.72.11:443".into(),
                state: "ESTABLISHED".into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        verdict: Verdict {
            tier: TIER_CRITICAL,
            reasons: vec![
                "unsigned program running from a user-writable folder: typical of stealers".into(),
                "unsigned".into(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    a.add_action(ACTION_FREEZE, None, "2 process(es) frozen");
    a.add_action(ACTION_BLOCK_PROGRAM, None, image);
    a
}

#[test]
fn render_dashboard_and_alert() {
    let mut cfg = config::default();
    cfg.apply_preset("strict").unwrap(); // learning mode only shows when it changes something
    cfg.learning_until = Some(Local::now() + Duration::hours(50));
    let mut st = config::new_state();
    st.heartbeat = Some(Local::now() - Duration::seconds(40));
    st.health = vec![HealthItem {
        name: "File auditing".into(),
        ok: true,
        detail: "on".into(),
    }];
    for id in ["a", "b"] {
        st.baits.insert(
            id.into(),
            BaitState {
                status: "ok".into(),
                ..Default::default()
            },
        );
    }
    st.frozen = vec![FrozenProcess {
        pid: 7712,
        ..Default::default()
    }];
    st.blocked = vec![BlockedProgram {
        path: "x".into(),
        ..Default::default()
    }];
    let info = Alert {
        id: "20261116-101500-11aa".into(),
        time: Some(Local::now() - Duration::hours(5)),
        tier: TIER_INFO,
        kind: alerts::KIND_READ.into(),
        baits: vec![BaitHit {
            name: "passwords.txt on the Desktop".into(),
            ..Default::default()
        }],
        process: Some(Process {
            image: r"C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let d = StatusData {
        cfg: Some(cfg),
        state: Some(st),
        service: svcctl::State::Running,
        alerts: vec![sample_alert(), info],
        ..Default::default()
    };
    let out = strip(&render_status(&d));
    for want in [
        "RESPONSE ACTIVE",
        "1 process frozen",
        "learning, ",
        "svch0st.exe",
        "copilotapp.exe",
        "2 of 2 baits healthy",
    ] {
        assert!(out.contains(want), "dashboard missing {want:?}:\n{out}");
    }
    let det = strip(&alert_detail(&sample_alert()));
    for want in [
        "CRITICAL",
        "185.234.72.11",
        "aba kill 9f3a",
        "aba trust 9f3a",
        "4 ms",
        "virustotal.com",
        "explorer.exe (pid 4410)",
    ] {
        assert!(det.contains(want), "alert detail missing {want:?}:\n{det}");
    }
}
