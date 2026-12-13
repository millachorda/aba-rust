//! Every screen people see, rendered from sample data for design review
//! (Cargo feature `preview`, Go build tag `preview`).
//!
//! The sample miner's pool, wallet, password, agent and command line and the
//! sample stealer's name are put together at run time: whole, they are what
//! antivirus signatures look for (see PORTING.md). Each is kept with a `_`
//! in it, taken out by [`unmark`]: adjacent literals end up contiguous in the
//! binary, a marked one doesn't.

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Local, TimeDelta};

use super::commands::render_test_result;
use super::install::render_done_card;
use super::root::{new_root, render_welcome, root_help};
use crate::alerts::{self, Alert, BaitHit, Process};
use crate::classify::Verdict;
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_LEFT_RUNNING, BaitState, BlockedProgram,
    Config, FrozenProcess, HealthItem, NtfyConfig, PhoneConfig, STARTER_BLOCKED, Secrets, State,
    TIER_CRITICAL, TIER_WARN, UserInfo,
};
use crate::origin::Origin;
use crate::procinfo::{Conn, Parent};
use crate::provenance::Provenance;
use crate::{baits, detect, engine, svcctl, ui};

/// Screen is one rendered terminal screen for design review.
#[derive(Clone, Debug, Default)]
pub struct Screen {
    pub name: String,
    pub ansi: String,
}

/// A sample with its marks (`_`) taken out.
fn unmark(s: &str) -> String {
    s.replace('_', "")
}

fn ago(d: TimeDelta) -> Option<DateTime<Local>> {
    Some(Local::now() - d)
}

fn now() -> Option<DateTime<Local>> {
    Some(Local::now())
}

fn step(name: &str, state: &str, detail: &str) -> ui::PreviewStep {
    ui::PreviewStep {
        name: name.into(),
        state: state.into(),
        detail: detail.into(),
    }
}

/// Previews renders every screen people see, from sample data.
///
/// Go first sets `ui.TrapsAvailable` to "both", to show the Windows screens
/// from any system; in Rust it's a function that says so on Windows already.
pub fn previews() -> Vec<Screen> {
    let mut out = Vec::new();
    let mut add = |name: &str, s: String| {
        out.push(Screen {
            name: name.into(),
            ansi: s,
        })
    };

    add("01-welcome", render_welcome());
    add("02-help", root_help(&new_root()));

    let u = UserInfo {
        name: r"DESKTOP-7Q2\bob".into(),
        profile: r"C:\Users\bob".into(),
        desktop: r"C:\Users\bob\Desktop".into(),
        documents: r"C:\Users\bob\Documents".into(),
        downloads: r"C:\Users\bob\Downloads".into(),
        local_app_data: r"C:\Users\bob\AppData\Local".into(),
        roaming_app_data: r"C:\Users\bob\AppData\Roaming".into(),
        ..Default::default()
    };
    let mut plan = baits::plan(&u, &HashSet::new());
    for p in &mut plan {
        (p.available, p.reason) = (true, String::new());
        if p.spec.id == "telegram" {
            (p.available, p.reason) = (false, "Telegram Desktop is installed".into());
        }
    }
    let mut r#in = ui::WizardInput {
        user: u,
        plan,
        ..Default::default()
    };
    let header = ui::banner("setup") + "\n\n";
    let letter = |i: usize| char::from(b'a' + i as u8);
    for (i, v) in ui::preview_wizard(r#in.clone(), "recommended", "ntfy")
        .into_iter()
        .enumerate()
    {
        add(
            &format!("10-setup-recommended-{}", letter(i)),
            header.clone() + &v,
        );
    }
    for (i, v) in ui::preview_wizard(r#in.clone(), "custom", "")
        .into_iter()
        .enumerate()
    {
        add(
            &format!("11-setup-custom-{}", letter(i)),
            header.clone() + &v,
        );
    }
    r#in.existing = Some(config::default());
    for (i, v) in ui::preview_wizard(r#in.clone(), "keep", "")
        .into_iter()
        .enumerate()
    {
        add(
            &format!("12-setup-existing-{}", letter(i)),
            header.clone() + &v,
        );
    }
    // An install from before setup asked about the traps: "Keep" asks once.
    let mut old = config::default();
    old.version = config::TRAPS_ASKED_SINCE - 1;
    r#in.existing = Some(old);
    for (i, v) in ui::preview_wizard(r#in, "keep", "").into_iter().enumerate() {
        add(
            &format!("13-setup-upgrade-{}", letter(i)),
            header.clone() + &v,
        );
    }

    let mut steps = vec![
        step(
            "Checking this PC",
            "done",
            r"protecting DESKTOP-7Q2\bob · C:\Users\bob",
        ),
        step("Cleaning up older versions", "done", "nothing to clean up"),
        step("Stopping the running service", "done", "first install"),
        step(
            "Installing program files",
            "done",
            r"C:\Program Files\File Access Monitor",
        ),
        step(
            "Locking down the data folder",
            "done",
            "only admins can change it",
        ),
        step(
            "Saving your settings",
            "done",
            "Balanced (recommended) · 17 baits · automatic updates · clipper and miner traps on",
        ),
        step("Turning on Windows file auditing", "running", ""),
        step("Planting baits", "pending", ""),
        step("Starting the background service", "pending", ""),
        step("Adding aba to your PATH", "pending", ""),
        step("Sending a test to your phone", "pending", ""),
    ];
    add(
        "20-install-running",
        header.clone()
            + &ui::preview_steps("Setting up A Better Antivirus", &steps, Duration::ZERO),
    );
    for s in &mut steps {
        s.state = "done".into();
    }
    steps[6].detail = "how ABA sees who opens a bait".into();
    steps[7].detail = "17 in place".into();
    steps[8].detail = r#""File Access Monitor", starts with Windows"#.into();
    steps[10].detail = "sent via ntfy (https://ntfy.sh/aba-k3…): check your phone".into();
    let sec = Secrets {
        phone: PhoneConfig {
            kind: "ntfy".into(),
            ntfy: NtfyConfig {
                server: "https://ntfy.sh".into(),
                topic: "aba-k3m9xq2p7d".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    add(
        "21-install-done",
        header.clone()
            + &ui::preview_steps(
                "Setting up A Better Antivirus",
                &steps,
                Duration::from_millis(6300),
            )
            + "\n"
            + &render_done_card(&sample_config(), &sample_state(), &sec, true),
    );

    let d = ui::StatusData {
        cfg: Some(sample_config()),
        state: Some(sample_state()),
        service: svcctl::State::Running,
        at: now(),
        alerts: vec![sample_alert(), info_alert()],
        ..Default::default()
    };
    add("30-dashboard-incident", ui::render_status(&d));
    let mut calm = sample_state();
    (calm.frozen, calm.blocked) = (Vec::new(), Vec::new());
    add(
        "31-dashboard-calm",
        ui::render_status(&ui::StatusData {
            cfg: Some(sample_config()),
            state: Some(calm.clone()),
            service: svcctl::State::Running,
            at: now(),
            alerts: vec![info_alert()],
            ..Default::default()
        }),
    );
    add(
        "32-dashboard-empty",
        ui::render_status(&ui::StatusData {
            cfg: Some(sample_config()),
            state: Some(calm),
            service: svcctl::State::Running,
            at: now(),
            ..Default::default()
        }),
    );
    add("40-alert-detail", ui::alert_detail(&sample_alert()));
    let mut ta = sample_alert();
    (ta.test, ta.id) = (true, "20261118-190455-7c21".into());
    add(
        "22-safe-test",
        ui::banner("safe test")
            + "\n\n"
            + &ui::PLAIN.render(
                " A harmless copy of ABA in your Temp folder is about to read passwords.txt on the Desktop,\n exactly the way a stealer would.",
            )
            + "\n\n"
            + &render_test_result(&ta, "ntfy"),
    );
    add(
        "41-alert-list",
        ui::alert_table(
            &[
                browser_kept_alert(),
                browser_stealer_alert(),
                sample_alert(),
                info_alert(),
                sweep_alert(),
            ],
            ui::width(),
        ),
    );
    add(
        "42-alert-browser-stealer",
        ui::alert_detail(&browser_stealer_alert()),
    );
    add(
        "43-alert-browser-kept",
        ui::alert_detail(&browser_kept_alert()),
    );
    add("44-alert-miner", ui::alert_detail(&miner_alert()));
    out
}

const PREVIEW_CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";

fn chrome(pid: u32, command_line: &str, parents: Vec<Parent>) -> Process {
    Process {
        pid,
        image: PREVIEW_CHROME.into(),
        command_line: command_line.into(),
        user: r"DESKTOP-7Q2\bob".into(),
        signature: Provenance {
            signed: true,
            valid: true,
            signer: "Google LLC".into(),
            ..Default::default()
        },
        parents,
        ..Default::default()
    }
}

fn parent(pid: u32, image: &str) -> Parent {
    Parent {
        pid,
        image: image.into(),
        ..Default::default()
    }
}

fn bait(name: &str, path: &str) -> BaitHit {
    BaitHit {
        name: name.into(),
        path: path.into(),
        access: "read".into(),
        time: now(),
        ..Default::default()
    }
}

/// browserStealerAlert: a stealer started Chrome suspended and ran its code
/// inside it, which went through the fake profile (see engine's host.go).
fn browser_stealer_alert() -> Alert {
    let name = unmark("chrome_levator.exe");
    let stealer = format!(r"C:\Users\bob\AppData\Local\Temp\cl3v\{name}");
    let why = format!(
        "Chrome was started suspended by {name} and never ran as a browser, then went through a fake profile only a stealer would open: that's a stealer running its own code inside a genuine Chrome, to get at the passwords and cookies it protects"
    );
    let mut a = Alert {
        id: "20261123-101722-b7e1".into(),
        time: ago(TimeDelta::minutes(2)),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        title: format!(
            "Possible stealer: a Chrome started suspended by {name} opened your bait"
        ),
        status: "open".into(),
        latency_ms: 9,
        instant: true,
        summary: format!("Caught the moment it opened the bait (instant freeze). {why}"),
        baits: vec![bait(
            "extra profile inside your Chrome",
            r"C:\Users\bob\AppData\Local\Google\Chrome\User Data\Profile 23\Network\Cookies",
        )],
        process: Some(chrome(
            9120,
            &format!("\"{PREVIEW_CHROME}\""),
            vec![
                parent(9088, &stealer),
                parent(4410, r"C:\Windows\explorer.exe"),
            ],
        )),
        verdict: Verdict {
            tier: TIER_CRITICAL,
            host: true,
            reasons: vec![
                why.clone(),
                "created suspended: its first thread never ran, so it never got to be a browser; code was put into it instead".into(),
                format!("started by {stealer}: unsigned program running from a user-writable folder (C:\\Users\\bob\\AppData\\Local\\Temp\\cl3v): typical of stealers"),
                "ABA froze that Chrome, all of it (its main process and everything it started), and what started it".into(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    a.add_action(
        ACTION_FREEZE,
        None,
        &format!(
            "4 process(es) frozen: that whole Chrome (from its main process, pid 9120) and what started it: {name} (pid 9088), the moment it opened the bait"
        ),
    );
    a.add_action(
        ACTION_BLOCK_PROGRAM,
        None,
        &format!("{STARTER_BLOCKED}{stealer}"),
    );
    a
}

/// browserKeptAlert: something inside the Chrome you're using went through
/// the fake profile; it's left running, its internet cut.
fn browser_kept_alert() -> Alert {
    let why = "Chrome opened a fake profile that only a stealer would open: something is running inside the Chrome you're using (an add-on, or code a stealer put into it)";
    let mut a = Alert {
        id: "20261123-094410-5c0d".into(),
        time: ago(TimeDelta::minutes(40)),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        title: "Something inside your Chrome read a bait: its internet is cut".into(),
        status: "open".into(),
        summary: format!("{why}. ABA left it running, since it's the browser you're using, and cut the internet of every Chrome window instead"),
        baits: vec![bait(
            "extra profile inside your Chrome",
            r"C:\Users\bob\AppData\Local\Google\Chrome\User Data\Profile 23\Login Data",
        )],
        process: Some(chrome(5532, "", vec![parent(4410, r"C:\Windows\explorer.exe")])),
        verdict: Verdict {
            tier: TIER_CRITICAL,
            host: true,
            keep_running: true,
            reasons: vec![
                why.into(),
                "it has a window on your screen, and nothing about how it was started is unusual: it's the browser you're using, so ABA doesn't freeze it (you'd lose your work)".into(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    a.add_action(ACTION_BLOCK_PROGRAM, None, PREVIEW_CHROME);
    a.add_action(
        ACTION_LEFT_RUNNING,
        None,
        "it's the Chrome you're using; the internet of every Chrome window is cut instead",
    );
    a
}

fn sample_config() -> Config {
    let mut c = config::default();
    c.auto_update = true;
    (c.clipboard_bait, c.miner_trap) = (true, true);
    c
}

/// minerAlert: SilentCryptoMiner's XMRig inside a hollowed conhost.exe, as
/// caught in the lab.
fn miner_alert() -> Alert {
    let pool = unmark("pool.hash_vault.pro");
    let m = detect::Mine {
        pool: pool.clone(),
        pool_sure: true,
        port: 443,
        tls: true,
        method: "login".into(),
        wallet: unmark(
            "43iNancbm_LhdmRY5oZ8vZRS8mKmw6t1vEHGm5BuVmJ6vf1ZN_REY9bZ4zxeWh6R1JSdHQDYhyWfFVnLQrYyEQrb4kv43M",
        ),
        pass: unmark("RealBig_Tonka#"),
        agent: unmark("X_MRig/6.24.0 (Windows NT 10.0; Win64; x64) libuv/1.51.0 msvc/2022"),
        ..Default::default()
    };
    let img = r"C:\Windows\System32\conhost.exe";
    let v = engine::mine_verdict_for_preview(Some(&m), img);
    let launcher = r"C:\Users\bob\Downloads\GrandTheftAutoVI Launcher.exe";
    let mut a = Alert {
        id: "20261125-213307-4b1d".into(),
        time: ago(TimeDelta::minutes(1)),
        kind: alerts::KIND_MINER.into(),
        tier: TIER_CRITICAL,
        title: "Crypto miner caught: conhost.exe tried to mine on your PC".into(),
        status: "open".into(),
        latency_ms: 4,
        summary: v.reasons.first().cloned().unwrap_or_default(),
        verdict: v,
        baits: vec![BaitHit {
            id: engine::MINER_TRAP.into(),
            name: engine::MINER_TRAP_NAME.into(),
            path: format!("{pool}:443"),
            access: "mine".into(),
            time: now(),
        }],
        process: Some(Process {
            pid: 6232,
            image: img.into(),
            command_line: format!("{img} {}", unmark("--cinit 0x0 --don_ate-level 0")),
            user: r"DESKTOP-7Q2\bob".into(),
            signature: Provenance {
                signed: true,
                valid: true,
                signer: "Microsoft Windows".into(),
                ..Default::default()
            },
            origin: Some(Origin {
                file: launcher.into(),
                url: "https://cdn.example.net/gta6/GrandTheftAutoVI.zip".into(),
                ..Default::default()
            }),
            parents: vec![parent(5120, launcher)],
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(
        ACTION_FREEZE,
        None,
        "2 process(es) frozen; with it: GrandTheftAutoVI Launcher.exe (pid 5120)",
    );
    a.add_action(ACTION_BLOCK_PROGRAM, None, img);
    a
}

fn sample_state() -> State {
    let mut st = config::new_state();
    st.heartbeat = ago(TimeDelta::seconds(40));
    st.service_version = "v0.5.0".into();
    st.health = vec![
        HealthItem {
            name: "File auditing".into(),
            ok: true,
            detail: "on".into(),
        },
        HealthItem {
            name: "Instant freeze".into(),
            ok: true,
            detail: "17 baits guarded".into(),
        },
    ];
    for id in 'a'..='q' {
        st.baits.insert(
            id.to_string(),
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
    st
}

fn sample_alert() -> Alert {
    let image = r"C:\Users\bob\AppData\Local\Temp\x7f3\svch0st.exe";
    let why = r"unsigned program running from a user-writable folder (C:\Users\bob\AppData\Local\Temp\x7f3): typical of stealers";
    let mut a = Alert {
        id: "20261116-151253-9f3a".into(),
        time: ago(TimeDelta::minutes(3)),
        kind: alerts::KIND_READ.into(),
        tier: TIER_CRITICAL,
        title: "Possible stealer: svch0st.exe opened your bait".into(),
        status: "open".into(),
        latency_ms: 131,
        instant: true,
        summary: format!("Caught the moment it opened the bait (instant freeze). {why}"),
        baits: vec![
            bait(
                "passwords.txt on the Desktop",
                r"C:\Users\bob\Desktop\passwords.txt",
            ),
            bait(
                "Exodus wallet",
                r"C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco",
            ),
        ],
        process: Some(Process {
            pid: 7712,
            image: image.into(),
            command_line: format!("\"{image}\" --silent"),
            user: r"DESKTOP-7Q2\bob".into(),
            sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            origin: Some(Origin {
                file: image.into(),
                url: "https://files.example.net/d/x7f3/FL_Studio_full.zip".into(),
                ..Default::default()
            }),
            parents: vec![
                parent(6620, r"C:\Windows\System32\cmd.exe"),
                parent(4410, r"C:\Windows\explorer.exe"),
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
            reasons: vec![why.into(), "not signed".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    a.add_action(
        ACTION_FREEZE,
        None,
        "2 process(es) frozen the moment it opened the bait",
    );
    a.add_action(ACTION_BLOCK_PROGRAM, None, image);
    a
}

fn info_alert() -> Alert {
    Alert {
        id: "20261116-101500-11aa".into(),
        time: ago(TimeDelta::hours(5)),
        tier: TIER_WARN,
        kind: alerts::KIND_READ.into(),
        status: "resolved".into(),
        note: "you trusted this program".into(),
        title: "opencode.exe read a bait".into(),
        baits: vec![BaitHit {
            name: "AWS credentials (~/.aws)".into(),
            ..Default::default()
        }],
        process: Some(Process {
            image: r"C:\Users\bob\AppData\Roaming\npm\node_modules\opencode-ai\bin\opencode.exe"
                .into(),
            signature: Provenance {
                valid: true,
                signer: "Anomaly Innovations, Inc.".into(),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn sweep_alert() -> Alert {
    let hit = |name: &str| BaitHit {
        name: name.into(),
        ..Default::default()
    };
    let mut a = Alert {
        id: "20261115-221709-c0de".into(),
        time: ago(TimeDelta::hours(26)),
        tier: TIER_CRITICAL,
        kind: alerts::KIND_READ.into(),
        status: "resolved".into(),
        note: "killed".into(),
        title: "Possible stealer: explorer.exe read your bait".into(),
        baits: vec![
            hit("Discord token store"),
            hit("Brave browser profile"),
            hit("Exodus wallet"),
        ],
        process: Some(Process {
            image: r"C:\Windows\explorer.exe".into(),
            signature: Provenance {
                valid: true,
                signer: "Microsoft Windows".into(),
                ..Default::default()
            },
            ..Default::default()
        }),
        verdict: Verdict {
            swept: vec!["discord".into(), "brave".into(), "exodus".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    a.add_action(ACTION_BLOCK_PROGRAM, None, "");
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every screen renders and has a name of its own.
    #[test]
    fn previews_render() {
        // Plan looks for installed apps: no signature checks of real files.
        crate::baits::GENUINE_STUB.with(|g| g.set(Some(|_, _| false)));
        let list = previews();
        let names: HashSet<&str> = list.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names.len(), list.len(), "duplicate screen names");
        for want in [
            "10-setup-recommended-a",
            "40-alert-detail",
            "44-alert-miner",
        ] {
            assert!(names.contains(want), "no {want}");
        }
        let miner = list.iter().find(|s| s.name == "44-alert-miner").unwrap();
        assert!(ui::strip(&miner.ansi).contains("conhost.exe"));
    }
}
