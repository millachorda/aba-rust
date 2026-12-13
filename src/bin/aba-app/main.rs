// ABA (A Better Antivirus), Rust port for Windows. Derived work, GPL-3.0. See LICENSE.

//! aba-app.exe: ABA's window (Go: cmd/aba-app, which upstream doesn't
//! publish). Like upstream's, it's a WebView2 window showing ABA's page; the
//! page is upstream's own (see build.rs) and everything behind it is here.
//!
//!   aba-app [--alert <id>] [--latest] [--elevate] [--tray] [--from-service]
//!           [--selftest] [--selftest-out <file>] [--probe] [--debug-log <file>]

#![windows_subsystem = "windows"]

mod api;
mod clip;
mod elevate;
mod files;
mod fit;
mod guard;
mod host;
mod looks;
mod shims;
mod single;
mod tray;

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use aba::appapi;

#[derive(Default)]
struct Flags {
    alert: String,
    latest: bool,
    elevate: bool,
    tray: bool,
    from_service: bool,
    selftest: bool,
    selftest_out: Option<PathBuf>,
    probe: bool,
    debug_log: Option<PathBuf>,
}

/// parse reads flags the way Go's flag package does: -x or --x, values as
/// --x=v or --x v.
fn parse(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].trim_start_matches('-');
        if a.len() == args[i].len() {
            return Err(format!("unexpected argument {:?}", args[i]));
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (a, None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            i += 1;
            args.get(i)
                .cloned()
                .ok_or(format!("flag needs an argument: -{name}"))
        };
        match name {
            "alert" => f.alert = value()?,
            "selftest-out" => f.selftest_out = Some(value()?.into()),
            "debug-log" => f.debug_log = Some(value()?.into()),
            "latest" => f.latest = true,
            "elevate" => f.elevate = true,
            "tray" => f.tray = true,
            "from-service" => f.from_service = true,
            "selftest" => f.selftest = true,
            "probe" => f.probe = true,
            _ => return Err(format!("flag provided but not defined: -{name}")),
        }
        i += 1;
    }
    Ok(f)
}

fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The newest alert nobody has answered yet, else the newest (Go: latestAlertID).
fn latest_alert_id() -> String {
    let list = aba::alerts::list(50).unwrap_or_default();
    list.iter()
        .find(|a| a.status.is_empty() || a.status == "open")
        .or(list.first())
        .map(|a| a.id.clone())
        .unwrap_or_default()
}

fn main() {
    // Go: sysenv.CleanProcess / appsec.ScrubProcessEnv: a planted
    // WEBVIEW2_* variable could load another browser or its arguments.
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_uppercase().starts_with("WEBVIEW2_") {
            // SAFETY: single-threaded at this point.
            unsafe { std::env::remove_var(&k) };
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f = match parse(&args) {
        Ok(f) => f,
        Err(e) => {
            elevate::message("ABA", &e);
            std::process::exit(2);
        }
    };
    if f.tray {
        tray::run(looks::Looks::new().lang(), version());
        return;
    }
    let elevated = elevate::is_elevated();
    if f.elevate && !elevated {
        let rest: Vec<String> = args
            .iter()
            .filter(|a| a.trim_start_matches('-') != "elevate")
            .cloned()
            .collect();
        // Declined: open as you are, in the limited window.
        if elevate::relaunch(&rest).is_ok() {
            std::process::exit(0);
        }
    }
    let mode = if elevated { "full" } else { "locked" };
    if !f.alert.is_empty() && !appapi::valid_alert_id(&f.alert) {
        elevate::message("ABA", &format!("not an alert ID: {:?}", f.alert));
        std::process::exit(2);
    }
    if f.latest && elevated {
        f.alert = latest_alert_id();
    }

    let Some(_instance) = single::claim() else {
        // Already open in this session: hand it the alert and bring it forward.
        if !f.alert.is_empty() {
            let _ = files::leave_open_request(&f.alert);
        }
        single::bring_forward();
        return;
    };
    let _ = f.from_service;
    let _ = f.debug_log;

    let looks = looks::Looks::new();
    let dark = match looks.prefs().theme.as_str() {
        "dark" => true,
        "light" => false,
        _ => looks.system_theme() == "dark",
    };
    let data_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("ABA")
        .join("webview");
    let app_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_default();
    let guard = Arc::new(guard::Guard::default());
    let selftest = f.selftest;
    let r = host::run(
        host::Options { dark, data_dir },
        guard.clone(),
        |proxy| api::Api {
            mode: mode.into(),
            elevated,
            version: version(),
            alert: f.alert.clone(),
            selftest,
            probe: f.probe,
            looks,
            guard,
            actor: appapi::act::Actor {
                aba: app_dir.join("aba.exe"),
            },
            app_dir,
            done: AtomicBool::new(false),
            selftest_out: f.selftest_out.clone(),
            probe_counts: Mutex::new(Default::default()),
            window: Box::new(move |c| {
                let _ = proxy.send_event(host::UserEvent::Cmd(c));
            }),
        },
        |_| {},
    );
    if let Err(e) = r {
        elevate::message("ABA", &format!("ABA's window couldn't open: {e:#}"));
        std::process::exit(1);
    }
}
